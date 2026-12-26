/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdatomic.h>
#include <gnutls/crypto.h>
#ifdef HAVE_CRYPT_H
#include <crypt.h>
#endif
#include "main.h"
#include "sec-mod-traffic.h"
#include "traffic-store.h"
#include "common/base64-helper.h"

#define PAGE_SIZE 25
#define AUTH_LIMIT 8
#define AUTH_WINDOW 30

typedef struct traffic_connection_st {
	struct traffic_connection_st *next;
	struct list_node pending;
	uint64_t id, upload, download;
	time_t updated;
	bool closed, dirty, recorded, queued_close;
	const char *host;
	char user[sizeof(((client_entry_st *)0)->acct_info.username)];
} traffic_connection_st;

typedef struct traffic_health_st {
	_Atomic time_t last_update;
	_Atomic int failed;
	_Atomic int lost;
} traffic_health_st;

/* Only health indicators are shared between the forked security modules.
 * SQLite connections, pending writes and password verification stay local. */
static traffic_health_st *health;
static unsigned instances;
static int64_t generation;
static sqlite3 *db;
static struct list_head pending;
static time_t retry_at;
static bool enabled;
static unsigned pending_closes;
#define MAX_PENDING_CLOSES 4096

void traffic_prepare(unsigned count)
{
	if (gnutls_rnd(GNUTLS_RND_NONCE, &generation, sizeof(generation)) < 0)
		return;
	void *map = mmap(NULL, count * sizeof(*health), PROT_READ | PROT_WRITE,
			 MAP_ANON | MAP_SHARED, -1, 0);
	if (map == MAP_FAILED)
		return;
	health = map;
	instances = count;
}

static int open_database(sec_mod_st *sec)
{
	struct stat st;
	const char *path = GETSCONFIG(sec)->stats_database;
	char directory[PATH_MAX];
	char *slash;
	int fd, rc;

	if (!health)
		return SQLITE_NOMEM;
	if (db)
		return SQLITE_OK;
	if (!path)
		path = "/var/db/ocserv/stats.sqlite";
	if (strlcpy(directory, path, sizeof(directory)) >= sizeof(directory))
		return SQLITE_CANTOPEN;
	slash = strrchr(directory, '/');
	if (!slash || slash == directory)
		return SQLITE_CANTOPEN;
	*slash = 0;
	if (stat(directory, &st) || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & 0022))
		return SQLITE_CANTOPEN;
	fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
		  0600);
	if (fd < 0)
		return SQLITE_CANTOPEN;
	rc = fstat(fd, &st);
	close(fd);
	if (rc || !S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & 0077))
		return SQLITE_PERM;
	rc = sqlite3_open_v2(
		path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, NULL);
	if (rc == SQLITE_OK) {
		sqlite3_busy_timeout(db, 100);
		rc = traffic_store_init(db, generation);
	}
	if (rc == SQLITE_OK) {
		sqlite3_stmt *stmt = NULL;
		rc = sqlite3_prepare_v2(db, "SELECT max(updated) FROM daily",
					-1, &stmt, NULL);
		if (rc == SQLITE_OK) {
			rc = sqlite3_step(stmt);
			if (rc == SQLITE_ROW) {
				health[sec->sec_mod_instance_index].last_update =
					sqlite3_column_int64(stmt, 0);
				rc = SQLITE_OK;
			}
		}
		sqlite3_finalize(stmt);
	}
	if (rc != SQLITE_OK) {
		sqlite3_close(db);
		db = NULL;
	}
	return rc;
}

static void record_error(sec_mod_st *sec, int rc)
{
	seclog(sec, LOG_ERR, "traffic accounting: %s", sqlite3_errstr(rc));
	if (health)
		health[sec->sec_mod_instance_index].failed = 1;
}

void traffic_init(sec_mod_st *sec)
{
	list_head_init(&pending);
	if (!GETSCONFIG(sec)->stats_database &&
	    !GETSCONFIG(sec)->stats_admin_file)
		return;
	enabled = true;
	int rc = open_database(sec);
	if (rc != SQLITE_OK)
		record_error(sec, rc);
}

static bool checkpoint(sec_mod_st *sec, traffic_connection_st *c)
{
	int rc = open_database(sec);
	if (rc == SQLITE_OK)
		rc = traffic_store_report(db, generation, c->id, c->host,
					  c->user, c->upload, c->download,
					  c->closed, c->updated);
	if (rc != SQLITE_OK) {
		if (c->closed && !c->queued_close) {
			/* Keep already persisted connections until their active flag
			 * can be cleared. Bound new sessions accumulated wholly
			 * during an extended outage. */
			if (!c->recorded &&
			    pending_closes >= MAX_PENDING_CLOSES) {
				if (health &&
				    !health[sec->sec_mod_instance_index].lost)
					seclog(sec, LOG_ERR,
					       "traffic accounting: pending final report limit reached; history is incomplete");
				if (health)
					health[sec->sec_mod_instance_index]
						.lost = 1;
				if (c->dirty)
					list_del(&c->pending);
				talloc_free(c);
				return false;
			}
			c->queued_close = true;
			pending_closes++;
		}
		if (!c->dirty) {
			list_add_tail(&pending, &c->pending);
			c->dirty = true;
		}
		if (!health || !health[sec->sec_mod_instance_index].failed)
			record_error(sec, rc);
		if (rc == SQLITE_IOERR || rc == SQLITE_READONLY ||
		    rc == SQLITE_CANTOPEN) {
			sqlite3_close(db);
			db = NULL;
		}
		return false;
	}
	c->recorded = true;
	if (c->queued_close)
		pending_closes--;
	if (c->dirty) {
		list_del(&c->pending);
		c->dirty = false;
	}
	traffic_health_st *local = &health[sec->sec_mod_instance_index];
	if (list_empty(&pending))
		local->failed = 0;
	if (local->last_update < c->updated)
		local->last_update = c->updated;
	if (c->closed)
		talloc_free(c);
	return true;
}

void traffic_retry(sec_mod_st *sec)
{
	traffic_connection_st *c;
	time_t now = time(NULL);
	if (!enabled || !health || now < retry_at)
		return;
	retry_at = now + 5;
	if (!db) {
		if (open_database(sec) != SQLITE_OK)
			return;
		health[sec->sec_mod_instance_index].failed = 0;
	}
	/* Bound work per event-loop iteration after an outage. */
	for (unsigned i = 0; i < 32; ++i) {
		c = list_top(&pending, traffic_connection_st, pending);
		if (!c || !checkpoint(sec, c))
			break;
	}
}

void traffic_open(sec_mod_st *sec, client_entry_st *entry, uint64_t id)
{
	if (!id || !health)
		return;
	traffic_connection_st *c = talloc_zero(sec, traffic_connection_st);
	if (!c) {
		record_error(sec, SQLITE_NOMEM);
		return;
	}
	c->id = id;
	c->host = talloc_strdup(c, VHOSTNAME(entry->vhost));
	if (!c->host) {
		talloc_free(c);
		record_error(sec, SQLITE_NOMEM);
		return;
	}
	strlcpy(c->user, entry->acct_info.username, sizeof(c->user));
	c->next = entry->traffic_connections;
	entry->traffic_connections = c;
	c->updated = time(NULL);
	checkpoint(sec, c);
}

void traffic_report(sec_mod_st *sec, client_entry_st *entry, uint64_t id,
		    uint64_t upload, uint64_t download, bool closed)
{
	traffic_connection_st **link = &entry->traffic_connections;
	while (*link && (*link)->id != id)
		link = &(*link)->next;
	traffic_connection_st *c = *link;
	if (!c)
		return;
	if (upload >= c->upload && download >= c->download) {
		c->upload = upload;
		c->download = download;
	}
	c->updated = time(NULL);
	if (closed) {
		*link = c->next;
		c->closed = true;
	}
	checkpoint(sec, c);
}

void traffic_close_connections(sec_mod_st *sec, client_entry_st *entry)
{
	while (entry->traffic_connections) {
		traffic_connection_st *c = entry->traffic_connections;
		traffic_report(sec, entry, c->id, c->upload, c->download, true);
	}
}

/* Provisioning writes exactly one record in a format distinct from ocpasswd. */
static bool verify_admin(const char *path, ProtobufCBinaryData auth)
{
	char decoded[1025], record[256], *password, *hash, *saved, *computed;
	const char prefix[] = "ocserv-stats-v1:";
	struct stat st;
	size_t size = sizeof(decoded) - 1;
	bool ok = false;
	int fd;
	FILE *file;
	if (!path || auth.len <= 6 || auth.len > 1024 ||
	    strncasecmp((const char *)auth.data, "Basic ", 6) ||
	    !oc_base64_decode(auth.data + 6, auth.len - 6, (uint8_t *)decoded,
			      &size))
		return false;
	decoded[size] = 0;
	password = strchr(decoded, ':');
	if (!password || password == decoded || strlen(decoded) != size)
		goto out;
	*password++ = 0;
	if (!*password)
		goto out;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0)
		goto out;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
	    (st.st_mode & 0077) || !(file = fdopen(fd, "r"))) {
		close(fd);
		goto out;
	}
	saved = fgets(record, sizeof(record), file);
	fclose(file);
	if (!saved || strncmp(record, prefix, sizeof(prefix) - 1))
		goto out;
	saved += sizeof(prefix) - 1;
	hash = strchr(saved, ':');
	if (!hash)
		goto out;
	*hash++ = 0;
	hash[strcspn(hash, "\r\n")] = 0;
	if (strncmp(hash, "$6$", 3))
		goto out;
	computed = crypt(password, hash);
	if (computed && strlen(computed) == strlen(hash) &&
	    gnutls_memcmp(computed, hash, strlen(hash)) == 0 &&
	    strcmp(decoded, saved) == 0)
		ok = true;
out:
	safe_memset(decoded, 0, sizeof(decoded));
	return ok;
}

static int admin_status(sec_mod_st *sec, const StatsPageRequest *req)
{
	/* All dashboard requests are routed to instance zero. Bound both the
	 * work one peer can trigger and the total cost of password hashing. */
	static struct {
		char ip[MAX_IP_STR];
		unsigned failures;
	} peers[128];
	static time_t window;
	static unsigned failures;
	struct timespec now;
	if (GETSCONFIG(sec)->stats_page_mode != STATS_PAGE_MODE__ENABLED)
		return 404;
	if (sec->sec_mod_instance_index || !GETSCONFIG(sec)->stats_admin_file)
		return 401;
	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
		return 503;
	if (strlen(req->remote_ip) >= MAX_IP_STR || !req->remote_ip[0])
		return 401;
	if (now.tv_sec >= window + AUTH_WINDOW) {
		window = now.tv_sec;
		failures = 0;
		memset(peers, 0, sizeof(peers));
	}
	if (failures >= ARRAY_SIZE(peers))
		return 429;
	unsigned i;
	for (i = 0; i < ARRAY_SIZE(peers); ++i) {
		if (!peers[i].ip[0] || strcmp(peers[i].ip, req->remote_ip) == 0)
			break;
	}
	if (i == ARRAY_SIZE(peers) || peers[i].failures >= AUTH_LIMIT)
		return 429;
	if (!verify_admin(GETSCONFIG(sec)->stats_admin_file,
			  req->authorization)) {
		strlcpy(peers[i].ip, req->remote_ip, sizeof(peers[i].ip));
		peers[i].failures++;
		failures++;
		return 401;
	}
	return 200;
}

static int query_rows(void *pool, const StatsPageRequest *req,
		      StatsPageReply *rep)
{
	static const char sql[] =
		"SELECT host,user,sum(n),sum(au),sum(ad),sum(u),sum(d),max(ts) FROM ("
		"SELECT host,user,1 n,upload au,download ad,0 u,0 d,updated ts "
		"FROM connections WHERE run=?1 AND active=1 UNION ALL "
		"SELECT host,user,0,0,0,upload,download,updated FROM daily "
		"WHERE day>=?2 AND (?2='' OR day<=date('now'))) "
		"GROUP BY host,user ORDER BY host,user LIMIT 26 OFFSET ?3";
	sqlite3_stmt *stmt = NULL;
	char start[16] = "";
	time_t now = time(NULL);
	struct tm utc;
	int rc;
	if (!gmtime_r(&now, &utc))
		return SQLITE_ERROR;
	if (req->period == STATS_PERIOD__MONTH)
		strftime(start, sizeof(start), "%Y-%m-01", &utc);
	else if (req->period == STATS_PERIOD__TODAY)
		strftime(start, sizeof(start), "%Y-%m-%d", &utc);
	rep->rows = talloc_array(pool, StatsRow *, PAGE_SIZE);
	if (!rep->rows)
		return SQLITE_NOMEM;
	rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 1, generation);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_text(stmt, 2, start, -1, SQLITE_STATIC);
	if (rc == SQLITE_OK)
		rc = sqlite3_bind_int64(stmt, 3,
					((int64_t)req->page - 1) * PAGE_SIZE);
	if (rc != SQLITE_OK)
		goto out;
	while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
		if (rep->n_rows == PAGE_SIZE) {
			rep->has_more = rep->more = 1;
			break;
		}
		StatsRow *row = talloc(pool, StatsRow);
		if (!row) {
			rc = SQLITE_NOMEM;
			goto out;
		}
		stats_row__init(row);
		row->host = talloc_strdup(
			row, (const char *)sqlite3_column_text(stmt, 0));
		row->username = talloc_strdup(
			row, (const char *)sqlite3_column_text(stmt, 1));
		if (!row->host || !row->username) {
			rc = SQLITE_NOMEM;
			goto out;
		}
		row->active = sqlite3_column_int64(stmt, 2);
		row->active_upload = sqlite3_column_int64(stmt, 3);
		row->active_download = sqlite3_column_int64(stmt, 4);
		row->upload = sqlite3_column_int64(stmt, 5);
		row->download = sqlite3_column_int64(stmt, 6);
		row->updated = sqlite3_column_int64(stmt, 7);
		rep->rows[rep->n_rows++] = row;
	}
	if (rc == SQLITE_DONE || rc == SQLITE_ROW)
		rc = SQLITE_OK;
out:
	sqlite3_finalize(stmt);
	return rc;
}

int traffic_page(sec_mod_st *sec, void *pool, int fd,
		 const StatsPageRequest *req)
{
	StatsPageReply rep = STATS_PAGE_REPLY__INIT;
	sqlite3_stmt *last = NULL;
	int rc;
	rep.status = admin_status(sec, req);
	if (rep.status != 200)
		goto send;
	if (!req->page || req->period < STATS_PERIOD__MONTH ||
	    req->period > STATS_PERIOD__ALL) {
		rep.status = 400;
		goto send;
	}
	rc = open_database(sec);
	if (rc == SQLITE_OK)
		rc = sqlite3_prepare_v2(db, "SELECT max(updated) FROM daily",
					-1, &last, NULL);
	if (rc == SQLITE_OK) {
		rc = sqlite3_step(last);
		if (rc == SQLITE_ROW) {
			rep.last_update = sqlite3_column_int64(last, 0);
			rc = SQLITE_OK;
		}
	}
	sqlite3_finalize(last);
	if (rc == SQLITE_OK)
		rc = query_rows(pool, req, &rep);
	if (rc != SQLITE_OK) {
		record_error(sec, rc);
		rep.n_rows = 0;
		rep.status = 503;
	} else if (list_empty(&pending))
		health[sec->sec_mod_instance_index].failed = 0;
	rep.has_storage_error = 1;
	rep.storage_error = (rc != SQLITE_OK);
	for (unsigned i = 0; i < instances; ++i) {
		if (health[i].failed || health[i].lost)
			rep.storage_error = true;
		if (health[i].last_update > rep.last_update)
			rep.last_update = health[i].last_update;
	}
	rep.has_last_update = !!rep.last_update;
send:
	return send_msg(pool, fd, CMD_SEC_STATS_PAGE_REPLY, &rep,
			(pack_size_func)stats_page_reply__get_packed_size,
			(pack_func)stats_page_reply__pack);
}
