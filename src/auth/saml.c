/*
 * SPDX-License-Identifier: GPL-2.0-or-later
 * Copyright (C) 2026 Andrei-Alexandru Bleortu
 */

/*
 * SAML 2.0 single sign-on, on the browser login of auth/sso.h. ocserv parses
 * no XML: ocserv-samld, reached over a unix socket, builds the AuthnRequest
 * and verifies the assertion; this module carries the two across. Anything
 * unexpected from the daemon is a refused login. See doc/README-saml.md.
 */

#include "config.h"

#ifdef SUPPORT_SAML_AUTH

#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "vpn.h"
#include "common-config.h"
#include "auth/common.h"
#include "auth/saml.h"
#include "auth/sso.h"
#include "log.h"
#include "common/system.h"

#define SAML_LOG_PREFIX "ocserv-saml"

/*
 * The state is ocserv-samld's RelayState, which SAML caps at 80 bytes: a
 * 2-byte index, 16 random bytes and a 16 byte tag are 68 hex digits.
 */
#define SAML_RANDOM_SIZE (16)
#define SAML_TAG_SIZE (16)
#define SEAL_LABEL_NEW_STATE "saml-state"
#define SEAL_LABEL_TOKEN "saml-token"

/* ocserv-samld closes on a frame above this, either way */
#define SAML_FRAME_MAX (1024 * 1024)
/* the replies are a URL and a few short values */
#define SAML_REPLY_MAX (8192)
#define SAML_URL_MAX (4096)
/* '_' and 40 hex digits */
#define SAML_REQUEST_ID_SIZE (41)
#define SAML_ERROR_TOKEN_MAX (32)

typedef struct saml_vctx_st {
	const saml_cfg_st *cfg;
	sso_store_st *sso;
} saml_vctx_st;

typedef struct saml_st {
	char username[MAX_USERNAME_SIZE];
	char group[MAX_GROUPNAME_SIZE];
	unsigned int authenticated;
} saml_st;

/* --- values placed into a request -----------------------------------------
 *
 * Requests are built with talloc_asprintf, so every value placed in one is
 * held to an alphabet that needs no JSON escaping.
 */

/* the SAMLResponse form field is base64 by definition */
static bool saml_is_base64(const char *p)
{
	size_t i;

	for (i = 0; p[i] != 0; i++) {
		char c = p[i];

		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=')
			continue;
		return false;
	}
	if (i == 0)
		return false;
	return true;
}

/*
 * The user name and group select config-per-user and config-per-group files
 * and reach logs and scripts, so they must not name a directory or its
 * parent, or look like an option, whatever the daemon promises.
 */
static bool saml_name_ok(const char *u)
{
	size_t i;

	if (u[0] == '.' || u[0] == '-' || strstr(u, "..") != NULL)
		return false;

	for (i = 0; u[i] != 0; i++) {
		char c = u[i];

		if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		    (c >= '0' && c <= '9') || c == '.' || c == '_' ||
		    c == '-' || c == '@')
			continue;
		return false;
	}
	if (i == 0)
		return false;
	return true;
}

/* what ocserv-samld issues as a request ID: '_' and 40 hex digits */
static bool saml_request_id_ok(const char *id)
{
	size_t i;

	if (id[0] != '_' || strlen(id) != SAML_REQUEST_ID_SIZE)
		return false;

	for (i = 1; id[i] != 0; i++) {
		if (!((id[i] >= '0' && id[i] <= '9') ||
		      (id[i] >= 'a' && id[i] <= 'f')))
			return false;
	}
	return true;
}

/*
 * The URL goes into the sso-v2 document, where the worker escapes it, and
 * is opened by the client's browser; it must be an https URL and nothing
 * else.
 */
static bool saml_url_ok(const char *url)
{
	if (strncmp(url, "https://", 8) != 0)
		return false;
	if (strpbrk(url, "<>\"' ") != NULL)
		return false;
	return true;
}

/* --- replies ----------------------------------------------------------------
 *
 * A reply is recognised against its exact shape rather than parsed: unknown,
 * missing or duplicate keys, escapes, non-ASCII and trailing data are refused.
 */

typedef enum {
	SAML_VALUE_ONE, /* the literal 1 */
	SAML_VALUE_BOOL,
	SAML_VALUE_STRING, /* a string or null */
} saml_value_t;

typedef struct saml_field_st {
	const char *name;
	saml_value_t kind;
	bool required;
	/* where a string goes, and its size; or where a boolean goes */
	char *str;
	size_t str_size;
	bool *flag;
	unsigned int seen;
} saml_field_st;

static const char *saml_skip_ws(const char *p)
{
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	return p;
}

/* a bare value ends at a delimiter, so that "truex" is not "true" */
static const char *saml_literal(const char *p, const char *lit)
{
	size_t n = strlen(lit);

	if (strncmp(p, lit, n) != 0 ||
	    (p[n] != ',' && p[n] != '}' && p[n] != ' ' && p[n] != '\t' &&
	     p[n] != '\n' && p[n] != '\r'))
		return NULL;

	return p + n;
}

/* A string of printable ASCII without escapes, NUL terminated in out. */
static const char *saml_string(const char *p, char *out, size_t out_size)
{
	size_t n = 0;

	if (*p != '"')
		return NULL;
	p++;

	while (*p != '"') {
		/* the NUL ending an unterminated string is refused here too */
		if (*p < 0x20 || *p > 0x7e || *p == '\\' || (n + 1) >= out_size)
			return NULL;
		out[n++] = *p++;
	}

	out[n] = 0;
	return p + 1;
}

/*
 * Recognise the reply in buf, which holds len bytes and a terminating NUL,
 * against fields.
 */
static int saml_parse_reply(const char *buf, size_t len, saml_field_st *fields,
			    unsigned int nfields)
{
	const char *p;
	unsigned int i;

	if (len == 0 || buf[len] != 0 || strlen(buf) != len)
		return -1;

	for (i = 0; i < nfields; i++) {
		fields[i].seen = 0;
		if (fields[i].str != NULL)
			fields[i].str[0] = 0;
		if (fields[i].flag != NULL)
			*fields[i].flag = false;
	}

	p = saml_skip_ws(buf);
	if (*p++ != '{')
		return -1;

	for (;;) {
		saml_field_st *f = NULL;
		char key[16];

		p = saml_string(saml_skip_ws(p), key, sizeof(key));
		if (p == NULL)
			return -1;

		for (i = 0; i < nfields; i++) {
			if (strcmp(key, fields[i].name) == 0)
				f = &fields[i];
		}
		if (f == NULL || f->seen++ != 0)
			return -1;

		p = saml_skip_ws(p);
		if (*p++ != ':')
			return -1;
		p = saml_skip_ws(p);

		switch (f->kind) {
		case SAML_VALUE_ONE:
			p = saml_literal(p, "1");
			break;
		case SAML_VALUE_BOOL: {
			const char *q = saml_literal(p, "true");

			if (q != NULL)
				*f->flag = true;
			else
				q = saml_literal(p, "false");
			p = q;
			break;
		}
		case SAML_VALUE_STRING: {
			const char *q = saml_literal(p, "null");

			if (q != NULL)
				p = q;
			else
				p = saml_string(p, f->str, f->str_size);
			break;
		}
		}

		if (p == NULL)
			return -1;

		p = saml_skip_ws(p);
		if (*p == ',') {
			p++;
			continue;
		}
		if (*p++ != '}')
			return -1;
		break;
	}

	if (*saml_skip_ws(p) != 0)
		return -1;

	for (i = 0; i < nfields; i++) {
		if (fields[i].required && fields[i].seen != 1)
			return -1;
	}

	return 0;
}

/*
 * The error token reaches the log, so it is held to the alphabet of the
 * tokens the protocol defines, which cannot forge structure in a log line.
 */
static bool saml_error_token_ok(const char *t)
{
	size_t i;

	for (i = 0; t[i] != 0; i++) {
		if ((t[i] < 'a' || t[i] > 'z') && t[i] != '_')
			return false;
	}
	if (i == 0)
		return false;
	return true;
}

/* An error token from the daemon, fit to log. */
static const char *saml_error_name(const char *error)
{
	if (saml_error_token_ok(error))
		return error;
	return "unspecified";
}

/* --- transport --------------------------------------------------------------
 *
 * One length-prefixed request and reply per connection, every step bounded
 * by one CLOCK_MONOTONIC deadline: sec-mod serves every login from one
 * process, and a stalled daemon must not hold it.
 */

static int64_t saml_now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return -1;

	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int saml_wait(int fd, short events, int64_t deadline)
{
	struct pollfd pfd = { .fd = fd, .events = events };
	int64_t now;
	int ret;

	for (;;) {
		now = saml_now_ms();
		if (now < 0 || now >= deadline)
			return -1;

		pfd.revents = 0;
		ret = poll(&pfd, 1, (int)(deadline - now));
		if (ret > 0) {
			if (pfd.revents & POLLNVAL)
				return -1;
			return 0;
		}
		if (ret == 0 || errno != EINTR)
			return -1;
	}
}

static int saml_send_all(int fd, const uint8_t *buf, size_t len,
			 int64_t deadline)
{
	while (len > 0) {
		ssize_t s = send(fd, buf, len, MSG_NOSIGNAL);

		if (s > 0) {
			buf += s;
			len -= s;
			continue;
		}
		if (s < 0 && errno == EINTR)
			continue;
		if (s == 0 || (errno != EAGAIN && errno != EWOULDBLOCK) ||
		    saml_wait(fd, POLLOUT, deadline) < 0)
			return -1;
	}
	return 0;
}

static int saml_recv_all(int fd, uint8_t *buf, size_t len, int64_t deadline)
{
	while (len > 0) {
		ssize_t s = recv(fd, buf, len, 0);

		if (s > 0) {
			buf += s;
			len -= s;
			continue;
		}
		if (s < 0 && errno == EINTR)
			continue;
		/* a peer which closes mid-reply fails as surely as a timeout */
		if (s == 0 || (errno != EAGAIN && errno != EWOULDBLOCK) ||
		    saml_wait(fd, POLLIN, deadline) < 0)
			return -1;
	}
	return 0;
}

/*
 * sec-mod trusts what the daemon answers, so the socket must be one only
 * ocserv-samld can listen on: with user=, the peer must run as that user;
 * without it, the socket must not be in a directory others can write to.
 */
static bool saml_peer_trusted(const saml_cfg_st *cfg, int fd)
{
	char dir[sizeof(((struct sockaddr_un *)0)->sun_path)];
	struct stat st;
	char *slash;

	if (cfg->check_peer) {
		uid_t peer;

		/* check_upeer_id() lets root through; user= names one account */
		if (check_upeer_id(SAML_LOG_PREFIX, 0, fd, cfg->uid, cfg->gid,
				   &peer, NULL) == 0 &&
		    peer == cfg->uid)
			return true;
		oc_syslog(LOG_ERR, "%s: refusing %s, not served by user %u",
			  SAML_LOG_PREFIX, cfg->socket, (unsigned int)cfg->uid);
		return false;
	}

	strlcpy(dir, cfg->socket, sizeof(dir));
	slash = strrchr(dir, '/');
	if (slash == NULL)
		return false;
	/* the socket's directory; "/" for a socket at the root */
	if (slash == dir)
		slash[1] = 0;
	else
		slash[0] = 0;

	if (stat(dir, &st) == -1 || (st.st_mode & S_IWOTH)) {
		oc_syslog(
			LOG_ERR,
			"%s: refusing %s, in a directory others can write to; set user=",
			SAML_LOG_PREFIX, cfg->socket);
		return false;
	}
	return true;
}

static int saml_connect(const saml_cfg_st *cfg, int64_t deadline)
{
	const char *path = cfg->socket;
	struct sockaddr_un sa;
	int fd, err = 0;
	socklen_t errlen = sizeof(err);

	/* saml_get_brackets_string() refuses a path which does not fit */
	if (strlen(path) >= sizeof(sa.sun_path))
		return -1;

	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	strlcpy(sa.sun_path, path, sizeof(sa.sun_path));

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	if (fd == -1)
		return -1;

	if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0)
		goto connected;

	/*
	 * A unix socket connects at once or not at all: EAGAIN is a full
	 * backlog, not a connection in progress.
	 */
	if (errno != EINPROGRESS || saml_wait(fd, POLLOUT, deadline) < 0 ||
	    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) < 0 ||
	    err != 0) {
		close(fd);
		return -1;
	}

connected:
	if (!saml_peer_trusted(cfg, fd)) {
		close(fd);
		return -1;
	}
	return fd;
}

/*
 * Send req to ocserv-samld and return its reply, NUL terminated and
 * allocated under pool, or NULL.
 */
static char *saml_exchange(const saml_vctx_st *vc, void *pool, const char *req,
			   size_t *reply_len)
{
	size_t len = strlen(req);
	uint8_t hdr[4];
	uint32_t rlen;
	int64_t deadline;
	char *reply = NULL;
	int fd;

	if (len == 0 || len > SAML_FRAME_MAX)
		return NULL;

	deadline = saml_now_ms();
	if (deadline < 0)
		return NULL;
	deadline += (int64_t)vc->cfg->timeout * 1000;

	fd = saml_connect(vc->cfg, deadline);
	if (fd == -1) {
		oc_syslog(LOG_ERR, "%s: cannot reach ocserv-samld at %s",
			  SAML_LOG_PREFIX, vc->cfg->socket);
		return NULL;
	}

	hdr[0] = (len >> 24) & 0xff;
	hdr[1] = (len >> 16) & 0xff;
	hdr[2] = (len >> 8) & 0xff;
	hdr[3] = len & 0xff;

	if (saml_send_all(fd, hdr, sizeof(hdr), deadline) < 0 ||
	    saml_send_all(fd, (const uint8_t *)req, len, deadline) < 0 ||
	    saml_recv_all(fd, hdr, sizeof(hdr), deadline) < 0) {
		oc_syslog(LOG_ERR, "%s: no reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	rlen = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
	       ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];

	/* bounded before any of it is read */
	if (rlen == 0 || rlen > SAML_REPLY_MAX) {
		oc_syslog(LOG_ERR, "%s: a reply from ocserv-samld of %u bytes",
			  SAML_LOG_PREFIX, (unsigned int)rlen);
		goto cleanup;
	}

	reply = talloc_size(pool, (size_t)rlen + 1);
	if (reply == NULL)
		goto cleanup;

	if (saml_recv_all(fd, (uint8_t *)reply, rlen, deadline) < 0) {
		oc_syslog(LOG_ERR, "%s: a truncated reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		talloc_free(reply);
		reply = NULL;
		goto cleanup;
	}

	reply[rlen] = 0;
	*reply_len = rlen;

cleanup:
	close(fd);
	return reply;
}

/* --- the two operations ---------------------------------------------------- */

/* Ask ocserv-samld for the login URL of a login whose state is relay_state. */
static int saml_start(const saml_vctx_st *vc, void *pool,
		      const char *relay_state, char **url, char **request_id)
{
	char url_buf[SAML_URL_MAX];
	char id_buf[SAML_REQUEST_ID_SIZE + 1];
	char error[SAML_ERROR_TOKEN_MAX];
	bool ok;
	saml_field_st fields[] = {
		{ "v", SAML_VALUE_ONE, true },
		{ "ok", SAML_VALUE_BOOL, true, .flag = &ok },
		{ "url", SAML_VALUE_STRING, true, url_buf, sizeof(url_buf) },
		{ "request_id", SAML_VALUE_STRING, true, id_buf,
		  sizeof(id_buf) },
		{ "error", SAML_VALUE_STRING, true, error, sizeof(error) },
	};
	char *req, *reply;
	size_t reply_len = 0;
	int ret = -1;

	/* the state is the store's own hex value */
	req = talloc_asprintf(
		pool, "{\"v\":1,\"op\":\"start\",\"relay_state\":\"%s\"}",
		relay_state);
	if (req == NULL)
		return -1;

	reply = saml_exchange(vc, pool, req, &reply_len);
	if (reply == NULL)
		goto cleanup;

	if (saml_parse_reply(reply, reply_len, fields, ARRAY_SIZE(fields)) <
	    0) {
		oc_syslog(LOG_ERR,
			  "%s: an unrecognised reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	if (!ok) {
		oc_syslog(LOG_ERR,
			  "%s: ocserv-samld could not start a login: %s",
			  SAML_LOG_PREFIX, saml_error_name(error));
		goto cleanup;
	}

	if (error[0] != 0 || !saml_url_ok(url_buf) ||
	    !saml_request_id_ok(id_buf)) {
		oc_syslog(LOG_ERR, "%s: an unusable reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	*url = talloc_strdup(pool, url_buf);
	*request_id = talloc_strdup(pool, id_buf);
	if (*url == NULL || *request_id == NULL) {
		talloc_free(*url);
		talloc_free(*request_id);
		*url = NULL;
		*request_id = NULL;
		goto cleanup;
	}

	ret = 0;
cleanup:
	talloc_free(reply);
	talloc_free(req);
	return ret;
}

/*
 * Have ocserv-samld verify the assertion as the answer to request_id. On
 * success, user and group hold the identity, and logout_hint what signs the
 * session out at the provider, or the empty string; ERR_AUTH_FAIL when the
 * daemon refused the assertion, -1 when it could not be asked.
 */
static int saml_validate(const saml_vctx_st *vc, void *pool,
			 const char *saml_response, const char *request_id,
			 const char *client_ip, char user[MAX_USERNAME_SIZE],
			 char group[MAX_GROUPNAME_SIZE],
			 char logout_hint[SSO_LOGOUT_HINT_MAX + 1])
{
	char error[SAML_ERROR_TOKEN_MAX];
	bool ok;
	saml_field_st fields[] = {
		{ "v", SAML_VALUE_ONE, true },
		{ "ok", SAML_VALUE_BOOL, true, .flag = &ok },
		{ "username", SAML_VALUE_STRING, true, user,
		  MAX_USERNAME_SIZE },
		/* absent when the account holds no group the daemon allows */
		{ "group", SAML_VALUE_STRING, false, group,
		  MAX_GROUPNAME_SIZE },
		/* absent unless the daemon signs sessions out at the provider */
		{ "logout_hint", SAML_VALUE_STRING, false, logout_hint,
		  SSO_LOGOUT_HINT_MAX + 1 },
		{ "error", SAML_VALUE_STRING, true, error, sizeof(error) },
	};
	char *req, *reply;
	size_t reply_len = 0;
	int ret = -1;

	req = talloc_asprintf(
		pool,
		"{\"v\":1,\"op\":\"validate\",\"saml_response\":\"%s\",\"in_response_to\":\"%s\",\"client_ip\":\"%s\"}",
		saml_response, request_id, client_ip);
	if (req == NULL)
		return -1;

	reply = saml_exchange(vc, pool, req, &reply_len);
	if (reply == NULL)
		goto cleanup;

	if (saml_parse_reply(reply, reply_len, fields, ARRAY_SIZE(fields)) <
	    0) {
		oc_syslog(LOG_ERR,
			  "%s: an unrecognised reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	if (!ok) {
		oc_syslog(LOG_INFO, "%s: assertion refused: %s",
			  SAML_LOG_PREFIX, saml_error_name(error));
		ret = ERR_AUTH_FAIL;
		goto cleanup;
	}

	/* ok:true carries a usable user name and no error */
	if (error[0] != 0 || !saml_name_ok(user) ||
	    (group[0] != 0 && !saml_name_ok(group)) ||
	    (logout_hint[0] != 0 && !sso_logout_hint_ok(logout_hint))) {
		oc_syslog(LOG_ERR, "%s: an unusable reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	ret = 0;
cleanup:
	if (ret < 0) {
		user[0] = 0;
		group[0] = 0;
		logout_hint[0] = 0;
	}
	talloc_free(reply);
	talloc_free(req);
	return ret;
}

/*
 * Ask ocserv-samld where to send a browser to sign the session named by
 * logout_hint out at the provider: 0 with the URL, ERR_AUTH_FAIL for a hint
 * it refuses as one it could not have given, -1 when it cannot be asked.
 */
static int saml_logout(const saml_vctx_st *vc, void *pool,
		       const char *logout_hint, char **url)
{
	char url_buf[SAML_URL_MAX];
	char error[SAML_ERROR_TOKEN_MAX];
	bool ok;
	saml_field_st fields[] = {
		{ "v", SAML_VALUE_ONE, true },
		{ "ok", SAML_VALUE_BOOL, true, .flag = &ok },
		{ "url", SAML_VALUE_STRING, true, url_buf, sizeof(url_buf) },
		{ "error", SAML_VALUE_STRING, true, error, sizeof(error) },
	};
	char *req, *reply;
	size_t reply_len = 0;
	int ret = -1;

	/* it came from the browser */
	if (!sso_logout_hint_ok(logout_hint))
		return ERR_AUTH_FAIL;

	req = talloc_asprintf(
		pool, "{\"v\":1,\"op\":\"logout\",\"logout_hint\":\"%s\"}",
		logout_hint);
	if (req == NULL)
		return -1;

	reply = saml_exchange(vc, pool, req, &reply_len);
	if (reply == NULL)
		goto cleanup;

	if (saml_parse_reply(reply, reply_len, fields, ARRAY_SIZE(fields)) <
	    0) {
		oc_syslog(LOG_ERR,
			  "%s: an unrecognised reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	if (!ok) {
		oc_syslog(LOG_INFO, "%s: no sign-out at the provider: %s",
			  SAML_LOG_PREFIX, saml_error_name(error));
		/* only a hint it could not have given is the client's doing */
		if (strcmp(error, "bad_hint") == 0)
			ret = ERR_AUTH_FAIL;
		goto cleanup;
	}

	if (error[0] != 0 || !saml_url_ok(url_buf)) {
		oc_syslog(LOG_ERR, "%s: an unusable reply from ocserv-samld",
			  SAML_LOG_PREFIX);
		goto cleanup;
	}

	*url = talloc_strdup(pool, url_buf);
	if (*url != NULL)
		ret = 0;
cleanup:
	talloc_free(reply);
	talloc_free(req);
	return ret;
}

/* --- the authentication method --------------------------------------------- */

static void saml_vhost_init(void **vctx, void *pool, void *additional)
{
	const saml_cfg_st *cfg = additional;
	saml_vctx_st *vc;
	sso_params_st sp = {
		.log_prefix = SAML_LOG_PREFIX,
		.state_label = SEAL_LABEL_NEW_STATE,
		.token_label = SEAL_LABEL_TOKEN,
		.random_size = SAML_RANDOM_SIZE,
		.tag_size = SAML_TAG_SIZE,
		.login_timeout = SSO_DEFAULT_LOGIN_TIMEOUT,
		.claim_timeout = SSO_CLAIM_TIMEOUT,
		.max_pending = SSO_DEFAULT_MAX_PENDING,
		.max_pending_per_ip = SSO_DEFAULT_MAX_PENDING_PER_IP,
	};

	if (cfg == NULL || cfg->socket == NULL) {
		oc_syslog(LOG_ERR, "%s: no configuration", SAML_LOG_PREFIX);
		exit(EXIT_FAILURE);
	}

	if (cfg->login_timeout > 0)
		sp.login_timeout = cfg->login_timeout;
	if (cfg->max_pending > 0)
		sp.max_pending = cfg->max_pending;
	if (cfg->max_pending_per_ip > 0)
		sp.max_pending_per_ip = cfg->max_pending_per_ip;

	vc = talloc_zero(pool, saml_vctx_st);
	if (vc == NULL) {
		oc_syslog(LOG_ERR, "%s: allocation failure", SAML_LOG_PREFIX);
		exit(EXIT_FAILURE);
	}

	vc->cfg = cfg;
	vc->sso = sso_store_new(vc, &sp);
	*vctx = vc;
}

static void saml_vhost_deinit(void *vctx)
{
	saml_vctx_st *vc = vctx;

	if (vc == NULL)
		return;

	sso_store_free(vc->sso);
	vc->sso = NULL;
}

/*
 * Begin a login: keep it in the store, and have ocserv-samld build the
 * AuthnRequest whose RelayState is its state. The request ID is kept with
 * it, as the assertion must answer exactly that request.
 */
static int saml_sso_start(void *vctx, void *pool, const sso_key_data_st *kd,
			  const char *remote_ip, const char *strap_dh_pubkey,
			  unsigned int handoff, char **url, char **state)
{
	saml_vctx_st *vc = vctx;
	sso_login_st *st;
	char *request_id = NULL;

	*url = NULL;
	*state = NULL;

	st = sso_login_start(vc->sso, kd, remote_ip, strap_dh_pubkey, handoff);
	if (st == NULL) {
		oc_syslog(LOG_ERR, "%s: cannot create a login request",
			  SAML_LOG_PREFIX);
		return -1;
	}

	if (saml_start(vc, st, st->state, url, &request_id) < 0)
		goto fail;
	st->priv = request_id;

	*url = talloc_steal(pool, *url);
	*state = talloc_strdup(pool, st->state);
	if (*state == NULL)
		goto fail;

	return 0;

fail:
	talloc_free(*url);
	*url = NULL;
	sso_login_abort(vc->sso, st);
	return -1;
}

/*
 * The identity provider posted the assertion back, with the state as its
 * RelayState. The login is taken whatever the outcome, so a state serves
 * one assertion at most.
 */
static int saml_sso_finish(void *vctx, void *pool, const sso_key_data_st *kd,
			   const char *saml_response, const char *state,
			   char **token, char **sso_token,
			   unsigned int *handoff, char **logout_hint)
{
	saml_vctx_st *vc = vctx;
	sso_login_st *st;
	char group[MAX_GROUPNAME_SIZE];
	char hint[SSO_LOGOUT_HINT_MAX + 1];
	int ret = -1;

	*token = NULL;
	*sso_token = NULL;
	*logout_hint = NULL;

	st = sso_login_take(vc->sso, kd, state);
	if (st == NULL)
		return -1;

	if (saml_response == NULL || !saml_is_base64(saml_response) ||
	    strlen(saml_response) > SAML_RESPONSE_MAX) {
		oc_syslog(LOG_INFO, "%s: a malformed SAMLResponse from %s",
			  SAML_LOG_PREFIX, st->remote_ip);
		goto fail;
	}

	ret = saml_validate(vc, st, saml_response, st->priv, st->remote_ip,
			    st->username, group, hint);
	if (ret < 0)
		goto fail;
	ret = -1;

	if (group[0] != 0) {
		st->groups = talloc_array(st, char *, 1);
		if (st->groups == NULL)
			goto fail;
		st->groups[0] = talloc_strdup(st->groups, group);
		if (st->groups[0] == NULL)
			goto fail;
		st->groups_size = 1;
	}

	if (hint[0] != 0) {
		*logout_hint = talloc_strdup(pool, hint);
		if (*logout_hint == NULL)
			goto fail;
	}

	if (sso_login_complete(vc->sso, kd, st, pool, token, sso_token,
			       handoff) < 0) {
		talloc_free(*logout_hint);
		*logout_hint = NULL;
		return -1;
	}
	return 0;

fail:
	talloc_free(st);
	return ret;
}

static int saml_sso_logout(void *vctx, void *pool, const char *logout_hint,
			   char **url)
{
	*url = NULL;
	return saml_logout(vctx, pool, logout_hint, url);
}

/*
 * The client presents the token of a completed login; there is no other way
 * to authenticate with SAML.
 */
static int saml_auth_init(void **ctx, void *pool, void *vctx,
			  const common_auth_init_st *info)
{
	saml_vctx_st *vc = vctx;
	sso_login_st *st;
	saml_st *ct;

	ct = talloc_zero(pool, saml_st);
	if (ct == NULL)
		return ERR_AUTH_FAIL;
	*ctx = ct;

	if (info->oidc_token == NULL || info->oidc_token[0] == 0) {
		oc_syslog(LOG_NOTICE,
			  "%s: no token of a completed login was presented",
			  SAML_LOG_PREFIX);
		return ERR_AUTH_FAIL;
	}

	st = sso_claim_take(vc->sso, info->sso_key, info->oidc_token);
	if (st == NULL)
		return ERR_AUTH_FAIL;

	strlcpy(ct->username, st->username, sizeof(ct->username));
	if (st->groups_size > 0)
		strlcpy(ct->group, st->groups[0], sizeof(ct->group));
	talloc_free(st);

	ct->authenticated = 1;
	return 0;
}

static int saml_auth_user(void *ctx, char *username, int username_size)
{
	saml_st *ct = ctx;

	if (!ct->authenticated)
		return ERR_AUTH_FAIL;

	strlcpy(username, ct->username, username_size);
	return 0;
}

/*
 * The group is the one ocserv-samld found in the assertion among those it
 * is configured to allow, so it is the session's group unless the client
 * asked for another, which it may not have.
 */
static int saml_auth_group(void *ctx, const char *suggested, char *groupname,
			   int groupname_size)
{
	saml_st *ct = ctx;

	groupname[0] = 0;

	if (suggested != NULL && strcmp(suggested, ct->group) != 0) {
		oc_syslog(
			LOG_NOTICE,
			"%s: user '%s' requested group '%s' but is not a member",
			SAML_LOG_PREFIX, ct->username, suggested);
		return -1;
	}

	strlcpy(groupname, ct->group, groupname_size);
	return 0;
}

static int saml_auth_pass(void *ctx, const char *pass, unsigned int pass_len)
{
	return ERR_AUTH_FAIL;
}

static int saml_auth_msg(void *ctx, void *pool, passwd_msg_st *pst)
{
	pst->counter = 0;
	return 0;
}

static void saml_auth_deinit(void *ctx)
{
	talloc_free(ctx);
}

const struct auth_mod_st saml_auth_funcs = { .type = AUTH_TYPE_SAML,
					     .allows_retries = 0,
					     .vhost_init = saml_vhost_init,
					     .vhost_deinit = saml_vhost_deinit,
					     .auth_init = saml_auth_init,
					     .auth_deinit = saml_auth_deinit,
					     .auth_msg = saml_auth_msg,
					     .auth_pass = saml_auth_pass,
					     .auth_user = saml_auth_user,
					     .auth_group = saml_auth_group,
					     .group_list = NULL,
					     .sso_start = saml_sso_start,
					     .sso_finish = saml_sso_finish,
					     .sso_logout = saml_sso_logout };

#endif /* SUPPORT_SAML_AUTH */
