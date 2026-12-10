/*
 * Copyright (C) 2026 ocserv contributors
 *
 * This file is part of ocserv.
 *
 * ocserv is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/* The part of the ACME client that runs in the main process. It decides
 * when the certificate of a vhost is due, runs the helper for it (the
 * program ocserv-acme, see acme-mod.c) and stores what the helper obtains.
 * The helper talks to the certificate authority without privileges; main
 * trusts neither the authority nor, once it has talked to it, the helper,
 * so what the helper sends is checked here before it is written.
 */

#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>

#include "acme.h"
#include "ccan/htable/htable.h"
#include "common/common.h"
#include "common/snapshot.h"
#include "common/system.h"
#include "gnulib/cloexec.h"
#include "ipc.pb-c.h"
#include "main.h"
#include "tlslib.h"
#include "vhost.h"
#include "vpn.h"

#define ACME_START_DELAY 2.
#define ACME_RETRY_MIN 3600
#define ACME_RETRY_MAX (24 * 3600)
/* a certificate is renewed once less than 1/ACME_RENEW_FRACTION of its
 * lifetime remains */
#define ACME_RENEW_FRACTION 3
/* main kills a helper that outlives its own alarm */
#define ACME_KILL_DELAY (ACME_HELPER_TIMEOUT + 30.)
/* how long main waits for the rest of a message the helper started */
#define ACME_MSG_TIMEOUT 2
/* the largest message is a chain, of at most ACME_MAX_CHAIN bytes */
#define ACME_MAX_MSG (ACME_MAX_CHAIN + 1024)
#define ACME_MAX_CHALLENGE (8 * 1024)
#define ACME_KEY_ID_SIZE 64

typedef struct acme_vhost_st {
	struct list_node list;
	vhost_cfg_st *vhost;
	time_t next_attempt;
	unsigned int failures;
} acme_vhost_st;

extern struct snapshot_t *config_snapshot;

static struct list_head acme_vhosts;
static struct ev_loop *acme_loop;
static ev_timer acme_start_watcher;

/* the helper that is running, if any */
static acme_vhost_st *acme_running;
static pid_t acme_pid;
static int acme_fd = -1;
static unsigned int acme_msgs;
static bool acme_installed;
static ev_child acme_child_watcher;
static ev_io acme_io_watcher;
static ev_timer acme_kill_watcher;

#define acme_mlog(s, vhost, prio, fmt, ...) \
	mslog(s, NULL, prio, "%sacme: " fmt, PREFIX_VHOST(vhost), ##__VA_ARGS__)

/* Replaces file with data through a temporary file, so that a reader sees
 * either the old or the new contents. When like is set the new file takes
 * its mode and owner. Returns -1, with errno set, on failure.
 */
static int acme_write_file(const char *file, const void *data, size_t size,
			   mode_t mode, const struct stat *like)
{
	int fd = -1, ret = -1, e;
	char *tmp;

	tmp = talloc_asprintf(NULL, "%s.tmp", file);
	if (tmp == NULL) {
		errno = ENOMEM;
		return -1;
	}

	if (like != NULL)
		mode = like->st_mode & 0777;

	fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
		  mode);
	if (fd == -1)
		goto cleanup;

	if (fchmod(fd, mode) == -1)
		goto cleanup;
	/* without the privilege to change the owner the file stays ours */
	if (like != NULL && fchown(fd, like->st_uid, like->st_gid) == -1 &&
	    errno != EPERM)
		goto cleanup;
	if (write(fd, data, size) != (ssize_t)size || fsync(fd) == -1)
		goto cleanup;
	if (close(fd) == -1) {
		fd = -1;
		goto cleanup;
	}
	fd = -1;

	if (rename(tmp, file) == -1)
		goto cleanup;
	ret = 0;

cleanup:
	e = errno;
	if (ret < 0)
		unlink(tmp);
	if (fd != -1)
		close(fd);
	talloc_free(tmp);
	errno = e;
	return ret;
}

/* Creates acme-state-dir when it is missing, and the missing directories
 * above it as mkdir -p does. Only the state directory itself is private.
 */
static int acme_make_state_dir(main_server_st *s, vhost_cfg_st *vhost)
{
	char *path, *p;
	size_t len;
	int ret = -1, e;

	path = talloc_strdup(s, vhost->static_config.acme_state_dir);
	if (path == NULL)
		return -1;

	len = strlen(path);
	while (len > 1 && path[len - 1] == '/')
		path[--len] = 0;

	for (p = path; *p != 0; p++) {
		if (*p != '/' || p == path)
			continue;
		*p = 0;
		if (mkdir(path, 0755) == -1 && errno != EEXIST)
			goto cleanup;
		*p = '/';
	}
	if (mkdir(path, 0700) == -1 && errno != EEXIST)
		goto cleanup;
	ret = 0;

cleanup:
	e = errno;
	if (ret < 0)
		acme_mlog(s, vhost, LOG_ERR, "cannot create %s: %s", path,
			  strerror(e));
	talloc_free(path);
	return ret;
}

/* Withdraws the challenge certificates of the vhost; a helper that was
 * killed may have left one behind.
 */
static void acme_clear_challenges(main_server_st *s, vhost_cfg_st *vhost)
{
	struct static_cfg_st *sc = &vhost->static_config;
	unsigned int i;
	char *file;

	for (i = 0; i < sc->acme_domain_size; i++) {
		file = acme_challenge_file(s, sc->acme_state_dir,
					   sc->acme_domain[i]);
		if (file != NULL)
			unlink(file);
		talloc_free(file);
	}
}

static void acme_free_pcerts(gnutls_pcert_st *pcert, unsigned int size)
{
	unsigned int i;

	for (i = 0; pcert != NULL && i < size; i++)
		gnutls_pcert_deinit(&pcert[i]);
	talloc_free(pcert);
}

/* Parses the certificates in pem the way server-cert is parsed. On success
 * their number is returned, leaf holds the first of them and id the ID of
 * its key.
 */
static int acme_import(main_server_st *s, const gnutls_datum_t *pem,
		       gnutls_x509_crt_t *leaf, uint8_t *id, size_t *id_size)
{
	gnutls_pcert_st *pcert = NULL;
	unsigned int pcert_size = 0;
	int ret;

	*leaf = NULL;

	ret = tls_import_cert_chain(s, pem, &pcert, &pcert_size);
	if (ret < 0)
		return ret;

	ret = gnutls_pubkey_get_key_id(pcert[0].pubkey, GNUTLS_KEYID_USE_SHA256,
				       id, id_size);
	if (ret >= 0)
		ret = gnutls_x509_crt_init(leaf);
	if (ret >= 0)
		ret = gnutls_x509_crt_import(*leaf, &pcert[0].cert,
					     GNUTLS_X509_FMT_DER);
	if (ret < 0 && *leaf != NULL) {
		gnutls_x509_crt_deinit(*leaf);
		*leaf = NULL;
	}
	if (ret >= 0)
		ret = pcert_size;

	acme_free_pcerts(pcert, pcert_size);
	return ret;
}

/* Parses what the helper sent in data as acme_import() does, and checks
 * that its first certificate is for the key of the certificate the vhost
 * has now. Returns the number of certificates, or a negative value with the
 * reason set.
 */
static int acme_import_ours(main_server_st *s, vhost_cfg_st *vhost,
			    const ProtobufCBinaryData *data,
			    gnutls_x509_crt_t *leaf, const char **reason)
{
	uint8_t ours[ACME_KEY_ID_SIZE], theirs[ACME_KEY_ID_SIZE];
	size_t ours_size = sizeof(ours), theirs_size = sizeof(theirs);
	gnutls_datum_t current = { NULL, 0 }, pem = { NULL, 0 };
	gnutls_x509_crt_t crt = NULL;
	int ret, n = -1;

	*leaf = NULL;

	*reason = "the certificate of the vhost cannot be read";
	ret = gnutls_load_file(vhost->static_config.cert[0], &current);
	if (ret >= 0)
		ret = acme_import(s, &current, &crt, ours, &ours_size);
	gnutls_free(current.data);
	if (ret < 0)
		return -1;
	gnutls_x509_crt_deinit(crt);

	/* the parser is given a terminated string, as with a file */
	pem.data = talloc_size(s, data->len + 1);
	if (pem.data == NULL)
		return -1;
	memcpy(pem.data, data->data, data->len);
	pem.data[data->len] = 0;
	pem.size = data->len;

	*reason = "it is not a certificate chain";
	n = acme_import(s, &pem, leaf, theirs, &theirs_size);
	talloc_free(pem.data);
	if (n < 0)
		return -1;

	if (ours_size != theirs_size || memcmp(ours, theirs, ours_size) != 0) {
		*reason = "it is not for the server's key";
		gnutls_x509_crt_deinit(*leaf);
		*leaf = NULL;
		return -1;
	}

	*reason = NULL;
	return n;
}

/* The helper asks for the challenge certificate of a name to be put where
 * the workers look for it, or without a certificate to be removed. Only a
 * tls-alpn-01 certificate (RFC 8737, 3) for a name of the vhost and for the
 * server's key is accepted.
 */
static bool acme_handle_challenge(main_server_st *s, vhost_cfg_st *vhost,
				  const AcmeChallengeMsg *msg)
{
	struct static_cfg_st *sc = &vhost->static_config;
	const char *domain = NULL, *reason = "it is not for a requested name";
	gnutls_x509_crt_t crt = NULL;
	unsigned int i, critical = 0;
	uint8_t ext[64];
	size_t ext_size = sizeof(ext);
	char *file = NULL;
	bool ok = false;

	for (i = 0; i < sc->acme_domain_size; i++) {
		if (strcasecmp(msg->domain, sc->acme_domain[i]) == 0)
			domain = sc->acme_domain[i];
	}
	if (domain == NULL)
		goto cleanup;

	file = acme_challenge_file(s, sc->acme_state_dir, domain);
	if (file == NULL)
		goto cleanup;

	if (!msg->has_cert) {
		unlink(file);
		reason = NULL;
		ok = true;
		goto cleanup;
	}

	reason = "it is too large";
	if (msg->cert.len > ACME_MAX_CHALLENGE)
		goto cleanup;

	if (acme_import_ours(s, vhost, &msg->cert, &crt, &reason) != 1) {
		if (reason == NULL)
			reason = "it is not a single certificate";
		goto cleanup;
	}

	reason = "it is not a tls-alpn-01 certificate for the name";
	if (!gnutls_x509_crt_check_hostname(crt, domain) ||
	    gnutls_x509_crt_get_extension_by_oid(crt, ACME_OID_IDENTIFIER, 0,
						 ext, &ext_size,
						 &critical) < 0 ||
	    !critical)
		goto cleanup;

	reason = NULL;
	if (acme_write_file(file, msg->cert.data, msg->cert.len, 0600, NULL) <
	    0) {
		acme_mlog(s, vhost, LOG_ERR, "cannot write %s: %s", file,
			  strerror(errno));
		goto cleanup;
	}
	ok = true;

cleanup:
	if (reason != NULL)
		acme_mlog(s, vhost, LOG_ERR,
			  "refusing the helper's challenge certificate: %s",
			  reason);
	if (crt != NULL)
		gnutls_x509_crt_deinit(crt);
	talloc_free(file);
	return ok;
}

/* The helper hands over the chain the authority issued. It replaces the
 * vhost's certificate file provided that the server will be able to use
 * it: it loads the way server-cert is loaded, is for our key and names
 * every acme-requested-domain.
 */
static bool acme_handle_cert(main_server_st *s, vhost_cfg_st *vhost,
			     const AcmeCertMsg *msg)
{
	struct static_cfg_st *sc = &vhost->static_config;
	gnutls_x509_crt_t crt = NULL;
	const char *reason = NULL;
	struct stat st;
	unsigned int i;
	bool ok = false;

	if (acme_import_ours(s, vhost, &msg->chain, &crt, &reason) < 0)
		goto cleanup;

	reason = "it does not name every acme-requested-domain";
	for (i = 0; i < sc->acme_domain_size; i++) {
		if (!gnutls_x509_crt_check_hostname(crt, sc->acme_domain[i]))
			goto cleanup;
	}

	reason = NULL;
	if (stat(sc->cert[0], &st) == -1 ||
	    acme_write_file(sc->cert[0], msg->chain.data, msg->chain.len, 0,
			    &st) < 0) {
		acme_mlog(s, vhost, LOG_ERR, "cannot write %s: %s", sc->cert[0],
			  strerror(errno));
		goto cleanup;
	}

	acme_mlog(s, vhost, LOG_NOTICE, "installed a new certificate in %s",
		  sc->cert[0]);
	ok = true;

cleanup:
	if (reason != NULL)
		acme_mlog(s, vhost, LOG_ERR,
			  "not installing the issued certificate: %s", reason);
	if (crt != NULL)
		gnutls_x509_crt_deinit(crt);
	return ok;
}

static void acme_close_helper_fd(void)
{
	if (acme_fd == -1)
		return;

	ev_io_stop(acme_loop, &acme_io_watcher);
	close(acme_fd);
	acme_fd = -1;
}

/* A helper that does not keep to the protocol is not heard any further */
static void acme_drop_helper(main_server_st *s, const char *why)
{
	acme_mlog(s, acme_running->vhost, LOG_ERR, "stopping the helper: %s",
		  why);
	acme_close_helper_fd();
	kill(acme_pid, SIGKILL);
}

static void acme_io_watcher_cb(struct ev_loop *loop, ev_io *w, int revents)
{
	main_server_st *s = ev_userdata(loop);
	vhost_cfg_st *vhost = acme_running->vhost;
	AcmeReplyMsg reply = ACME_REPLY_MSG__INIT;
	AcmeChallengeMsg *challenge;
	AcmeCertMsg *cert;
	uint8_t *raw = NULL;
	uint8_t cmd;
	int ret;

	PROTOBUF_ALLOCATOR(pa, s);

	ret = recv_msg_headers(acme_fd, &cmd, ACME_MSG_TIMEOUT);
	if (ret < 0) {
		/* the helper is done, or was killed */
		acme_close_helper_fd();
		return;
	}

	/* a name is set and withdrawn once, and one chain is handed over */
	if (ret == 0 || ret > ACME_MAX_MSG ||
	    ++acme_msgs > ((2 * vhost->static_config.acme_domain_size) + 1)) {
		acme_drop_helper(s, "unexpected message");
		return;
	}

	raw = talloc_size(s, ret);
	if (raw == NULL ||
	    force_read_timeout(acme_fd, raw, ret, ACME_MSG_TIMEOUT) != ret) {
		acme_drop_helper(s, "incomplete message");
		goto cleanup;
	}

	switch (cmd) {
	case CMD_ACME_CHALLENGE:
		challenge = acme_challenge_msg__unpack(&pa, ret, raw);
		if (challenge == NULL)
			break;
		reply.accepted = acme_handle_challenge(s, vhost, challenge);
		acme_challenge_msg__free_unpacked(challenge, &pa);
		goto reply;
	case CMD_ACME_CERT:
		cert = acme_cert_msg__unpack(&pa, ret, raw);
		if (cert == NULL)
			break;
		reply.accepted = acme_handle_cert(s, vhost, cert);
		acme_cert_msg__free_unpacked(cert, &pa);
		if (reply.accepted)
			acme_installed = true;
		goto reply;
	default:
		break;
	}

	acme_drop_helper(s, "malformed message");
	goto cleanup;

reply:
	if (send_msg(s, acme_fd, CMD_ACME_REPLY, &reply,
		     (pack_size_func)acme_reply_msg__get_packed_size,
		     (pack_func)acme_reply_msg__pack) < 0)
		acme_drop_helper(s, "cannot reply");

cleanup:
	talloc_free(raw);
}

static void acme_kill_watcher_cb(struct ev_loop *loop, ev_timer *w, int revents)
{
	acme_drop_helper(ev_userdata(loop), "it runs for too long");
}

/* Backs off after a failed attempt, as authorities limit failed
 * validations.
 */
static void acme_attempt_failed(main_server_st *s, acme_vhost_st *av)
{
	unsigned int delay = ACME_RETRY_MIN;

	if (av->failures < 5)
		delay <<= av->failures;
	if (delay > ACME_RETRY_MAX)
		delay = ACME_RETRY_MAX;
	av->failures++;
	av->next_attempt = time(NULL) + delay;

	acme_mlog(s, av->vhost, LOG_WARNING,
		  "no certificate was obtained; next attempt in %u minutes",
		  delay / 60);
}

/* Whether the certificate in the vhost's server-cert is to be replaced: it
 * is self-signed (the one ocserv is first started with), lacks a name of
 * acme-requested-domain, or is in the last part of its lifetime.
 */
static bool acme_cert_is_due(main_server_st *s, vhost_cfg_st *vhost)
{
	struct static_cfg_st *sc = &vhost->static_config;
	uint8_t id[ACME_KEY_ID_SIZE];
	size_t id_size = sizeof(id);
	gnutls_datum_t data = { NULL, 0 };
	gnutls_x509_crt_t crt = NULL;
	time_t now = time(NULL), start, end;
	bool due = false;
	unsigned int i;
	int ret;

	ret = gnutls_load_file(sc->cert[0], &data);
	if (ret >= 0)
		ret = acme_import(s, &data, &crt, id, &id_size);
	gnutls_free(data.data);
	if (ret < 0) {
		acme_mlog(s, vhost, LOG_ERR, "cannot read %s: %s", sc->cert[0],
			  gnutls_strerror(ret));
		return false;
	}

	start = gnutls_x509_crt_get_activation_time(crt);
	end = gnutls_x509_crt_get_expiration_time(crt);
	if (gnutls_x509_crt_check_issuer(crt, crt) != 0 ||
	    (end - now) < ((end - start) / ACME_RENEW_FRACTION))
		due = true;
	for (i = 0; !due && i < sc->acme_domain_size; i++)
		due = !gnutls_x509_crt_check_hostname(crt, sc->acme_domain[i]);

	gnutls_x509_crt_deinit(crt);
	return due;
}

static void acme_child_watcher_cb(struct ev_loop *loop, ev_child *w,
				  int revents)
{
	main_server_st *s = ev_userdata(loop);
	acme_vhost_st *av = acme_running;

	ev_child_stop(loop, w);
	ev_timer_stop(loop, &acme_kill_watcher);
	acme_close_helper_fd();
	acme_clear_challenges(s, av->vhost);
	acme_running = NULL;

	if (acme_installed) {
		av->failures = 0;
		av->next_attempt = time(NULL) + ACME_RETRY_MIN;
		/* workers are handed the certificate that was read at the
		 * last (re)load of the configuration */
		ev_feed_signal_event(loop, SIGHUP);
	} else {
		acme_attempt_failed(s, av);
	}

	acme_check(s);
}

/* The account key is an ECDSA P-256 key kept in acme-state-dir, and is
 * created on first use. The helper is sent it in PEM.
 */
static int acme_load_account_key(main_server_st *s, vhost_cfg_st *vhost,
				 gnutls_datum_t *pem)
{
	gnutls_datum_t data = { NULL, 0 };
	gnutls_x509_privkey_t xkey = NULL;
	bool created = false;
	int ret = -1, gret;
	char *file;

	file = talloc_asprintf(s, "%s/account.key",
			       vhost->static_config.acme_state_dir);
	if (file == NULL)
		return -1;

	gret = gnutls_x509_privkey_init(&xkey);
	if (gret >= 0 && access(file, F_OK) == 0) {
		gret = gnutls_load_file(file, &data);
		if (gret >= 0)
			gret = gnutls_x509_privkey_import2(
				xkey, &data, GNUTLS_X509_FMT_PEM, NULL, 0);
	} else if (gret >= 0) {
		gret = gnutls_x509_privkey_generate(
			xkey, GNUTLS_PK_ECDSA,
			GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
		created = true;
	}
	if (gret >= 0)
		gret = gnutls_x509_privkey_export2_pkcs8(
			xkey, GNUTLS_X509_FMT_PEM, NULL, GNUTLS_PKCS_PLAIN,
			pem);
	if (gret < 0) {
		acme_mlog(s, vhost, LOG_ERR,
			  "cannot use the account key %s: %s", file,
			  gnutls_strerror(gret));
		goto cleanup;
	}

	if (created &&
	    acme_write_file(file, pem->data, pem->size, 0600, NULL) < 0) {
		acme_mlog(s, vhost, LOG_ERR, "cannot write %s: %s", file,
			  strerror(errno));
		goto cleanup;
	}
	ret = 0;

cleanup:
	if (xkey != NULL)
		gnutls_x509_privkey_deinit(xkey);
	gnutls_free(data.data);
	talloc_free(file);
	return ret;
}

/* The public key, in DER, of the certificate the vhost has now. The new
 * certificate is for the same key, which only sec-mod holds.
 */
static int acme_server_pubkey(main_server_st *s, vhost_cfg_st *vhost,
			      gnutls_datum_t *der)
{
	const char *file = vhost->static_config.cert[0];
	uint8_t id[ACME_KEY_ID_SIZE];
	size_t id_size = sizeof(id);
	gnutls_datum_t data = { NULL, 0 };
	gnutls_x509_crt_t crt = NULL;
	gnutls_pubkey_t pubkey = NULL;
	int ret;

	ret = gnutls_load_file(file, &data);
	if (ret >= 0)
		ret = acme_import(s, &data, &crt, id, &id_size);
	gnutls_free(data.data);
	if (ret >= 0)
		ret = gnutls_pubkey_init(&pubkey);
	if (ret >= 0)
		ret = gnutls_pubkey_import_x509(pubkey, crt, 0);
	if (ret >= 0)
		ret = gnutls_pubkey_export2(pubkey, GNUTLS_X509_FMT_DER, der);
	if (ret < 0)
		acme_mlog(s, vhost, LOG_ERR,
			  "cannot use the certificate in %s: %s", file,
			  gnutls_strerror(ret));

	if (pubkey != NULL)
		gnutls_pubkey_deinit(pubkey);
	if (crt != NULL)
		gnutls_x509_crt_deinit(crt);
	return ret;
}

/* Tells the helper what to obtain. The helper reads no configuration and
 * no file of the server: what needs main's privileges is read here.
 */
static int acme_send_startup(main_server_st *s, vhost_cfg_st *vhost, int fd)
{
	struct static_cfg_st *sc = &vhost->static_config;
	struct static_cfg_st *gc = GETSCONFIG(s);
	AcmeStartupMsg msg = ACME_STARTUP_MSG__INIT;
	gnutls_datum_t key = { NULL, 0 }, pubkey = { NULL, 0 };
	int ret = -1;

	if (acme_load_account_key(s, vhost, &key) < 0 ||
	    acme_server_pubkey(s, vhost, &pubkey) < 0)
		goto cleanup;

	msg.url = sc->acme_url;
	msg.n_domain = sc->acme_domain_size;
	msg.domain = sc->acme_domain;
	msg.contact = sc->acme_contact;
	msg.ca_file = sc->acme_ca_file;
	msg.vhost = vhost->name;
	msg.account_key.data = key.data;
	msg.account_key.len = key.size;
	msg.server_pubkey.data = pubkey.data;
	msg.server_pubkey.len = pubkey.size;
	msg.secmod_socket = s->sec_mod_instances[0].full_socket_file;
	if (gc->uid != (uid_t)-1) {
		msg.has_uid = 1;
		msg.uid = gc->uid;
	}
	if (gc->gid != (gid_t)-1) {
		msg.has_gid = 1;
		msg.gid = gc->gid;
	}
	if (GETRCONFIG(s)->isolate != 0)
		msg.isolate = 1;
	if (gc->pr_dumpable == 1)
		msg.traceable = 1;
	msg.log_level = gc->log_level;
	if (gc->syslog)
		msg.syslog = 1;
	if (gc->log_stderr)
		msg.log_stderr = 1;
	msg.syslog_facility = gc->syslog_facility;

	ret = send_msg(s, fd, CMD_ACME_STARTUP, &msg,
		       (pack_size_func)acme_startup_msg__get_packed_size,
		       (pack_func)acme_startup_msg__pack);
	if (ret < 0)
		acme_mlog(s, vhost, LOG_ERR,
			  "cannot send the startup message to the helper");

cleanup:
	gnutls_free(key.data);
	gnutls_free(pubkey.data);
	return ret;
}

/* The file ocserv runs from; the helper is installed next to it, as
 * ocserv-worker is.
 */
#if defined(PROC_FS_SUPPORTED)
static int acme_self_path(char *exe, size_t size)
{
	ssize_t len = readlink("/proc/self/exe", exe, size - 1);

	if (len == -1)
		return -1;
	exe[len] = 0;
	return 0;
}
#else
static int acme_self_path(char *exe, size_t size)
{
	if (strlcpy(exe, worker_argv[0], size) >= size) {
		errno = ENAMETOOLONG;
		return -1;
	}
	return 0;
}
#endif /* PROC_FS_SUPPORTED */

/* In the child: becomes the helper, which is left the socket to main as
 * its standard input and nothing else of main. Does not return.
 */
static void acme_exec_helper(main_server_st *s, vhost_cfg_st *vhost, int fd)
{
	char exe[_POSIX_PATH_MAX], path[_POSIX_PATH_MAX] = PACKAGE "-acme";
	char *argv[] = { path, NULL };
	int i, sock;

	/* what main keeps open across an exec, for its workers */
	clear_lists(s);
	if (s->top_fd != -1)
		close(s->top_fd);
	for (i = 0; i < s->sec_mod_instance_count; i++) {
		close(s->sec_mod_instances[i].sec_mod_fd);
		close(s->sec_mod_instances[i].sec_mod_fd_sync);
	}
	snapshot_terminate(config_snapshot);
	kill_on_parent_kill(SIGTERM);

	/* main closes its standard input and output at start, so these
	 * numbers may be anything it opened since */
	sock = fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
	if (sock == -1 || dup2(sock, STDIN_FILENO) == -1)
		goto fail;
	if (fd != STDIN_FILENO)
		close(fd);
	close(STDOUT_FILENO);
	/* the lowest free number is now that of the standard output */
	if (open("/dev/null", O_RDWR) != STDOUT_FILENO)
		goto fail;

	if (acme_self_path(exe, sizeof(exe)) < 0)
		goto fail;
	errno = ENAMETOOLONG;
	if (snprintf(path, sizeof(path), "%s-acme", exe) >= (int)sizeof(path))
		goto fail;

	execv(path, argv);

fail:
	acme_mlog(s, vhost, LOG_ERR, "cannot run the helper %s: %s", path,
		  strerror(errno));
	exit(EXIT_FAILURE);
}

static void acme_spawn(main_server_st *s, acme_vhost_st *av)
{
	int fds[2];
	pid_t pid;

	if (acme_make_state_dir(s, av->vhost) < 0) {
		acme_attempt_failed(s, av);
		return;
	}
	acme_clear_challenges(s, av->vhost);

	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == -1) {
		acme_mlog(s, av->vhost, LOG_ERR, "socketpair failed: %s",
			  strerror(errno));
		return;
	}

	/* the message waits in the socket for the helper to read it */
	if (acme_send_startup(s, av->vhost, fds[0]) < 0) {
		close(fds[0]);
		close(fds[1]);
		acme_attempt_failed(s, av);
		return;
	}

	pid = fork();
	if (pid == -1) {
		acme_mlog(s, av->vhost, LOG_ERR, "fork failed: %s",
			  strerror(errno));
		close(fds[0]);
		close(fds[1]);
		return;
	}

	if (pid == 0) { /* child */
		sigprocmask(SIG_SETMASK, &sig_default_set, NULL);
		close(fds[0]);
		acme_exec_helper(s, av->vhost, fds[1]);
	}

	close(fds[1]);
	set_cloexec_flag(fds[0], 1);

	acme_mlog(s, av->vhost, LOG_INFO,
		  "requesting a certificate (helper pid %u)",
		  (unsigned int)pid);
	acme_running = av;
	acme_pid = pid;
	acme_fd = fds[0];
	acme_msgs = 0;
	acme_installed = false;

	ev_child_init(&acme_child_watcher, acme_child_watcher_cb, pid, 0);
	ev_child_start(acme_loop, &acme_child_watcher);
	ev_io_init(&acme_io_watcher, acme_io_watcher_cb, acme_fd, EV_READ);
	ev_io_start(acme_loop, &acme_io_watcher);
	ev_timer_init(&acme_kill_watcher, acme_kill_watcher_cb, ACME_KILL_DELAY,
		      0.);
	ev_timer_start(acme_loop, &acme_kill_watcher);
}

void acme_check(main_server_st *s)
{
	acme_vhost_st *av = NULL;
	time_t now = time(NULL);

	if (acme_loop == NULL || acme_running != NULL)
		return;

	list_for_each(&acme_vhosts, av, list)
	{
		if (now < av->next_attempt || !acme_cert_is_due(s, av->vhost))
			continue;

		acme_spawn(s, av);
		return;
	}
}

static void acme_start_watcher_cb(struct ev_loop *loop, ev_timer *w,
				  int revents)
{
	acme_check(ev_userdata(loop));
}

void acme_init(main_server_st *s, struct ev_loop *loop)
{
	vhost_cfg_st *vhost = NULL;
	acme_vhost_st *av = NULL, *other = NULL;

	list_head_init(&acme_vhosts);

	list_for_each(s->vconfig, vhost, list)
	{
		if (vhost->static_config.acme_url == NULL)
			continue;

		/* a vhost that inherits the certificate of another is
		 * served by the other's acme-requested-domain */
		list_for_each(&acme_vhosts, other, list)
		{
			if (strcmp(other->vhost->static_config.cert[0],
				   vhost->static_config.cert[0]) != 0)
				continue;
			mslog(s, NULL, LOG_ERR,
			      "%sacme: %s is already managed for another vhost; list all its names in that vhost's acme-requested-domain",
			      PREFIX_VHOST(vhost),
			      vhost->static_config.cert[0]);
			exit(EXIT_FAILURE);
		}

		av = talloc_zero(s, acme_vhost_st);
		if (av == NULL) {
			mslog(s, NULL, LOG_ERR, "memory error");
			exit(EXIT_FAILURE);
		}
		av->vhost = vhost;
		list_add_tail(&acme_vhosts, &av->list);
	}

	if (list_empty(&acme_vhosts))
		return;

	acme_loop = loop;
	ev_timer_init(&acme_start_watcher, acme_start_watcher_cb,
		      ACME_START_DELAY, 0.);
	ev_timer_start(loop, &acme_start_watcher);
}
