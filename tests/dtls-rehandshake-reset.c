/*
 * Copyright (C) 2026 Pavel Lavrukhin
 *
 * This file is part of ocserv.
 *
 * ocserv is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or (at
 * your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Unit tests for REQ-WORKER-NET-015 (#807):
 * - dtls_stop() and setup_dtls_connection() reset last_dtls_rehandshake.
 * - Direct replacement of an active DTLS session resets last_dtls_rehandshake.
 * - Failed setup_dtls_connection() preserves last_dtls_rehandshake and fd.
 * - dtls_set_socket() (UDP roaming) preserves last_dtls_rehandshake.
 * - Same-session rehandshakes before rekey_time / 2 are rejected.
 */

#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "worker.h"

static void dummy_io_cb(EV_P_ ev_io *w, int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

static int make_udp_socket(void)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);

	if (fd < 0) {
		fprintf(stderr, "socket(AF_INET, SOCK_DGRAM) failed: %s\n",
			strerror(errno));
		return -1;
	}
	return fd;
}

static void init_test_worker(struct worker_st *ws, struct vhost_cfg_st *vhost,
			     ReloadableConfig *cfg, GroupCfgSt *user_cfg,
			     struct dtls_ciphersuite_st *cs)
{
	memset(ws, 0, sizeof(*ws));
	memset(vhost, 0, sizeof(*vhost));
	reloadable_config__init(cfg);
	group_cfg_st__init(user_cfg);

	cfg->dtls_legacy = 1;
	cfg->rekey_time = 600;
	cfg->output_buffer = 0;

	vhost->config = cfg;

	ws->vhost = vhost;
	ws->user_config = user_cfg;
	ws->adv_link_mtu = 1400;
	ws->link_mtu = 1400;

	memset(cs, 0, sizeof(*cs));
	cs->gnutls_name = "NORMAL:+VERS-DTLS1.2";
	cs->gnutls_version = GNUTLS_DTLS1_2;
	cs->gnutls_kx = GNUTLS_KX_RSA;
	cs->gnutls_cipher = GNUTLS_CIPHER_AES_128_GCM;
	cs->gnutls_mac = GNUTLS_MAC_AEAD;
	ws->req.selected_ciphersuite = cs;
	ws->req.use_psk = 0;

	ws->dtls[0].dtls_tptr.fd = -1;
	ws->dtls[1].dtls_tptr.fd = -1;
	ev_io_init(&ws->dtls[0].io, dummy_io_cb, -1, EV_READ);
	ev_io_init(&ws->dtls[1].io, dummy_io_cb, -1, EV_READ);
}

int main(void)
{
	struct worker_st *ws = NULL;
	struct vhost_cfg_st vhost = { 0 };
	ReloadableConfig cfg;
	GroupCfgSt user_cfg;
	struct dtls_ciphersuite_st cs;
	struct dtls_st *dtls = NULL;
	int fd1, fd2, ret;
	int gnutls_inited = 0;
	int status = EXIT_FAILURE;

	if (gnutls_global_init() < 0) {
		fprintf(stderr, "gnutls_global_init failed\n");
		goto cleanup;
	}
	gnutls_inited = 1;

	worker_loop = ev_loop_new(EVFLAG_AUTO);
	if (worker_loop == NULL) {
		fprintf(stderr, "ev_loop_new failed\n");
		goto cleanup;
	}

	ws = talloc_zero(NULL, struct worker_st);
	if (ws == NULL) {
		fprintf(stderr, "talloc_zero(worker_st) failed\n");
		goto cleanup;
	}

	init_test_worker(ws, &vhost, &cfg, &user_cfg, &cs);
	if (gnutls_certificate_allocate_credentials(&vhost.creds.xcred) < 0) {
		fprintf(stderr,
			"gnutls_certificate_allocate_credentials failed\n");
		goto cleanup;
	}
	dtls = &ws->dtls[0];

	/* 1. Positive: dtls_stop() clears last_dtls_rehandshake. */
	dtls->dtls_tptr.fd = make_udp_socket();
	if (dtls->dtls_tptr.fd < 0)
		goto cleanup;
	dtls->last_dtls_rehandshake = 1000;
	dtls_stop(dtls);
	if (dtls->last_dtls_rehandshake != 0) {
		fprintf(stderr, "FAIL(1): dtls_stop left ts=%lld\n",
			(long long)dtls->last_dtls_rehandshake);
		goto cleanup;
	}

	/* 2. Positive: setup_dtls_connection() after dtls_stop(). */
	dtls->dtls_tptr.fd = make_udp_socket();
	if (dtls->dtls_tptr.fd < 0)
		goto cleanup;
	dtls->last_dtls_rehandshake = 1000;
	ret = setup_dtls_connection(ws, dtls);
	if (ret != 0) {
		fprintf(stderr, "FAIL(2): setup_dtls_connection=%d\n", ret);
		goto cleanup;
	}
	if ((dtls->last_dtls_rehandshake != 0) ||
	    (dtls->dtls_session == NULL)) {
		fprintf(stderr, "FAIL(2): unexpected ts=%lld session=%p\n",
			(long long)dtls->last_dtls_rehandshake,
			(void *)dtls->dtls_session);
		goto cleanup;
	}
	if (dtls_rehandshake_too_soon(dtls, 1005, cfg.rekey_time) != 0) {
		fprintf(stderr,
			"FAIL(2): new session rejected first rehandshake\n");
		goto cleanup;
	}

	/* 3. Positive: replacing an active DTLS session clears ts. */
	dtls->last_dtls_rehandshake = 1000;
	ret = setup_dtls_connection(ws, dtls);
	if (ret != 0) {
		fprintf(stderr, "FAIL(3): active replacement failed: %d\n",
			ret);
		goto cleanup;
	}
	if ((dtls->last_dtls_rehandshake != 0) ||
	    (dtls->dtls_session == NULL)) {
		fprintf(stderr, "FAIL(3): active replacement left ts=%lld\n",
			(long long)dtls->last_dtls_rehandshake);
		goto cleanup;
	}
	if (dtls_rehandshake_too_soon(dtls, 1005, cfg.rekey_time) != 0) {
		fprintf(stderr,
			"FAIL(3): replaced session rejected rehandshake\n");
		goto cleanup;
	}

	/* 4. Negative: same-session rate limit around rekey_time / 2. */
	dtls->last_dtls_rehandshake = 1000;
	if (dtls_rehandshake_too_soon(dtls, 1000 + 299, cfg.rekey_time) == 0) {
		fprintf(stderr,
			"FAIL(4): rehandshake at 299s was not rejected\n");
		goto cleanup;
	}
	if (dtls_rehandshake_too_soon(dtls, 1000 + 300, cfg.rekey_time) != 0) {
		fprintf(stderr, "FAIL(4): rehandshake at 300s was rejected\n");
		goto cleanup;
	}

	/* 5. Negative: UDP roaming preserves last_dtls_rehandshake. */
	fd2 = make_udp_socket();
	if (fd2 < 0)
		goto cleanup;
	dtls_set_socket(dtls, fd2, NULL);
	if (dtls->last_dtls_rehandshake != 1000) {
		fprintf(stderr, "FAIL(5): dtls_set_socket altered ts=%lld\n",
			(long long)dtls->last_dtls_rehandshake);
		goto cleanup;
	}
	if (dtls_rehandshake_too_soon(dtls, 1005, cfg.rekey_time) == 0) {
		fprintf(stderr,
			"FAIL(5): roaming bypassed rehandshake rate limit\n");
		goto cleanup;
	}

	/* 6. Negative: failed setup_dtls_connection() preserves state. */
	cfg.dtls_legacy = 0;
	fd1 = dtls->dtls_tptr.fd;
	ret = setup_dtls_connection(ws, dtls);
	if (ret != -1) {
		fprintf(stderr, "FAIL(6): expected setup failure, got %d\n",
			ret);
		goto cleanup;
	}
	if ((dtls->last_dtls_rehandshake != 1000) ||
	    (dtls->dtls_tptr.fd != fd1)) {
		fprintf(stderr, "FAIL(6): failed setup mutated ts=%lld fd=%d\n",
			(long long)dtls->last_dtls_rehandshake,
			dtls->dtls_tptr.fd);
		goto cleanup;
	}

	printf("dtls-rehandshake-reset: all 6 checks passed\n");
	status = EXIT_SUCCESS;

cleanup:
	if (dtls != NULL)
		dtls_stop(dtls);
	if (ws != NULL)
		talloc_free(ws);
	if (vhost.creds.xcred != NULL)
		gnutls_certificate_free_credentials(vhost.creds.xcred);
	if (worker_loop != NULL)
		ev_loop_destroy(worker_loop);
	if (gnutls_inited)
		gnutls_global_deinit();
	return status;
}
