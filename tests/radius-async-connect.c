/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "sec-mod-acct.h"
#include "acct/radius.h"
#include "auth/radius.h"
#include "radius-async.h"
#include "common-config.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <stdio.h>
#include <poll.h>

/* A listening peer deliberately never answers. Submission must return to
 * libev before the configured network timeout, including a new TCP session. */
static void complete(void *data, int result)
{
	unsigned int *callbacks = data;
	(*callbacks)++;
}

int main(int argc, char **argv)
{
	struct sockaddr_in address = { .sin_family = AF_INET };
	void *pool = talloc_new(NULL), *vctx = NULL, *auth = NULL,
	     *session = NULL;
	struct ev_loop *loop = ev_loop_new(0);
	radius_cfg_st config = { 0 };
	common_acct_info_st info = { 0 };
	unsigned char sid[SID_SIZE] = { 0 };
	unsigned int callbacks = 0;
	ev_tstamp before, elapsed;
	int fd = -1, accepted = -1, result = 1, submitted;

	/* A login alone would also pass if ocserv ignored the external file.
	 * Verify that the initialized backend retains the site's definition. */
	if (argc == 3 && strcmp(argv[1], "--dictionary") == 0) {
		config.config = argv[2];
		radius_auth_funcs.vhost_init(&auth, pool, &config);
		struct radius_vhost_ctx *backend = auth;
		const radcli_attr_def *site =
			radcli_dict_lookup(backend->rh, "Local-Example");
		result = !(site &&
			   site == radcli_dict_lookup_num(backend->rh, 245, 0));
		if (result)
			fprintf(stderr,
				"FAIL: site dictionary addition missing\n");
		goto cleanup;
	}
	bool close_first = argc == 5 && strcmp(argv[4], "--close-first") == 0;
	if ((argc != 4 && !close_first) || !pool || !loop) {
		fprintf(stderr, "FAIL: expected config, address, port\n");
		goto cleanup;
	}
	config.config = argv[1];
	address.sin_port = htons(atoi(argv[3]));
	fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0 || inet_pton(AF_INET, argv[2], &address.sin_addr) != 1 ||
	    bind(fd, (void *)&address, sizeof(address)) || listen(fd, 4)) {
		perror("FAIL: prepare silent TCP peer");
		goto cleanup;
	}
	radius_acct_funcs.vhost_init(&vctx, pool, &config);
	/* Both backends must load the built-in dictionary with or without
	 * the site extensions supplied by the wrapper. */
	radius_auth_funcs.vhost_init(&auth, pool, &config);
	strlcpy(info.username, "async-connect", sizeof(info.username));
	strlcpy(info.safe_id, "async-connect", sizeof(info.safe_id));
	before = ev_time();
	submitted = radius_acct_funcs.open_session_async(vctx, loop, &info, sid,
							 sizeof(sid), complete,
							 &callbacks, &session);
	elapsed = ev_time() - before;
	if (submitted != ERR_AUTH_PENDING || elapsed > 0.5) {
		fprintf(stderr,
			"FAIL: TCP Start returned %d in %.3fs; expected pending within 0.5s\n",
			submitted, elapsed);
		goto cleanup;
	}
	/* Cancelling the backend must not deliver a stale Start callback. */
	ev_now_update(loop);
	ev_tstamp deadline = ev_now(loop) + 3.;
	if (!close_first)
		radius_acct_funcs.shutdown(vctx, deadline);
	if (callbacks) {
		fprintf(stderr,
			"FAIL: cancelled Start delivered %u callbacks\n",
			callbacks);
		goto cleanup;
	}
	/* A shutdown Stop must survive its caller and reach a new TCP
	 * connection. Freeing the queued request immediately loses this packet. */
	stats_st stats = { 0 };
	unsigned char packet[4096];
	size_t used = 0, wanted = 4;
	struct pollfd ready = { .fd = fd, .events = POLLIN };
	radius_acct_funcs.close_session_async(
		session, &info, &stats, REASON_SERVER_DISCONNECT, !close_first);
	/* Cross the shutdown boundary before radcli can flush the normal Stop. */
	if (close_first)
		radius_acct_funcs.shutdown(vctx, deadline);
	session = NULL;
	before = ev_time();
	while (poll(&ready, 1, 0) != 1 && ev_time() - before < 1) {
		ev_run(loop, EVRUN_NOWAIT);
		usleep(1000);
	}
	if (poll(&ready, 1, 0) != 1 ||
	    (accepted = accept(fd, NULL, NULL)) < 0) {
		fprintf(stderr, "FAIL: shutdown Stop never connected\n");
		goto cleanup;
	}
	ready.fd = accepted;
	before = ev_time();
	/* TCP can split the header and payload. Bound every read by readiness
	 * and drive libev until one complete frame arrives or the test expires. */
	while (used < wanted && ev_time() - before < 1) {
		ev_run(loop, EVRUN_NOWAIT);
		if (poll(&ready, 1, 0) == 1) {
			ssize_t n =
				recv(accepted, packet + used, wanted - used, 0);
			if (n <= 0)
				break;
			used += n;
			if (used == 4) {
				wanted = ((size_t)packet[2] << 8) | packet[3];
				if (wanted < 20 || wanted > sizeof(packet))
					break;
			}
		}
		usleep(1000);
	}
	if (used < 20 || used != wanted || packet[0] != 4) {
		fprintf(stderr, "FAIL: shutdown discarded queued TCP Stop\n");
		goto cleanup;
	}
	/* Assert the accounting status, not merely the packet code: a stale
	 * Start must not be mistaken for the final Stop under test. */
	bool is_stop = false;
	for (size_t pos = 20; pos + 2 <= used; pos += packet[pos + 1]) {
		if (packet[pos + 1] < 2 || pos + packet[pos + 1] > used)
			break;
		if (packet[pos] == 40 && packet[pos + 1] == 6) {
			uint32_t status;
			memcpy(&status, packet + pos + 2, sizeof(status));
			is_stop = ntohl(status) == 2;
		}
	}
	if (!is_stop || callbacks) {
		fprintf(stderr, "FAIL: expected Stop with no Start callback\n");
		goto cleanup;
	}
	result = 0;
cleanup:
	if (accepted >= 0)
		close(accepted);
	if (auth)
		radius_auth_funcs.vhost_deinit(auth);
	if (vctx)
		radius_acct_funcs.vhost_deinit(vctx);
	talloc_free(pool);
	if (loop)
		ev_loop_destroy(loop);
	if (fd >= 0)
		close(fd);
	return result;
}
