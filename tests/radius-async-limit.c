/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include "vpn.h"
#include "radius-async.h"

static void complete(void *data, int status, radcli_code code,
		     radcli_avp_list *pairs)
{
	unsigned int *callbacks = data;

	(*callbacks)++;
	radcli_avp_list_free(pairs);
}

static int packet(int fd, int expected)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	unsigned char buffer[4096];
	int ret = poll(&pfd, 1, expected ? 1000 : 0);

	if ((expected && ret != 1) || (!expected && ret != 0)) {
		fprintf(stderr, "FAIL: expected packet=%d, poll returned %d\n",
			expected, ret);
		return -1;
	}
	if (expected && recv(fd, buffer, sizeof(buffer), 0) < 20) {
		fprintf(stderr, "FAIL: incomplete RADIUS request\n");
		return -1;
	}
	return 0;
}

typedef struct cancel_pair_st {
	radius_request_st *second;
	struct ev_loop *loop;
	unsigned int callbacks;
} cancel_pair_st;

/* Completing one operation may destroy another pending operation, for
 * example when a worker disappears. Dispatch must not retain that node. */
static void cancel_next(void *data, int status, radcli_code code,
			radcli_avp_list *pairs)
{
	cancel_pair_st *pair = data;

	pair->callbacks++;
	radius_async_cancel(pair->second);
	pair->second = NULL;
	radcli_avp_list_free(pairs);
	ev_break(pair->loop, EVBREAK_ALL);
}

/* A broken timeout or a cancelled request completing is a test failure,
 * rather than an unbounded wait for the enclosing test runner. */
static void deadline(EV_P_ ev_timer *timer, int revents)
{
	ev_break(EV_A_ EVBREAK_ALL);
}

static int cancel_during_completion(struct radius_vhost_ctx *ctx, void *pool,
				    struct ev_loop *loop,
				    radcli_avp_list *attrs)
{
	cancel_pair_st pair = { .loop = loop };
	radius_request_st *first = NULL;
	unsigned int unexpected = 0;
	ev_timer timer;
	int ret = 1;

	/* With no answering peer, both requests expire. The first callback
	 * cancels the second before dispatch is allowed to inspect it again. */
	if (radius_async_submit(ctx, pool, loop, RADCLI_CODE_ACCESS_REQUEST,
				false, attrs, cancel_next, &pair,
				&first) != ERR_AUTH_PENDING ||
	    radius_async_submit(ctx, pool, loop, RADCLI_CODE_ACCESS_REQUEST,
				false, attrs, complete, &unexpected,
				&pair.second) != ERR_AUTH_PENDING) {
		fprintf(stderr, "FAIL: could not submit cancellation pair\n");
		return 1;
	}
	ev_timer_init(&timer, deadline, 20., 0.);
	ev_timer_start(loop, &timer);
	ev_run(loop, 0);
	ev_timer_stop(loop, &timer);
	if (pair.callbacks == 1 && unexpected == 0)
		ret = 0;
	else
		fprintf(stderr,
			"FAIL: completion/cancel callbacks %u/%u, expected 1/0\n",
			pair.callbacks, unexpected);
	return ret;
}

int main(int argc, char **argv)
{
	struct radius_vhost_ctx auth = { 0 }, acct = { 0 };
	radius_request_st *requests[256] = { 0 }, *extra = NULL;
	struct sockaddr_in address = { .sin_family = AF_INET };
	struct ev_loop *loop = ev_loop_new(0);
	void *pool = talloc_new(NULL);
	radcli_avp_list *attrs = radcli_avp_list_new();
	unsigned int i, callbacks = 0;
	int fd = -1, ret = 1, submitted;

	if (argc != 4 || pool == NULL || loop == NULL) {
		fprintf(stderr, "FAIL: expected config, address, port\n");
		goto cleanup;
	}
	address.sin_port = htons(atoi(argv[3]));
	if (inet_pton(AF_INET, argv[2], &address.sin_addr) != 1)
		goto cleanup;
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0 || bind(fd, (struct sockaddr *)&address, sizeof(address))) {
		perror("FAIL: bind test RADIUS socket");
		goto cleanup;
	}
	/* Load the same built-in attributes and site additions as sec-mod. */
	auth.rh = radcli_ctx_read_config(argv[1], 0);
	acct.rh = radcli_ctx_read_config(argv[1], 0);
	if (auth.rh == NULL || acct.rh == NULL || attrs == NULL ||
	    radcli_avp_add_str_by_num(attrs, auth.rh, PW_USER_NAME, 0,
				      "limit") < 0) {
		fprintf(stderr,
			"FAIL: create RADIUS test contexts/attributes\n");
		goto cleanup;
	}
	for (i = 0; i < ARRAY_SIZE(requests); i++) {
		submitted = radius_async_submit(&auth, pool, loop,
						RADCLI_CODE_ACCESS_REQUEST,
						false, attrs, complete,
						&callbacks, &requests[i]);
		if (submitted != ERR_AUTH_PENDING || packet(fd, 1) < 0) {
			fprintf(stderr, "FAIL: request %u returned %d\n", i,
				submitted);
			goto cleanup;
		}
	}
	submitted = radius_async_submit(&auth, pool, loop,
					RADCLI_CODE_ACCESS_REQUEST, false,
					attrs, complete, &callbacks, &extra);
	if (submitted != ERR_AUTH_UNAVAILABLE || extra != NULL ||
	    packet(fd, 0) < 0) {
		fprintf(stderr,
			"FAIL: request 257 was not rejected immediately\n");
		goto cleanup;
	}

	/* A separate accounting context has an independent Identifier space. */
	submitted = radius_async_submit(&acct, pool, loop,
					RADCLI_CODE_ACCOUNTING_REQUEST, false,
					attrs, complete, &callbacks, &extra);
	if (submitted != ERR_AUTH_PENDING || packet(fd, 1) < 0) {
		fprintf(stderr,
			"FAIL: full authentication context blocked accounting\n");
		goto cleanup;
	}
	radius_async_cancel(extra);
	extra = NULL;
	radius_async_cancel(requests[0]);
	requests[0] = NULL;
	submitted = radius_async_submit(&auth, pool, loop,
					RADCLI_CODE_ACCESS_REQUEST, false,
					attrs, complete, &callbacks, &extra);
	if (submitted != ERR_AUTH_PENDING || packet(fd, 1) < 0) {
		fprintf(stderr,
			"FAIL: cancellation did not release capacity\n");
		goto cleanup;
	}
	/* Reuse the context after releasing the capacity test's requests. */
	talloc_free(pool);
	pool = talloc_new(NULL);
	if (pool == NULL)
		goto cleanup;
	ret = cancel_during_completion(&auth, pool, loop, attrs);
	if (ret)
		goto cleanup;
	/* Context teardown must not invalidate an opaque handle retained by
	 * its owner. Later cancellation is silent, even though transport and
	 * its dictionary have already gone away. */
	if (radius_async_submit(&auth, pool, loop, RADCLI_CODE_ACCESS_REQUEST,
				false, attrs, complete, &callbacks,
				&extra) != ERR_AUTH_PENDING) {
		fprintf(stderr,
			"FAIL: could not submit context teardown request\n");
		ret = 1;
		goto cleanup;
	}
	radius_async_deinit(&auth);
	radius_async_cancel(extra);
	extra = NULL;
cleanup:
	/* Freeing request owners must cancel every operation before the
	 * library contexts and loop disappear, without completion callbacks. */
	talloc_free(pool);
	if (callbacks != 0) {
		fprintf(stderr, "FAIL: cancellation invoked %u callbacks\n",
			callbacks);
		ret = 1;
	}
	radcli_avp_list_free(attrs);
	if (auth.rh != NULL)
		radius_async_deinit(&auth);
	if (acct.rh != NULL)
		radius_async_deinit(&acct);
	if (fd >= 0)
		close(fd);
	if (loop != NULL)
		ev_loop_destroy(loop);
	return ret;
}
