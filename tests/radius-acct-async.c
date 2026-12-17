/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "sec-mod-acct.h"
#include "acct/radius.h"
#include "common-config.h"
#include "radius-peer.h"
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

static unsigned int completed;
static int last_result;

static void complete(void *data, int result)
{
	unsigned int *count = data;
	(*count)++;
	completed++;
	last_result = result;
}

static int receive_packet(int fd, unsigned char *packet,
			  struct sockaddr_in *remote, unsigned int status)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	socklen_t len = sizeof(*remote);
	int size, offset;
	uint32_t value;
	if (poll(&pfd, 1, 1000) != 1)
		return -1;
	size = recvfrom(fd, packet, 4096, 0, (void *)remote, &len);
	if (size < 20 || packet[0] != 4)
		return -1;
	for (offset = 20; offset + 2 <= size; offset += packet[offset + 1]) {
		if (packet[offset + 1] < 2 ||
		    offset + packet[offset + 1] > size)
			return -1;
		if (packet[offset] == 40 && packet[offset + 1] == 6) {
			memcpy(&value, packet + offset + 2, 4);
			return ntohl(value) == status ? size : -1;
		}
	}
	return -1;
}

/* Release this particular response after the caller has checked ordering. */
static void respond(int fd, unsigned char *request, struct sockaddr_in *remote)
{
	unsigned char reply[128];
	ssize_t len = radius_peer_reply(request, reply, sizeof(reply));
	if (len != 20 ||
	    sendto(fd, reply, len, 0, (void *)remote, sizeof(*remote)) != len) {
		fprintf(stderr,
			"FAIL: peer could not return Accounting-Response\n");
		exit(1);
	}
}

static void progress(struct ev_loop *loop)
{
	/* A bounded loop drives the real public backend and its socket/timer
	 * watchers; no private session representation is reproduced here. */
	for (unsigned int i = 0; i < 100; i++) {
		ev_run(loop, EVRUN_NOWAIT);
		usleep(1000);
	}
}

/* UINT32_MAX is a valid octet count. Keep absence and duplicates
 * distinct from every possible wire value, including zero. */
static bool integer_attr(const unsigned char *packet, int size,
			 unsigned int type, uint32_t expected)
{
	unsigned int count = 0;
	uint32_t value = 0;

	/* Count the complete AVPs so a second copy cannot hide a bad one. */
	for (int i = 20; i + 2 <= size && packet[i + 1] >= 2;
	     i += packet[i + 1]) {
		if (packet[i] != type)
			continue;
		if (packet[i + 1] != 6 || (i + 6) > size)
			return false;
		memcpy(&value, packet + i + 2, 4);
		count++;
	}
	if (count != 1 || ntohl(value) != expected) {
		fprintf(stderr,
			"FAIL: attribute %u expected once with value %u, got %u copies, value %u\n",
			type, expected, count, ntohl(value));
		return false;
	}
	return true;
}

struct counter_case_st {
	uint64_t bytes;
	uint32_t low, high;
};

/* Check both directions on the wire before acknowledging the report. */
static bool counters_match(const unsigned char *packet, int size,
			   const struct counter_case_st *input,
			   const struct counter_case_st *output)
{
	if (!integer_attr(packet, size, 42, input->low) ||
	    !integer_attr(packet, size, 52, input->high) ||
	    !integer_attr(packet, size, 43, output->low) ||
	    !integer_attr(packet, size, 53, output->high))
		return false;
	return true;
}

static bool string_attr(const unsigned char *packet, int size,
			unsigned int type, const char *expected)
{
	for (int i = 20; i + 2 <= size && packet[i + 1] >= 2;
	     i += packet[i + 1]) {
		if (packet[i] == type && i + packet[i + 1] <= size)
			return packet[i + 1] == strlen(expected) + 2 &&
			       memcmp(packet + i + 2, expected,
				      strlen(expected)) == 0;
	}
	return false;
}

static bool quiet(int fd)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	return poll(&pfd, 1, 50) == 0;
}

#define CHECK(condition, message)                               \
	do {                                                    \
		if (!(condition)) {                             \
			fprintf(stderr, "FAIL: %s\n", message); \
			goto cleanup;                           \
		}                                               \
	} while (0)

int main(int argc, char **argv)
{
	void *pool = talloc_new(NULL), *vctx = NULL, *a = NULL, *b = NULL;
	struct ev_loop *loop = ev_loop_new(0);
	radius_cfg_st config = { 0 };
	common_acct_info_st info = { 0 };
	stats_st stats = { .bytes_in = (1ULL << 32) + 1234, .bytes_out = 5678 };
	unsigned char sid[SID_SIZE] = { 0 }, packet_a[4096], packet_b[4096];
	struct sockaddr_in address = { .sin_family = AF_INET }, remote_a,
			   remote_b;
	unsigned int count_a = 0, count_b = 0;
	void *held[256] = { 0 }, *extra = NULL;
	int fd = -1, ret = 1, size;

	/* Each optional scenario runs independently with a fresh backend. */
	bool oneshot = false, counters = false;
	if (argc == 5) {
		if (strcmp(argv[4], "--oneshot") == 0)
			oneshot = true;
		else if (strcmp(argv[4], "--counters") == 0)
			counters = true;
	}
	CHECK((argc == 4 || oneshot || counters) && pool && loop,
	      "expected config, address, port");
	config.config = argv[1];
	address.sin_port = htons(atoi(argv[3]));
	CHECK(inet_pton(AF_INET, argv[2], &address.sin_addr) == 1,
	      "invalid address");
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	CHECK(fd >= 0 && bind(fd, (void *)&address, sizeof(address)) == 0,
	      "bind receiver");
	radius_acct_funcs.vhost_init(&vctx, pool, &config);
	strlcpy(info.username, "accounting-test", sizeof(info.username));
	/* Use different input and output totals so swapped attributes fail.
	 * Check the same snapshot in an acknowledged Interim and a final Stop. */
	if (counters) {
		static const struct counter_case_st cases[] = {
			{ 0, 0, 0 },
			{ UINT32_MAX, UINT32_MAX, 0 },
			{ 1ULL << 32, 0, 1 },
			/* Set every bit in both words to catch narrowing. */
			{ UINT64_MAX, UINT32_MAX, UINT32_MAX },
		};
		for (unsigned int i = 0; i < ARRAY_SIZE(cases); i++) {
			unsigned int j = (i + 1) % ARRAY_SIZE(cases);
			/* Start each pair on a distinct session before reporting traffic. */
			snprintf(info.safe_id, sizeof(info.safe_id),
				 "counters-%u", i);
			CHECK(radius_acct_funcs.open_session_async(
				      vctx, loop, &info, sid, SID_SIZE,
				      complete, &count_a,
				      &a) == ERR_AUTH_PENDING,
			      "counter Start not pending");
			CHECK(receive_packet(fd, packet_a, &remote_a, 1) > 0,
			      "missing counter Start");
			respond(fd, packet_a, &remote_a);
			progress(loop);
			CHECK(count_a == (i + 1) && last_result == 0,
			      "counter Start did not complete");

			/* Acknowledge the Interim so Stop cannot cancel it. */
			stats.bytes_in = cases[i].bytes;
			stats.bytes_out = cases[j].bytes;
			radius_acct_funcs.session_stats_async(a, &info, &stats);
			size = receive_packet(fd, packet_a, &remote_a, 3);
			CHECK(size > 0 && counters_match(packet_a, size,
							 &cases[i], &cases[j]),
			      "missing or incorrect Interim counters");
			respond(fd, packet_a, &remote_a);
			progress(loop);

			/* Stop must repeat the cumulative totals, including zero words. */
			radius_acct_funcs.close_session_async(
				a, &info, &stats, REASON_USER_DISCONNECT,
				false);
			a = NULL;
			size = receive_packet(fd, packet_a, &remote_a, 2);
			CHECK(size > 0 && counters_match(packet_a, size,
							 &cases[i], &cases[j]),
			      "missing or incorrect Stop counters");
			respond(fd, packet_a, &remote_a);
			progress(loop);
		}
		ret = 0;
		goto cleanup;
	}
	strlcpy(info.safe_id, "session-a", sizeof(info.safe_id));
	CHECK(radius_acct_funcs.open_session_async(vctx, loop, &info, sid,
						   SID_SIZE, complete, &count_a,
						   &a) == ERR_AUTH_PENDING,
	      "Start A must return pending");
	CHECK(receive_packet(fd, packet_a, &remote_a, 1) > 0,
	      "missing Start A");
	if (oneshot) {
		/* Withhold the ordinary Stop response. Configured retries must not
		 * produce a second datagram or keep the slot past one interval. */
		radius_acct_funcs.close_session_async(
			a, &info, &stats, REASON_USER_DISCONNECT, false);
		CHECK(receive_packet(fd, packet_a, &remote_a, 2) > 0,
		      "missing ordinary Stop");
		CHECK(radius_acct_funcs.shutdown_pending(vctx),
		      "ordinary Stop was discarded");
		ev_tstamp until = ev_time() + 1.3;
		while (ev_time() < until)
			progress(loop);
		/* A one-second fallback would have discarded this Stop already. */
		CHECK(radius_acct_funcs.shutdown_pending(vctx) && quiet(fd),
		      "ordinary Stop expired before the configured two seconds");
		until += 1.;
		while (ev_time() < until)
			progress(loop);
		CHECK(!radius_acct_funcs.shutdown_pending(vctx) && quiet(fd),
		      "ordinary Stop retried or did not expire");

		/* Cross shutdown after the second Stop is on the wire. An answer
		 * after its former two-second deadline must still match the original
		 * packet and permit an early exit from the shared three seconds. */
		CHECK(radius_acct_funcs.open_session_async(
			      vctx, loop, &info, sid, SID_SIZE, complete,
			      &count_a, &a) == ERR_AUTH_PENDING,
		      "second Start not accepted");
		CHECK(receive_packet(fd, packet_a, &remote_a, 1) > 0,
		      "missing second Start");
		radius_acct_funcs.close_session_async(
			a, &info, &stats, REASON_USER_DISCONNECT, false);
		CHECK(receive_packet(fd, packet_a, &remote_a, 2) > 0,
		      "missing second Stop");
		ev_now_update(loop);
		radius_acct_funcs.shutdown(vctx, ev_now(loop) + 3.);
		until = ev_time() + 2.3;
		while (ev_time() < until)
			progress(loop);
		CHECK(radius_acct_funcs.shutdown_pending(vctx) && quiet(fd),
		      "shutdown replaced, lost or retransmitted Stop");
		respond(fd, packet_a, &remote_a);
		progress(loop);
		CHECK(!radius_acct_funcs.shutdown_pending(vctx) && !completed &&
			      quiet(fd),
		      "late answer did not complete original Stop");
		ret = 0;
		goto cleanup;
	}
	strlcpy(info.safe_id, "session-b", sizeof(info.safe_id));
	CHECK(radius_acct_funcs.open_session_async(vctx, loop, &info, sid,
						   SID_SIZE, complete, &count_b,
						   &b) == ERR_AUTH_PENDING,
	      "Start B blocked by A");
	CHECK(receive_packet(fd, packet_b, &remote_b, 1) > 0,
	      "missing Start B");
	/* An incomplete response on the real socket must not complete either
	 * Start. A valid reply belongs only to B, even with more noise after it. */
	CHECK(sendto(fd, packet_b, 3, 0, (void *)&remote_b, sizeof(remote_b)) ==
		      3,
	      "could not send truncated datagram");
	progress(loop);
	CHECK(!count_a && !count_b, "truncated datagram completed a Start");
	respond(fd, packet_b, &remote_b);
	CHECK(sendto(fd, packet_a, 3, 0, (void *)&remote_a, sizeof(remote_a)) ==
		      3,
	      "could not send trailing datagram");
	progress(loop);
	CHECK(!count_a && count_b == 1 && last_result == 0,
	      "only the answered Start B should complete");
	respond(fd, packet_a, &remote_a);
	progress(loop);
	CHECK(count_a == 1 && completed == 2 && last_result == 0,
	      "Start A did not succeed exactly once on its own response");

	radius_acct_funcs.session_stats_async(b, &info, &stats);
	CHECK(receive_packet(fd, packet_b, &remote_b, 3) > 0,
	      "missing Interim");
	radius_acct_funcs.session_stats_async(b, &info, &stats);
	CHECK(quiet(fd), "busy Interim was queued or submitted twice");
	info.uptime = 73;
	/* Stop supersedes the unanswered Interim and must own the final snapshot. */
	radius_acct_funcs.close_session_async(b, &info, &stats,
					      REASON_USER_DISCONNECT, false);
	b = NULL;
	memset(&info, 0xa5, sizeof(info));
	memset(&stats, 0xa5, sizeof(stats));
	size = receive_packet(fd, packet_b, &remote_b, 2);
	CHECK(size > 0, "Stop blocked by Interim");
	CHECK(string_attr(packet_b, size, 44, "session-b") &&
		      integer_attr(packet_b, size, 42, 1234) &&
		      integer_attr(packet_b, size, 52, 1) &&
		      integer_attr(packet_b, size, 43, 5678) &&
		      integer_attr(packet_b, size, 53, 0) &&
		      integer_attr(packet_b, size, 46, 73) &&
		      integer_attr(packet_b, size, 49, 1),
	      "Stop lost session identity, final counters, time or cause");
	respond(fd, packet_b, &remote_b);
	progress(loop);
	CHECK(completed == 2, "Interim/Stop called Start completion again");
	/* Drive beyond the configured retransmission interval to prove Stop
	 * really removed the prior Interim timer. */
	for (unsigned int i = 0; i < 55; i++)
		progress(loop);
	CHECK(quiet(fd), "unexpected packet after completed Stop");

	memset(&info, 0, sizeof(info));
	memset(&stats, 0, sizeof(stats));
	strlcpy(info.username, "accounting-test", sizeof(info.username));
	strlcpy(info.safe_id, "cancel-start", sizeof(info.safe_id));
	CHECK(radius_acct_funcs.open_session_async(vctx, loop, &info, sid,
						   SID_SIZE, complete, &count_b,
						   &b) == ERR_AUTH_PENDING,
	      "cancel test Start not pending");
	CHECK(receive_packet(fd, packet_b, &remote_b, 1) > 0,
	      "missing cancel test Start");
	radius_acct_funcs.close_session_async(b, &info, &stats,
					      REASON_SERVER_DISCONNECT, false);
	b = NULL;
	respond(fd, packet_b, &remote_b);
	CHECK(receive_packet(fd, packet_b, &remote_b, 2) > 0,
	      "cancelled Start did not produce compensating Stop");
	respond(fd, packet_b, &remote_b);
	progress(loop);
	CHECK(completed == 2, "late Start response invoked cancelled callback");

	/* Keep one established session (A) idle, then occupy every network
	 * slot. Closing A must drop Stop immediately, without a hidden queue. */
	for (unsigned int i = 0; i < 256; i++) {
		snprintf(info.safe_id, sizeof(info.safe_id), "capacity-%u", i);
		CHECK(radius_acct_funcs.open_session_async(
			      vctx, loop, &info, sid, SID_SIZE, complete,
			      &count_b, &held[i]) == ERR_AUTH_PENDING,
		      "could not fill 256 accounting slots");
		CHECK(receive_packet(fd, packet_b, &remote_b, 1) > 0,
		      "missing capacity Start");
	}
	CHECK(radius_acct_funcs.open_session_async(
		      vctx, loop, &info, sid, SID_SIZE, complete, &count_b,
		      &extra) == ERR_AUTH_UNAVAILABLE &&
		      !extra,
	      "257th Start was accepted or queued");
	strlcpy(info.safe_id, "session-a", sizeof(info.safe_id));
	radius_acct_funcs.session_stats_async(a, &info, &stats);
	radius_acct_funcs.close_session_async(a, &info, &stats,
					      REASON_USER_DISCONNECT, false);
	a = NULL;
	CHECK(quiet(fd), "capacity-exhausted Interim/Stop emitted a packet");
	/* A response releases a slot. Nothing may replay the dropped Stop. */
	respond(fd, packet_b, &remote_b);
	progress(loop);
	CHECK(completed == 3 && quiet(fd),
	      "dropped Stop was retained in a queue");
	CHECK(radius_acct_funcs.open_session_async(vctx, loop, &info, sid,
						   SID_SIZE, complete, &count_a,
						   &a) == ERR_AUTH_PENDING,
	      "released capacity was not reusable");
	CHECK(receive_packet(fd, packet_a, &remote_a, 1) > 0,
	      "missing Start after capacity recovery");
	respond(fd, packet_a, &remote_a);
	progress(loop);
	CHECK(completed == 4, "recovered Start did not complete");

	/* Stop after entry deletion is also exercised by freeing the caller's
	 * snapshot above. Shutdown cancels retries before one-shot final sends. */
	memset(&info, 0, sizeof(info));
	strlcpy(info.username, "accounting-test", sizeof(info.username));
	strlcpy(info.safe_id, "session-a", sizeof(info.safe_id));
	memset(&stats, 0, sizeof(stats));
	ev_now_update(loop);
	ev_tstamp shutdown_started = ev_now(loop);
	radius_acct_funcs.shutdown(vctx, shutdown_started + 3.);
	/* Shutdown must reject admissions and suppress Interim even when a
	 * caller still holds an established accounting session. */
	CHECK(radius_acct_funcs.open_session_async(
		      vctx, loop, &info, sid, SID_SIZE, complete, &count_a,
		      &extra) == ERR_AUTH_UNAVAILABLE,
	      "shutdown admitted a new session");
	radius_acct_funcs.session_stats_async(a, &info, &stats);
	CHECK(quiet(fd), "shutdown emitted Interim");
	radius_acct_funcs.close_session_async(a, &info, &stats,
					      REASON_SERVER_DISCONNECT, true);
	a = NULL;
	CHECK(receive_packet(fd, packet_a, &remote_a, 2) > 0,
	      "missing shutdown Stop");
	CHECK(radius_acct_funcs.shutdown_pending(vctx),
	      "shutdown released Stop before its response");
	respond(fd, packet_a, &remote_a);
	progress(loop);
	CHECK(completed == 4 && !radius_acct_funcs.shutdown_pending(vctx),
	      "successful Stop did not permit early shutdown completion");

	/* Previously pending Starts retain handles until client teardown.
	 * Their compensating Stops share the original deadline even when
	 * submitted later; configured one-second retries must stay disabled. */
	radius_acct_funcs.close_session_async(held[0], &info, &stats,
					      REASON_SERVER_DISCONNECT, true);
	CHECK(receive_packet(fd, packet_a, &remote_a, 2) > 0,
	      "missing first compensating shutdown Stop");
	for (unsigned int i = 0; i < 5; i++)
		progress(loop);
	radius_acct_funcs.close_session_async(held[1], &info, &stats,
					      REASON_SERVER_DISCONNECT, true);
	CHECK(receive_packet(fd, packet_b, &remote_b, 2) > 0,
	      "missing staggered shutdown Stop");
	CHECK(radius_acct_funcs.shutdown_pending(vctx),
	      "silent Stops not pending");
	while (ev_now(loop) < shutdown_started + 2.7)
		progress(loop);
	CHECK(radius_acct_funcs.shutdown_pending(vctx) && quiet(fd),
	      "Stop used configured timeout/retries instead of shutdown budget");
	while (ev_now(loop) < shutdown_started + 3.2)
		progress(loop);
	CHECK(!radius_acct_funcs.shutdown_pending(vctx) && quiet(fd),
	      "staggered Stop restarted the shared three-second deadline");
	/* After expiry, neither a late response nor another close can revive
	 * the cancelled requests or invoke the old admission callbacks. */
	respond(fd, packet_b, &remote_b);
	radius_acct_funcs.close_session_async(held[2], &info, &stats,
					      REASON_SERVER_DISCONNECT, true);
	progress(loop);
	CHECK(completed == 4 && !radius_acct_funcs.shutdown_pending(vctx) &&
		      quiet(fd),
	      "expired shutdown sent another Stop or delivered a late callback");
	ret = 0;
cleanup:
	if (vctx)
		radius_acct_funcs.vhost_deinit(vctx);
	talloc_free(pool);
	if (loop)
		ev_loop_destroy(loop);
	if (fd >= 0)
		close(fd);
	return ret;
}
