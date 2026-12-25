/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <config.h>

#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "common/common.h"
#include "worker.h"
#include "tlslib.h"

static uint64_t fake_now_ms;
static unsigned clock_calls;
static unsigned bad_clock_calls;

static int uncork_plan[8];
static size_t corked_plan[8];
static uint64_t uncork_advance_ms[8];
static unsigned uncork_idx;
static unsigned uncork_calls;

static ssize_t send_plan[8];
static uint64_t send_advance_ms[8];
static unsigned send_idx;
static unsigned send_calls;

static unsigned poll_calls;
static unsigned poll_eintr_left;
static int poll_result;
static int poll_errno;
static short poll_revents;
static uint64_t poll_advance_ms;
static int poll_timeouts[8];
static unsigned last_uncork_flags;

int __wrap_clock_gettime(clockid_t clk_id, struct timespec *tp)
{
	if (clk_id != CLOCK_MONOTONIC) {
		bad_clock_calls++;
		errno = EINVAL;
		return -1;
	}
	clock_calls++;
	tp->tv_sec = (time_t)(fake_now_ms / 1000U);
	tp->tv_nsec = (long)((fake_now_ms % 1000U) * 1000000U);
	return 0;
}

int __wrap_gnutls_record_uncork(gnutls_session_t session, unsigned int flags)
{
	unsigned idx;

	(void)session;
	last_uncork_flags = flags;
	uncork_calls++;
	if (uncork_idx >= 8)
		return GNUTLS_E_INTERNAL_ERROR;
	idx = uncork_idx++;
	fake_now_ms += uncork_advance_ms[idx];
	return uncork_plan[idx];
}

size_t __wrap_gnutls_record_check_corked(gnutls_session_t session)
{
	(void)session;
	if ((uncork_idx == 0) || (uncork_idx > 8))
		return 0;
	return corked_plan[uncork_idx - 1];
}

ssize_t __wrap_gnutls_record_send(gnutls_session_t session, const void *data,
				  size_t len)
{
	unsigned idx;

	(void)session;
	(void)data;
	(void)len;
	send_calls++;
	if (send_idx >= 8)
		return GNUTLS_E_INTERNAL_ERROR;
	idx = send_idx++;
	fake_now_ms += send_advance_ms[idx];
	return send_plan[idx];
}

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	if (poll_calls < 8)
		poll_timeouts[poll_calls] = timeout;
	poll_calls++;
	if ((count != 1) || (fds[0].events != POLLOUT) || (timeout <= 0)) {
		errno = EINVAL;
		return -1;
	}
	if (poll_eintr_left > 0) {
		poll_eintr_left--;
		fake_now_ms += poll_advance_ms;
		errno = EINTR;
		return -1;
	}
	fake_now_ms += poll_advance_ms;
	if (poll_result < 0)
		errno = poll_errno;
	else if (poll_result > 0)
		fds[0].revents = poll_revents;
	return poll_result;
}

static void reset_state(void)
{
	fake_now_ms = 1000;
	clock_calls = 0;
	bad_clock_calls = 0;
	memset(uncork_plan, 0, sizeof(uncork_plan));
	memset(corked_plan, 0, sizeof(corked_plan));
	memset(uncork_advance_ms, 0, sizeof(uncork_advance_ms));
	memset(send_plan, 0, sizeof(send_plan));
	memset(send_advance_ms, 0, sizeof(send_advance_ms));
	memset(poll_timeouts, 0, sizeof(poll_timeouts));
	uncork_idx = 0;
	uncork_calls = 0;
	send_idx = 0;
	send_calls = 0;
	poll_calls = 0;
	poll_eintr_left = 0;
	poll_result = 1;
	poll_errno = 0;
	poll_revents = POLLOUT;
	poll_advance_ms = 0;
	last_uncork_flags = 999;
}

static unsigned test_dtls_sndbuf(void)
{
	unsigned fail = 0;
	struct {
		int mtu;
		unsigned int outbuf;
		int expected;
	} cases[] = {
		{ 1400, 10, 14000 },
		{ 1400, 100, 140000 },
		{ 1400, 1, 2048 },
		{ 500, 1, 2048 },
		{ 2048, 1, 2048 },
		{ 1500, 2796, 4194000 },
		{ 1500, 1000000, 4194304 },
		{ INT_MAX, UINT_MAX, 4194304 },
		{ 0, 10, 0 },
		{ -1, 10, 0 },
		{ 1400, 0, 0 },
	};
	size_t i;

	for (i = 0; i < (sizeof(cases) / sizeof(cases[0])); i++) {
		int got = dtls_calc_sndbuf(cases[i].mtu, cases[i].outbuf);

		if (got != cases[i].expected) {
			fprintf(stderr,
				"FAIL: sndbuf(%d,%u) got=%d expected=%d\n",
				cases[i].mtu, cases[i].outbuf, got,
				cases[i].expected);
			fail++;
		}
	}
	return fail;
}

static unsigned test_cstp_uncork(void)
{
	const int base_ms = DEFAULT_SOCKET_TIMEOUT * 1000;
	unsigned fail = 0;
	worker_st ws = { 0 };
	int ret;

	ws.conn_fd = 42;

	/* Immediate complete flush skips clock_gettime(). */
	reset_state();
	uncork_plan[0] = 128;
	corked_plan[0] = 0;
	ret = cstp_uncork(&ws);
	if ((ret != 128) || (uncork_calls != 1) || (poll_calls != 0) ||
	    (clock_calls != 0) || (bad_clock_calls != 0) ||
	    (last_uncork_flags != 0)) {
		fprintf(stderr,
			"FAIL: uncork fast got=(%d,%u,%u,%u,%u,%u) "
			"expected=(128,1,0,0,0,0)\n",
			ret, uncork_calls, poll_calls, clock_calls,
			bad_clock_calls, last_uncork_flags);
		fail++;
	}

	/* EAGAIN + poll + partial flush + INT_MAX saturation. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 256;
	uncork_plan[1] = INT_MAX - 10;
	corked_plan[1] = 20;
	uncork_plan[2] = 20;
	corked_plan[2] = 0;
	ret = cstp_uncork(&ws);
	if ((ret != INT_MAX) || (uncork_calls != 3) || (poll_calls != 1) ||
	    (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: uncork sat got=(%d,%u,%u,%u) "
			"expected=(%d,3,1,0)\n",
			ret, uncork_calls, poll_calls, bad_clock_calls,
			INT_MAX);
		fail++;
	}

	/* Partial flush after retry still enforces active deadline. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	uncork_plan[1] = 32;
	corked_plan[1] = 32;
	uncork_advance_ms[1] = (uint64_t)base_ms - 3000U;
	uncork_plan[2] = 32;
	corked_plan[2] = 0;
	poll_advance_ms = 4000;
	ret = cstp_uncork(&ws);
	if ((ret != GNUTLS_E_PUSH_ERROR) || (uncork_calls != 2) ||
	    (poll_calls != 1) || (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: uncork partial-deadline got=(%d,%u,%u,%u) "
			"expected=(%d,2,1,0)\n",
			ret, uncork_calls, poll_calls, bad_clock_calls,
			GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Final uncork started before deadline finishes and returns bytes. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	uncork_plan[1] = 64;
	corked_plan[1] = 0;
	uncork_advance_ms[1] = (uint64_t)base_ms;
	poll_advance_ms = 4000;
	ret = cstp_uncork(&ws);
	if ((ret != 64) || (uncork_calls != 2) || (poll_calls != 1) ||
	    (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: uncork final-complete got=(%d,%u,%u,%u) "
			"expected=(64,2,1,0)\n",
			ret, uncork_calls, poll_calls, bad_clock_calls);
		fail++;
	}

	/* Poll timeout returns GNUTLS_E_PUSH_ERROR. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	poll_result = 0;
	ret = cstp_uncork(&ws);
	if ((ret != GNUTLS_E_PUSH_ERROR) || (poll_calls != 1)) {
		fprintf(stderr,
			"FAIL: uncork timeout got=(%d,%u) "
			"expected=(%d,1)\n",
			ret, poll_calls, GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Poll POLLERR revents fails closed with GNUTLS_E_PUSH_ERROR. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	poll_revents = POLLERR;
	ret = cstp_uncork(&ws);
	if ((ret != GNUTLS_E_PUSH_ERROR) || (uncork_calls != 1) ||
	    (poll_calls != 1)) {
		fprintf(stderr,
			"FAIL: uncork POLLERR got=(%d,%u,%u) "
			"expected=(%d,1,1)\n",
			ret, uncork_calls, poll_calls, GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Poll returning ready after deadline still fails closed. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	uncork_plan[1] = 64;
	corked_plan[1] = 0;
	poll_advance_ms = (uint64_t)base_ms + 1000U;
	ret = cstp_uncork(&ws);
	if ((ret != GNUTLS_E_PUSH_ERROR) || (uncork_calls != 1)) {
		fprintf(stderr,
			"FAIL: uncork late-ready got=(%d,%u) "
			"expected=(%d,1)\n",
			ret, uncork_calls, GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Fatal GnuTLS error propagates immediately without retry. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_INTERNAL_ERROR;
	corked_plan[0] = 64;
	ret = cstp_uncork(&ws);
	if ((ret != GNUTLS_E_INTERNAL_ERROR) || (poll_calls != 0) ||
	    (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: uncork fatal got=(%d,%u,%u) "
			"expected=(%d,0,0)\n",
			ret, poll_calls, bad_clock_calls,
			GNUTLS_E_INTERNAL_ERROR);
		fail++;
	}

	/* Poll EINTR retries with shrinking CLOCK_MONOTONIC timeout. */
	reset_state();
	uncork_plan[0] = GNUTLS_E_AGAIN;
	corked_plan[0] = 64;
	uncork_plan[1] = 64;
	corked_plan[1] = 0;
	poll_eintr_left = 1;
	poll_advance_ms = 2000;
	ret = cstp_uncork(&ws);
	if ((ret != 64) || (uncork_calls != 2) || (poll_calls != 2) ||
	    (clock_calls == 0) || (bad_clock_calls != 0) ||
	    (poll_timeouts[0] != base_ms) ||
	    (poll_timeouts[1] != (base_ms - 2000))) {
		fprintf(stderr,
			"FAIL: uncork EINTR got=(%d,%u,%u,%u,%u,%d,%d) "
			"expected=(64,2,2,>0,0,%d,%d)\n",
			ret, uncork_calls, poll_calls, clock_calls,
			bad_clock_calls, poll_timeouts[0], poll_timeouts[1],
			base_ms, base_ms - 2000);
		fail++;
	}

	return fail;
}

static unsigned test_dtls_send(void)
{
	const int base_ms = DEFAULT_SOCKET_TIMEOUT * 1000;
	unsigned fail = 0;
	struct dtls_st dtls = { 0 };
	const char payload[] = "DTLS";
	ssize_t ret;

	dtls.dtls_tptr.fd = 43;

	/* Fast path skips clock_gettime(). */
	reset_state();
	send_plan[0] = (ssize_t)sizeof(payload);
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != (ssize_t)sizeof(payload)) || (clock_calls != 0) ||
	    (bad_clock_calls != 0) || (poll_calls != 0)) {
		fprintf(stderr,
			"FAIL: dtls_send fast got=(%zd,%u,%u,%u) "
			"expected=(%zu,0,0,0)\n",
			ret, clock_calls, bad_clock_calls, poll_calls,
			sizeof(payload));
		fail++;
	}

	/* Zero-byte GnuTLS send result on non-empty buffer fails closed. */
	reset_state();
	send_plan[0] = 0;
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != GNUTLS_E_PUSH_ERROR) || (send_calls != 1) ||
	    (poll_calls != 0) || (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: dtls_send zero got=(%zd,%u,%u,%u) "
			"expected=(%d,1,0,0)\n",
			ret, send_calls, poll_calls, bad_clock_calls,
			GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Fatal GnuTLS error propagates immediately without retry. */
	reset_state();
	send_plan[0] = GNUTLS_E_INTERNAL_ERROR;
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != GNUTLS_E_INTERNAL_ERROR) || (poll_calls != 0) ||
	    (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: dtls_send fatal got=(%zd,%u,%u) "
			"expected=(%d,0,0)\n",
			ret, poll_calls, bad_clock_calls,
			GNUTLS_E_INTERNAL_ERROR);
		fail++;
	}

	/* Shared monotonic deadline expires across retries. */
	reset_state();
	send_plan[0] = GNUTLS_E_AGAIN;
	send_plan[1] = GNUTLS_E_INTERRUPTED;
	send_plan[2] = GNUTLS_E_AGAIN;
	poll_advance_ms = 4000;
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != GNUTLS_E_PUSH_ERROR) || (poll_calls != 3) ||
	    (clock_calls == 0) || (bad_clock_calls != 0) ||
	    (poll_timeouts[0] != base_ms) ||
	    (poll_timeouts[1] != (base_ms - 4000)) ||
	    (poll_timeouts[2] != (base_ms - 8000))) {
		fprintf(stderr,
			"FAIL: dtls_send deadline got=(%zd,%u,%u,%u,%d,%d,%d) "
			"expected=(%d,3,>0,0,%d,%d,%d)\n",
			ret, poll_calls, clock_calls, bad_clock_calls,
			poll_timeouts[0], poll_timeouts[1], poll_timeouts[2],
			GNUTLS_E_PUSH_ERROR, base_ms, base_ms - 4000,
			base_ms - 8000);
		fail++;
	}

	/* Partial send after retry still enforces active deadline. */
	reset_state();
	send_plan[0] = GNUTLS_E_AGAIN;
	send_plan[1] = 2;
	send_advance_ms[1] = (uint64_t)base_ms - 3000U;
	send_plan[2] = (ssize_t)sizeof(payload) - 2;
	poll_advance_ms = 4000;
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != GNUTLS_E_PUSH_ERROR) || (send_calls != 2) ||
	    (poll_calls != 1) || (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: dtls_send partial-deadline got=(%zd,%u,%u,%u) "
			"expected=(%d,2,1,0)\n",
			ret, send_calls, poll_calls, bad_clock_calls,
			GNUTLS_E_PUSH_ERROR);
		fail++;
	}

	/* Final send started before deadline finishes and returns bytes. */
	reset_state();
	send_plan[0] = GNUTLS_E_AGAIN;
	send_plan[1] = (ssize_t)sizeof(payload);
	send_advance_ms[1] = (uint64_t)base_ms;
	poll_advance_ms = 4000;
	ret = dtls_send(&dtls, payload, sizeof(payload));
	if ((ret != (ssize_t)sizeof(payload)) || (send_calls != 2) ||
	    (poll_calls != 1) || (bad_clock_calls != 0)) {
		fprintf(stderr,
			"FAIL: dtls_send final-complete got=(%zd,%u,%u,%u) "
			"expected=(%zu,2,1,0)\n",
			ret, send_calls, poll_calls, bad_clock_calls,
			sizeof(payload));
		fail++;
	}

	return fail;
}

int main(void)
{
	unsigned failures = 0;

	failures += test_dtls_sndbuf();
	failures += test_cstp_uncork();
	failures += test_dtls_send();

	return (failures != 0) ? 1 : 0;
}
