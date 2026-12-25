/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Test: set_net_priority() IPV6_TCLASS, IP_TOS, and SO_PRIORITY bounds
 * (REQ-WORKER-NET-013)
 */

#include <config.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "worker.h"

void worker_vpn_test_set_net_priority(worker_st *ws, int fd, int priority);

void _oclog(const worker_st *ws, int priority, const char *fmt, ...)
{
	(void)ws;
	(void)priority;
	(void)fmt;
}

static int wrap_calls;
static int wrap_level;
static int wrap_optname;
static int wrap_val;

int __real_setsockopt(int sockfd, int level, int optname, const void *optval,
		      socklen_t optlen);

int __wrap_setsockopt(int sockfd, int level, int optname, const void *optval,
		      socklen_t optlen)
{
	(void)sockfd;
	wrap_calls++;
	wrap_level = level;
	wrap_optname = optname;
	if (optval != NULL && optlen >= (socklen_t)sizeof(int))
		memcpy(&wrap_val, optval, sizeof(int));
	return 0;
}

int main(void)
{
	worker_st *ws = calloc(1, sizeof(*ws));

	assert(ws != NULL);

#if defined(IPV6_TCLASS)
	/* Positive: AF_INET6 + TOS sets IPPROTO_IPV6 / IPV6_TCLASS */
	ws->proto = AF_INET6;
	wrap_calls = 0;
	worker_vpn_test_set_net_priority(ws, 42, TOS_PACK(0xb8));
	assert(wrap_calls == 1);
	assert(wrap_level == IPPROTO_IPV6);
	assert(wrap_optname == IPV6_TCLASS);
	assert(wrap_val == 0xb8);
#endif

#if defined(IP_TOS)
	/* Positive: AF_INET + TOS sets IPPROTO_IP / IP_TOS */
	ws->proto = AF_INET;
	wrap_calls = 0;
	worker_vpn_test_set_net_priority(ws, 42, TOS_PACK(0x28));
	assert(wrap_calls == 1);
	assert(wrap_level == IPPROTO_IP);
	assert(wrap_optname == IP_TOS);
	assert(wrap_val == 0x28);
#endif

#if defined(SO_PRIORITY)
	/* Positive: valid SO_PRIORITY (1..7) sets priority - 1 */
	wrap_calls = 0;
	worker_vpn_test_set_net_priority(ws, 42, 4);
	assert(wrap_calls == 1);
	assert(wrap_level == SOL_SOCKET);
	assert(wrap_optname == SO_PRIORITY);
	assert(wrap_val == 3);

	/* Negative: zero and negative priority must not call setsockopt */
	wrap_calls = 0;
	worker_vpn_test_set_net_priority(ws, 42, 0);
	worker_vpn_test_set_net_priority(ws, 42, -1);
	assert(wrap_calls == 0);
#endif

	free(ws);
	return 0;
}
