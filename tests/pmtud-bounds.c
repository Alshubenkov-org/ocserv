/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Test: TCP PMTU preservation, IPv6 IPV6_PATHMTU bounds, and DTLS DPD
 * GNUTLS_E_LARGE_PACKET fallback (REQ-WORKER-NET-013).
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include "worker.h"
#include "tlslib.h"

static uint32_t mock_ip6m_mtu;
static int mock_getsockopt_ret;
static unsigned int mock_dtls_send_calls;
static size_t mock_dtls_send_sizes[4];
static uint8_t mock_dtls_send_first_byte[4];

void _oclog(const worker_st *ws, int priority, const char *format, ...)
{
	(void)ws;
	(void)priority;
	(void)format;
}

void oclog_hex(const worker_st *ws, int priority, const char *prefix,
	       uint8_t *data, unsigned size, unsigned max_size)
{
	(void)ws;
	(void)priority;
	(void)prefix;
	(void)data;
	(void)size;
	(void)max_size;
}

int http_url_cb(llhttp_t *parser, const char *at, size_t length)
{
	(void)parser;
	(void)at;
	(void)length;
	return 0;
}

int http_header_field_cb(llhttp_t *parser, const char *at, size_t length)
{
	(void)parser;
	(void)at;
	(void)length;
	return 0;
}

int http_header_value_cb(llhttp_t *parser, const char *at, size_t length)
{
	(void)parser;
	(void)at;
	(void)length;
	return 0;
}

int http_header_complete_cb(llhttp_t *parser)
{
	(void)parser;
	return 0;
}

int http_message_complete_cb(llhttp_t *parser)
{
	(void)parser;
	return 0;
}

int http_message_begin_cb(llhttp_t *parser)
{
	(void)parser;
	return 0;
}

int http_body_cb(llhttp_t *parser, const char *at, size_t length)
{
	(void)parser;
	(void)at;
	(void)length;
	return 0;
}

int __real_getsockopt(int sockfd, int level, int optname, void *optval,
		      socklen_t *optlen);

int __wrap_getsockopt(int sockfd, int level, int optname, void *optval,
		      socklen_t *optlen)
{
#ifdef IPV6_PATHMTU
	if (level == IPPROTO_IPV6 && optname == IPV6_PATHMTU) {
		struct ip6_mtuinfo *info = optval;
		if (mock_getsockopt_ret < 0)
			return -1;
		memset(info, 0, sizeof(*info));
		info->ip6m_mtu = mock_ip6m_mtu;
		if (optlen != NULL)
			*optlen = sizeof(*info);
		return 0;
	}
#endif
	return __real_getsockopt(sockfd, level, optname, optval, optlen);
}

int __wrap_setsockopt(int sockfd, int level, int optname, const void *optval,
		      socklen_t optlen)
{
	(void)sockfd;
	(void)level;
	(void)optname;
	(void)optval;
	(void)optlen;
	return 0;
}

int __wrap_send_socket_msg(void *pool, int fd, uint8_t cmd, int socketfd,
			   const void *msg, pack_size_func get_size,
			   pack_func pack)
{
	(void)pool;
	(void)fd;
	(void)cmd;
	(void)socketfd;
	(void)msg;
	(void)get_size;
	(void)pack;
	return 0;
}

ssize_t __wrap_gnutls_record_send(gnutls_session_t session, const void *data,
				  size_t data_size)
{
	const uint8_t *bytes = data;

	(void)session;
	if (mock_dtls_send_calls < 4) {
		mock_dtls_send_sizes[mock_dtls_send_calls] = data_size;
		mock_dtls_send_first_byte[mock_dtls_send_calls] =
			data_size > 0 ? bytes[0] : 0;
	}
	mock_dtls_send_calls++;
	if (data_size > 1)
		return GNUTLS_E_LARGE_PACKET;
	return 1;
}

int main(void)
{
	worker_st *ws;
	vhost_cfg_st vhost = { 0 };
	ReloadableConfig rcfg = RELOADABLE_CONFIG__INIT;
	struct dtls_st *dtls;
	int dummy_session = 1;

	ws = talloc_zero(NULL, worker_st);
	if (ws == NULL)
		return 1;

	rcfg.try_mtu = 1;
	vhost.config = &rcfg;
	ws->vhost = &vhost;
	ws->proto = AF_INET6;
	ws->dtls_proto_overhead = 48;
	ws->dtls_crypto_overhead = 40;
	ws->vinfo.mtu = 1400;
	ws->link_mtu = 1400;
	ws->adv_link_mtu = 1400;
	dtls = DTLS_ACTIVE(ws);
	dtls->dtls_tptr.fd = -1;

	/* 1. Positive: TCP PMTU reduction within [MIN_MTU, link_mtu) is preserved
	 *    in both ws->link_mtu and ws->adv_link_mtu. */
	worker_vpn_test_apply_tcp_pmtu(ws, 1320);
	if (ws->link_mtu != 1320 || ws->adv_link_mtu != 1320) {
		fprintf(stderr,
			"FAIL tcp-pmtu: expected 1320/1320, got link=%u adv=%u\n",
			ws->link_mtu, ws->adv_link_mtu);
		talloc_free(ws);
		return 1;
	}

	/* 2. Negative: TCP PMTU below MIN_MTU or above current link_mtu is ignored. */
	worker_vpn_test_apply_tcp_pmtu(ws, 100);
	worker_vpn_test_apply_tcp_pmtu(ws, 1500);
	if (ws->link_mtu != 1320 || ws->adv_link_mtu != 1320) {
		fprintf(stderr,
			"FAIL tcp-pmtu-bounds: expected 1320/1320, got link=%u adv=%u\n",
			ws->link_mtu, ws->adv_link_mtu);
		talloc_free(ws);
		return 1;
	}

#ifdef IPV6_PATHMTU
	/* 3. Negative: IPv6 IPV6_PATHMTU larger than adv_link_mtu must disable
	 *    MTU discovery and must NOT raise link_mtu above adv_link_mtu. */
	dtls->dtls_session = (gnutls_session_t)&dummy_session;
	rcfg.try_mtu = 1;
	mock_getsockopt_ret = 0;
	mock_ip6m_mtu = 1500;
	worker_vpn_test_mtu_not_ok(ws, dtls);
	if (rcfg.try_mtu != 0 || ws->link_mtu > ws->adv_link_mtu) {
		fprintf(stderr,
			"FAIL ipv6-pathmtu-oversized: try_mtu=%u link=%u adv=%u\n",
			(unsigned)rcfg.try_mtu, ws->link_mtu, ws->adv_link_mtu);
		talloc_free(ws);
		return 1;
	}

	/* 4. Positive: IPv6 IPV6_PATHMTU within [1280, adv_link_mtu] lowers link_mtu
	 *    without disabling MTU discovery. */
	rcfg.try_mtu = 1;
	{
		gnutls_session_t sess = NULL;
		ssize_t dpd_ret;

		if (gnutls_global_init() < 0 ||
		    gnutls_init(&sess, GNUTLS_SERVER | GNUTLS_DATAGRAM) < 0) {
			fprintf(stderr, "FAIL: gnutls_init failed\n");
			talloc_free(ws);
			return 1;
		}
		dtls->dtls_session = sess;
		mock_ip6m_mtu = 1280;
		worker_vpn_test_mtu_not_ok(ws, dtls);
		if (rcfg.try_mtu != 1 || ws->link_mtu != 1280) {
			fprintf(stderr,
				"FAIL ipv6-pathmtu-valid: try_mtu=%u link=%u\n",
				(unsigned)rcfg.try_mtu, ws->link_mtu);
			gnutls_deinit(sess);
			gnutls_global_deinit();
			talloc_free(ws);
			return 1;
		}

		/* 5. Negative: DTLS DPD GNUTLS_E_LARGE_PACKET calls mtu_not_ok()
		 *    and retries with a 1-byte AC_PKT_DPD_OUT probe. */
		ws->proto = AF_INET;
		ws->link_mtu = 1320;
		ws->last_good_mtu = 1320;
		ws->last_bad_mtu = 1320;
		rcfg.try_mtu = 1;
		mock_dtls_send_calls = 0;
		dpd_ret = worker_vpn_test_send_dtls_dpd(
			ws, dtls, DATA_MTU(ws, ws->link_mtu));
		if (dpd_ret != 1 || mock_dtls_send_calls != 2 ||
		    mock_dtls_send_sizes[1] != 1 ||
		    mock_dtls_send_first_byte[1] != AC_PKT_DPD_OUT ||
		    ws->link_mtu >= 1320) {
			fprintf(stderr,
				"FAIL dtls-dpd-large-packet: ret=%zd calls=%u sz1=%zu b1=%u mtu=%u\n",
				dpd_ret, mock_dtls_send_calls,
				mock_dtls_send_sizes[1],
				(unsigned)mock_dtls_send_first_byte[1],
				ws->link_mtu);
			gnutls_deinit(sess);
			gnutls_global_deinit();
			talloc_free(ws);
			return 1;
		}
		gnutls_deinit(sess);
		gnutls_global_deinit();
	}
#endif

	talloc_free(ws);
	fprintf(stderr, "pmtud-bounds: all checks passed\n");
	return 0;
}
