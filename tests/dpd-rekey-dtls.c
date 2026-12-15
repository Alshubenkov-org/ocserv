/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Test: DPD < 30s single-tick disconnect prevention, non-blocking TLS 1.3
 * KeyUpdate, and DTLS handshake retry bounds (REQ-WORKER-NET-013..015).
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <gnutls/gnutls.h>
#include "worker.h"
#include "tlslib.h"

static unsigned int cstp_send_calls;
static int mock_key_update_ret;
static int mock_hsk_ret;
static unsigned int mock_hsk_calls;
static unsigned int mock_dtls_recv_calls;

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

ssize_t __wrap_cstp_send(worker_st *ws, const void *data, size_t size)
{
	(void)ws;
	(void)data;
	cstp_send_calls++;
	return (ssize_t)size;
}

ssize_t __wrap_cstp_recv_packet(worker_st *ws, gnutls_datum_t *data,
				void **packet)
{
	static uint8_t dpd_resp[8] = { 'S', 'T', 'F', 1, 0, 0, AC_PKT_DPD_RESP,
				       0 };

	(void)ws;
	data->data = dpd_resp;
	data->size = sizeof(dpd_resp);
	*packet = NULL;
	return sizeof(dpd_resp);
}

int __wrap_gnutls_session_key_update(gnutls_session_t session, unsigned flags)
{
	(void)session;
	(void)flags;
	return mock_key_update_ret;
}

int __wrap_gnutls_handshake(gnutls_session_t session)
{
	(void)session;
	mock_hsk_calls++;
	return mock_hsk_ret;
}

ssize_t __wrap_gnutls_record_recv_packet(gnutls_session_t session,
					 gnutls_packet_t *packet)
{
	(void)session;
	(void)packet;
	mock_dtls_recv_calls++;
	return 1;
}

void __wrap_gnutls_packet_get(gnutls_packet_t packet, gnutls_datum_t *data,
			      unsigned char *sequence)
{
	static unsigned char dummy_app_data[4] = { 0, 1, 2, 3 };

	(void)packet;
	(void)sequence;
	data->data = dummy_app_data;
	data->size = sizeof(dummy_app_data);
}

void __wrap_gnutls_packet_deinit(gnutls_packet_t packet)
{
	(void)packet;
}

static int expect_child_exit_nonzero(void (*fn)(void *), void *arg,
				     const char *label)
{
	pid_t pid;
	int status = 0;

	fflush(stdout);
	fflush(stderr);
	pid = fork();
	if (pid < 0) {
		perror("fork");
		return 1;
	}
	if (pid == 0) {
		fn(arg);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) < 0) {
		perror("waitpid");
		return 1;
	}
	if (!WIFEXITED(status) || WEXITSTATUS(status) == 0) {
		fprintf(stderr, "FAIL %s: expected non-zero exit (status=%d)\n",
			label, status);
		return 1;
	}
	return 0;
}

static void run_dpd_timeout_child(void *arg)
{
	worker_st *ws = arg;
	struct timespec tnow = { .tv_sec = 145 };

	worker_vpn_test_periodic_check(ws, &tnow, 10);
}

static int test_dpd_sub30_no_same_tick_kill(void)
{
	worker_st *ws;
	vhost_cfg_st vhost = { 0 };
	ReloadableConfig rcfg = RELOADABLE_CONFIG__INIT;
	GroupCfgSt ucfg = GROUP_CFG_ST__INIT;
	struct timespec tnow = { 0 };

	ws = talloc_zero(NULL, worker_st);
	if (ws == NULL)
		return 1;
	vhost.config = &rcfg;
	ws->vhost = &vhost;
	ws->user_config = &ucfg;
	DTLS_ACTIVE(ws)->udp_state = UP_DISABLED;
	ws->last_msg_tcp = 100;
	ws->last_periodic_check = 100;
	cstp_send_calls = 0;

	/* 1. First tick at now=135 (35s > DPD_MAX_TRIES*10 = 30s):
	 *    MUST send DPD probe and record dpd_tcp_sent_time=135, NOT kill. */
	tnow.tv_sec = 135;
	worker_vpn_test_periodic_check(ws, &tnow, 10);
	if (cstp_send_calls != 1 || ws->dpd_tcp_sent_time != 135) {
		fprintf(stderr, "FAIL dpd-sub30: sends=%u sent_time=%ld\n",
			cstp_send_calls, (long)ws->dpd_tcp_sent_time);
		talloc_free(ws);
		return 1;
	}

	/* 2. Second tick 5s later (now=140, < 135+10): still MUST NOT kill. */
	tnow.tv_sec = 140;
	worker_vpn_test_periodic_check(ws, &tnow, 10);
	if (cstp_send_calls != 2) {
		fprintf(stderr, "FAIL dpd-sub30-wait: sends=%u\n",
			cstp_send_calls);
		talloc_free(ws);
		return 1;
	}

	/* 3. Third tick 10s after first probe (now=145, >= 135+10): MUST kill. */
	if (expect_child_exit_nonzero(run_dpd_timeout_child, ws,
				      "dpd-sub30-timeout") != 0) {
		talloc_free(ws);
		return 1;
	}

	/* 4. Receiving a CSTP DPD response clears dpd_tcp_sent_time and
	 *    prevents disconnection on a subsequent tick at now=148. */
	tnow.tv_sec = 142;
	if (worker_vpn_test_tls_mainloop(ws, &tnow) <= 0 ||
	    ws->dpd_tcp_sent_time != 0 || ws->last_msg_tcp != 142) {
		fprintf(stderr,
			"FAIL dpd-cstp-reply: sent_time=%ld last_msg_tcp=%ld\n",
			(long)ws->dpd_tcp_sent_time, (long)ws->last_msg_tcp);
		talloc_free(ws);
		return 1;
	}
	tnow.tv_sec = 148;
	worker_vpn_test_periodic_check(ws, &tnow, 10);

	talloc_free(ws);
	return 0;
}

static void run_rekey_timeout_child(void *arg)
{
	worker_st *ws = arg;

	worker_vpn_test_rekey_update(ws, 2030);
}

static int test_nonblocking_tls13_rekey(void)
{
	worker_st *ws;
	vhost_cfg_st vhost = { 0 };
	ReloadableConfig rcfg = RELOADABLE_CONFIG__INIT;

	ws = talloc_zero(NULL, worker_st);
	if (ws == NULL)
		return 1;
	vhost.config = &rcfg;
	ws->vhost = &vhost;

	/* 1. E_AGAIN returns immediately and records tls_rekey_started. */
	mock_key_update_ret = GNUTLS_E_AGAIN;
	worker_vpn_test_rekey_update(ws, 1000);
	if (ws->tls_rekey_started != 1000) {
		fprintf(stderr, "FAIL rekey: tls_rekey_started=%ld\n",
			(long)ws->tls_rekey_started);
		talloc_free(ws);
		return 1;
	}

	/* 2. Success clears tls_rekey_started and updates last_tls_rehandshake. */
	mock_key_update_ret = 0;
	worker_vpn_test_rekey_update(ws, 1005);
	if (ws->tls_rekey_started != 0 || ws->last_tls_rehandshake != 1005) {
		fprintf(stderr, "FAIL rekey-ok: started=%ld last=%ld\n",
			(long)ws->tls_rekey_started,
			(long)ws->last_tls_rehandshake);
		talloc_free(ws);
		return 1;
	}

	/* 3. Stalled E_AGAIN past 30s deadline terminates with non-zero exit. */
	mock_key_update_ret = GNUTLS_E_AGAIN;
	worker_vpn_test_rekey_update(ws, 2000);
	if (expect_child_exit_nonzero(run_rekey_timeout_child, ws,
				      "rekey-timeout") != 0) {
		talloc_free(ws);
		return 1;
	}

	talloc_free(ws);
	return 0;
}

static int test_dtls_handshake_retry_bounds(void)
{
	worker_st *ws;
	vhost_cfg_st vhost = { 0 };
	ReloadableConfig rcfg = RELOADABLE_CONFIG__INIT;
	struct dtls_st *dtls;
	struct timespec tnow = { .tv_sec = 500 };
	uint8_t keepalive_pkt[1] = { AC_PKT_KEEPALIVE };
	int dummy_sess = 1;

	ws = talloc_zero(NULL, worker_st);
	if (ws == NULL)
		return 1;
	vhost.config = &rcfg;
	ws->vhost = &vhost;
	ws->link_mtu = 1320;
	dtls = DTLS_ACTIVE(ws);
	dtls->udp_state = UP_HANDSHAKE;
	dtls->dtls_session = (gnutls_session_t)&dummy_sess;

	/* 1. GNUTLS_E_LARGE_PACKET with unchanged MTU (try_mtu=0) exits after 1 try. */
	rcfg.try_mtu = 0;
	mock_hsk_ret = GNUTLS_E_LARGE_PACKET;
	mock_hsk_calls = 0;
	worker_vpn_test_dtls_mainloop(ws, dtls, &tnow);
	if (mock_hsk_calls != 1) {
		fprintf(stderr,
			"FAIL large-pkt-bound: expected 1 call, got %u\n",
			mock_hsk_calls);
		talloc_free(ws);
		return 1;
	}

	/* 2. GNUTLS_E_GOT_APPLICATION_DATA stops after READ_BURST_MAX retries. */
	mock_hsk_ret = GNUTLS_E_GOT_APPLICATION_DATA;
	mock_hsk_calls = 0;
	mock_dtls_recv_calls = 0;
	worker_vpn_test_dtls_mainloop(ws, dtls, &tnow);
	if (mock_hsk_calls != READ_BURST_MAX ||
	    mock_dtls_recv_calls != READ_BURST_MAX) {
		fprintf(stderr,
			"FAIL app-data-bound: expected %u/%u calls, got %u/%u\n",
			(unsigned)READ_BURST_MAX, (unsigned)READ_BURST_MAX,
			mock_hsk_calls, mock_dtls_recv_calls);
		talloc_free(ws);
		return 1;
	}

	/* 3. Receiving a DTLS keepalive clears dpd_udp_sent_time. */
	ws->dpd_udp_sent_time = 450;
	ws->last_msg_udp = 400;
	if (worker_vpn_test_parse_dtls_data(ws, keepalive_pkt,
					    sizeof(keepalive_pkt), 500) < 0 ||
	    ws->last_msg_udp != 500 || ws->dpd_udp_sent_time != 0) {
		fprintf(stderr,
			"FAIL dtls-dpd-clear: last_msg_udp=%ld dpd_sent=%ld\n",
			(long)ws->last_msg_udp, (long)ws->dpd_udp_sent_time);
		talloc_free(ws);
		return 1;
	}

	talloc_free(ws);
	return 0;
}

int main(void)
{
	if (test_dpd_sub30_no_same_tick_kill() != 0 ||
	    test_nonblocking_tls13_rekey() != 0 ||
	    test_dtls_handshake_retry_bounds() != 0)
		return 1;

	fprintf(stderr, "dpd-rekey-dtls: all checks passed\n");
	return 0;
}
