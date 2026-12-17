/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "radius-peer.h"
#include "vpn.h"
#include "radius-async.h"
#include <gnutls/crypto.h>
#include <gnutls/dtls.h>
#include <arpa/inet.h>
#include <signal.h>
#include <poll.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>

static const unsigned char psk[16] = { 1, 2, 3, 4 };
static unsigned int completions;
static int completion_result;
static radcli_code completion_code;

/* This isolated peer accepts only the public test PSK. Credentials remain
 * in the test processes, without installed certificates or system services. */
static int peer_key(gnutls_session_t session, const char *identity,
		    gnutls_datum_t *key)
{
	if (strcmp(identity, "ocserv-test"))
		return -1;
	key->data = gnutls_malloc(sizeof(psk));
	if (key->data == NULL)
		return -1;
	memcpy(key->data, psk, sizeof(psk));
	key->size = sizeof(psk);
	return 0;
}

/* Datagram records preserve packet boundaries; a stream may split both
 * the RADIUS length field and payload across several reads. */
static int peer_read(int fd, gnutls_session_t session, bool datagram,
		     unsigned char *packet)
{
	size_t used = 0, wanted = datagram ? 4096 : 4;
	while (used < wanted) {
		ssize_t n = session ? gnutls_record_recv(session, packet + used,
							 wanted - used) :
				      recv(fd, packet + used, wanted - used, 0);
		if (n <= 0)
			return -1;
		used += n;
		if (datagram)
			break;
		if (used == 4) {
			/* Bound untrusted packet lengths before the next read. */
			wanted = ((unsigned int)packet[2] << 8) | packet[3];
			if (wanted < 20 || wanted > 4096)
				return -1;
		}
	}
	return used >= 20 ? (int)used : -1;
}

/* Relay the common peer's reply through the actual tested transport. */
static int peer_reply(int fd, gnutls_session_t session,
		      const unsigned char *request)
{
	unsigned char reply[128];
	ssize_t len = radius_peer_reply(request, reply, sizeof(reply));
	if (len < 20)
		return -1;
	ssize_t sent;
	if (session)
		sent = gnutls_record_send(session, reply, len);
	else
		sent = send(fd, reply, len, 0);
	if (sent != len)
		return -1;
	return 0;
}

/* Learn the DTLS peer from a consumed datagram. socket_wrapper does not
 * return a source address for MSG_PEEK, so connect only after this read;
 * GnuTLS receives those same bytes and uses the connected fd for replies. */
static ssize_t peer_pull(gnutls_transport_ptr_t transport, void *data,
			 size_t length)
{
	int fd = (int)(intptr_t)transport;
	struct sockaddr_in remote;
	socklen_t size = sizeof(remote);
	/* Once connected, the wrapper need not return a source address. Keep
	 * subsequent records on that peer instead of reconnecting per packet. */
	if (getpeername(fd, (void *)&remote, &size) == 0)
		return recv(fd, data, length, 0);
	size = sizeof(remote);
	ssize_t ret = recvfrom(fd, data, length, 0, (void *)&remote, &size);
	if (ret > 0 && connect(fd, (void *)&remote, size) < 0)
		return -1;
	return ret;
}

/* A custom GnuTLS pull callback also needs an explicit DTLS readiness
 * callback. Poll the wrapped descriptor without consuming its next record. */
static int peer_wait(gnutls_transport_ptr_t transport, unsigned int timeout)
{
	struct pollfd fd = { .fd = (int)(intptr_t)transport, .events = POLLIN };
	return poll(&fd, 1, timeout);
}

/* The peer is deliberately blocking in a separate process. The parent
 * exercises ocserv's real libev adapter and must stay responsive throughout. */
static int peer(int listener, bool datagram, bool encrypted, bool silent,
		int observed)
{
	struct sockaddr_in remote;
	socklen_t size = sizeof(remote);
	unsigned char packet[4096];
	gnutls_session_t session = NULL;
	gnutls_psk_server_credentials_t creds = NULL;
	int fd = listener, ret = 1, first = 0;
	alarm(10);
	if (!datagram) {
		/* Keep the listening descriptor alive until the client connects. */
		fd = accept(listener, NULL, NULL);
		if (fd < 0)
			goto cleanup;
	} else if (!encrypted || silent) {
		/* Keep the first plain request after learning its return address.
		 * DTLS instead learns its peer inside the handshake's pull hook. */
		first = recvfrom(fd, packet, sizeof(packet), 0, (void *)&remote,
				 &size);
		if (first < 0 || connect(fd, (void *)&remote, size))
			goto cleanup;
	}
	if (silent) {
		/* Confirm that the negative test reached the deliberately silent
		 * peer. A setup failure must not masquerade as a successful timeout. */
		unsigned char accepted = 1;
		if (write(observed, &accepted, 1) != 1)
			goto cleanup;
		/* Never reply, including during TLS/DTLS establishment. */
		sleep(5);
		ret = 0;
		goto cleanup;
	}
	if (encrypted) {
		/* Use a real TLS or DTLS handshake, including DTLS retransmission
		 * timers, rather than emulating radcli's descriptor interests. */
		if (gnutls_psk_allocate_server_credentials(&creds) < 0 ||
		    gnutls_init(&session,
				GNUTLS_SERVER |
					(datagram ? GNUTLS_DATAGRAM : 0)) < 0)
			goto cleanup;
		gnutls_psk_set_server_credentials_function(creds, peer_key);
		if (gnutls_priority_set_direct(
			    session,
			    "NORMAL:-KX-ALL:+PSK:-VERS-ALL:+VERS-TLS1.2:+VERS-DTLS1.2",
			    NULL) < 0 ||
		    gnutls_credentials_set(session, GNUTLS_CRD_PSK, creds) < 0)
			goto cleanup;
		gnutls_transport_set_int(session, fd);
		gnutls_handshake_set_timeout(session, 4000);
		if (datagram) {
			/* The first pull consumes ClientHello without losing it. */
			gnutls_transport_set_pull_function(session, peer_pull);
			gnutls_transport_set_pull_timeout_function(session,
								   peer_wait);
			gnutls_dtls_set_timeouts(session, 500, 4000);
		}
		int hs;
		do {
			hs = gnutls_handshake(session);
		} while (hs == GNUTLS_E_AGAIN || hs == GNUTLS_E_INTERRUPTED);
		if (hs < 0) {
			fprintf(stderr, "FAIL: peer handshake: %s\n",
				gnutls_strerror(hs));
			goto cleanup;
		}
	}
	/* One Access-Request and Start/Interim/Stop traverse the same adapter.
 * Detailed accounting attributes are checked by radius-acct-async. */
	for (unsigned int i = 0; i < 4; i++) {
		if ((i == 0 && first ?
			     first :
			     peer_read(fd, session, datagram, packet)) < 20 ||
		    packet[0] != (i == 0 ? 1 : 4) ||
		    peer_reply(fd, session, packet) < 0) {
			fprintf(stderr, "FAIL: peer exchange %u\n", i);
			goto cleanup;
		}
	}
	ret = 0;
cleanup:
	close(observed);
	if (session)
		gnutls_deinit(session);
	if (creds)
		gnutls_psk_free_server_credentials(creds);
	if (fd != listener && fd >= 0)
		close(fd);
	close(listener);
	return ret;
}

/* Consume the adapter-owned reply exactly once on completion. */
static void complete(void *data, int result, radcli_code code,
		     radcli_avp_list *attrs)
{
	completions++;
	completion_result = result;
	completion_code = code;
	radcli_avp_list_free(attrs);
}

int main(int argc, char **argv)
{
	struct sockaddr_in address = {
		.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
	};
	socklen_t size = sizeof(address);
	struct radius_vhost_ctx ctx = { 0 };
	struct ev_loop *loop = NULL;
	void *pool = NULL;
	radcli_avp_list *attrs = NULL;
	radius_request_st *request = NULL;
	char endpoint[64];
	bool datagram, encrypted, silent, shutdown;
	const char *secret;
	int ready[2] = { -1, -1 }, status = 0, result = 1;
	pid_t child = -1;

	if (argc != 3)
		return 1;
	/* Network tests must run through the project's wrapper launcher. Fail
	 * visibly if registration accidentally bypasses its private sandbox. */
	if (getenv("SOCKET_WRAPPER_DIR") == NULL) {
		fprintf(stderr,
			"FAIL: radius-transport requires socket_wrapper\n");
		return 1;
	}
	datagram = !strcmp(argv[1], "udp") || !strcmp(argv[1], "dtls");
	encrypted = !strcmp(argv[1], "tls") || !strcmp(argv[1], "dtls");
	shutdown = !strcmp(argv[2], "shutdown");
	silent = !strcmp(argv[2], "silent") || shutdown;
	secret = encrypted ? (datagram ? "radius/dtls" : "radsec") :
			     "testing123";
	/* Match sec-mod's SIGPIPE handling: peer shutdown is an I/O error,
	 * including during TLS teardown, rather than a process termination. */
	signal(SIGPIPE, SIG_IGN);
	/* Create the socket only in its owner after fork. Closing a duplicate
	 * in the parent would unlink socket_wrapper's synthetic UDP endpoint.
	 * A pipe transfers the kernel-selected port before the client submits. */
	if (pipe(ready) < 0)
		goto cleanup;
	child = fork();
	if (child < 0)
		goto cleanup;
	if (child == 0) {
		int fd =
			socket(AF_INET, datagram ? SOCK_DGRAM : SOCK_STREAM, 0);
		close(ready[0]);
		if (fd < 0 || bind(fd, (void *)&address, sizeof(address)) ||
		    getsockname(fd, (void *)&address, &size) ||
		    (!datagram && listen(fd, 4)) ||
		    write(ready[1], &address.sin_port,
			  sizeof(address.sin_port)) !=
			    sizeof(address.sin_port)) {
			fprintf(stderr,
				"FAIL: could not create isolated RADIUS peer\n");
			_exit(1);
		}
		_exit(peer(fd, datagram, encrypted, silent, ready[1]));
	}
	close(ready[1]);
	ready[1] = -1;
	if (read(ready[0], &address.sin_port, sizeof(address.sin_port)) !=
	    sizeof(address.sin_port))
		goto cleanup;
	snprintf(endpoint, sizeof(endpoint), "127.0.0.1:%u",
		 ntohs(address.sin_port));
	loop = ev_loop_new(0);
	pool = talloc_new(NULL);
	ctx.rh = radcli_ctx_new(0);
	if (!loop || !pool || !ctx.rh)
		goto cleanup;
	/* Configure only through the public API. Built-in dictionary metadata
	 * and the test's private endpoint keep it independent of host config. */
	if (radcli_ctx_set_opt_str(ctx.rh, RADCLI_OPT_AUTHSERVER, endpoint) <
		    0 ||
	    radcli_ctx_set_opt_str(ctx.rh, RADCLI_OPT_ACCTSERVER, endpoint) <
		    0 ||
	    radcli_ctx_set_opt_str(ctx.rh, RADCLI_OPT_SERV_TYPE, argv[1]) < 0 ||
	    radcli_ctx_set_opt_int(ctx.rh, RADCLI_OPT_RADIUS_TIMEOUT,
				   shutdown ? 6 : 1) < 0 ||
	    radcli_ctx_set_opt_int(ctx.rh, RADCLI_OPT_RADIUS_RETRIES,
				   shutdown ? 4 : 0) < 0 ||
	    radcli_ctx_set_secret(ctx.rh,
				  RADCLI_SECRET_AUTH | RADCLI_SECRET_ACCT,
				  secret) < 0)
		goto cleanup;
	if (encrypted &&
	    (radcli_ctx_set_opt_str(ctx.rh, RADCLI_OPT_TLS_PSK_IDENTITY,
				    "ocserv-test") < 0 ||
	     radcli_ctx_set_opt_str(ctx.rh, RADCLI_OPT_TLS_PSK_KEY,
				    "01020304000000000000000000000000") < 0))
		goto cleanup;
	if (radcli_ctx_apply(ctx.rh) < 0)
		goto cleanup;
	for (unsigned int i = 0; i < (silent ? 1 : 4); i++) {
		ev_tstamp before, until;
		unsigned int iterations = 0;
		/* These requests bypass sec-mod, which normally supplies the NAS identity. */
		attrs = radcli_avp_list_new();
		if (!attrs ||
		    radcli_avp_add_str_by_num(attrs, ctx.rh, PW_NAS_IDENTIFIER,
					      0, "test-nas") < 0 ||
		    radcli_avp_add_str_by_num(attrs, ctx.rh, PW_USER_NAME, 0,
					      "transport") < 0)
			goto cleanup;
		if (i || shutdown) {
			/* The three accounting exchanges share one transport context. */
			unsigned int types[] = { 0, PW_STATUS_START,
						 PW_STATUS_ALIVE,
						 PW_STATUS_STOP };
			if (radcli_avp_add_uint32_by_num(
				    attrs, ctx.rh, PW_ACCT_STATUS_TYPE, 0,
				    shutdown ? PW_STATUS_STOP : types[i]) < 0)
				goto cleanup;
		}
		before = ev_time();
		/* Final Stop and stalled establishment use the same millisecond
		 * budget. A six-second connection timeout must not extend it. */
		if (shutdown || i == 3) {
			ev_now_update(loop);
			ctx.shutdown_deadline = ev_now(loop) + 3.;
		}
		if (radius_async_submit(&ctx, pool, loop,
					(i || shutdown) ?
						RADCLI_CODE_ACCOUNTING_REQUEST :
						RADCLI_CODE_ACCESS_REQUEST,
					false, attrs, complete, NULL,
					&request) != ERR_AUTH_PENDING ||
		    ev_time() - before > 0.5) {
			fprintf(stderr,
				"FAIL: %s submission blocked or failed\n",
				argv[1]);
			goto cleanup;
		}
		radcli_avp_list_free(attrs);
		attrs = NULL;
		until = before + 4.;
		while (completions == i && ev_time() < until) {
			/* A nonblocking event-loop turn must return even when a peer
			 * neither completes its handshake nor answers a request. */
			ev_tstamp tick = ev_time();
			ev_run(loop, EVRUN_NOWAIT);
			if (ev_time() - tick > 0.5) {
				fprintf(stderr, "FAIL: %s dispatch blocked\n",
					argv[1]);
				goto cleanup;
			}
			iterations++;
			usleep(1000);
		}
		/* A timeout has no packet code. A successful exchange must
		 * preserve the native reply code for this request type. */
		radcli_code expected = RADCLI_CODE_ACCESS_ACCEPT;
		if (silent)
			expected = 0;
		else if (i || shutdown)
			expected = RADCLI_CODE_ACCOUNTING_RESPONSE;
		if ((completions != (i + 1)) || (completion_code != expected) ||
		    (silent &&
		     ((completion_result == RADCLI_OK) || (iterations < 10))) ||
		    (!silent && (completion_result != RADCLI_OK))) {
			fprintf(stderr,
				"FAIL: %s %s exchange %u, completions=%u result=%d code=%d turns=%u\n",
				argv[1], argv[2], i, completions,
				completion_result, completion_code, iterations);
			goto cleanup;
		}
		request = NULL;
		/* No transport may round 3000 ms down to seconds or inherit the
		 * longer connection timeout while the peer refuses to progress. */
		if (shutdown &&
		    (ev_time() - before < 2.8 || ev_time() - before > 3.5)) {
			fprintf(stderr, "FAIL: %s shutdown took %.3fs\n",
				argv[1], ev_time() - before);
			goto cleanup;
		}
	}
	if (silent) {
		/* A transport timeout alone is insufficient: the peer must have
		 * accepted the connection/datagram and intentionally withheld a reply. */
		struct pollfd observed = { .fd = ready[0], .events = POLLIN };
		unsigned char accepted = 0;
		if (poll(&observed, 1, 1000) != 1 ||
		    read(ready[0], &accepted, 1) != 1 || accepted != 1) {
			fprintf(stderr,
				"FAIL: silent %s peer was never reached\n",
				argv[1]);
			goto cleanup;
		}
	} else {
		/* A successful client is insufficient if the peer rejected any
		 * exchange or timed out before receiving the final Stop. */
		if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
		    WEXITSTATUS(status))
			goto cleanup;
		child = -1;
	}
	result = 0;
cleanup:
	if (result)
		fprintf(stderr, "FAIL: radius-transport %s %s\n", argv[1],
			argv[2]);
	talloc_free(pool);
	if (ctx.rh)
		radius_async_deinit(&ctx);
	radcli_avp_list_free(attrs);
	if (loop)
		ev_loop_destroy(loop);
	if (child > 0) {
		/* Reap the private peer on success, failure, or a silent timeout. */
		kill(child, SIGTERM);
		waitpid(child, &status, 0);
	}
	/* Setup failures also release either end of the readiness pipe. */
	for (unsigned int i = 0; i < ARRAY_SIZE(ready); i++) {
		if (ready[i] >= 0)
			close(ready[i]);
	}
	return result;
}
