/*
 * Copyright (C) 2026 Pierre-Yves Le Borgne
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/* Unit test for cstp_recv_stream_packet(), which splits CSTP packets out of
 * what gnutls_record_recv() returns when the kernel decrypts the TLS records
 * (kTLS, REQ-WORKER-NET-014): there, one read returns several records, the
 * last one possibly in part. kTLS cannot be enabled on the socketpair used
 * here, so the peer writes the CSTP stream in TLS records of random sizes
 * instead: packets start and end anywhere in the records that are read. */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <gnutls/gnutls.h>

#define UNDER_TEST
#include "../src/tlslib.c"

#define PACKETS 2000

static const char *test_name = "setup";

static void fail(const char *fmt, ...)
{
	va_list args;

	fprintf(stderr, "FAIL: %s: ", test_name);
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
	exit(1);
}

static void on_timeout(int sig)
{
	static const char msg[] = "FAIL: timed out\n";

	/* fprintf() is not async-signal-safe */
	if (write(STDERR_FILENO, msg, sizeof(msg) - 1) < 0)
		_exit(2);
	_exit(1);
}

/* xorshift32, from which both processes derive the same packets */
static uint32_t next_rand(uint32_t *state)
{
	uint32_t x = *state;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	return *state = x;
}

/* Writes the n-th packet of the stream into buf and returns its size: a
 * valid CSTP header and up to CSTP_MAX_PACKET_SIZE - 8 bytes of payload. */
static size_t make_packet(unsigned int n, uint8_t *buf)
{
	uint32_t state = 2654435761U * (n + 1);
	size_t len, i;

	if ((n % 50) == 7)
		len = CSTP_MAX_PACKET_SIZE - 8;
	else if ((n % 50) == 13)
		len = next_rand(&state) % (CSTP_MAX_PACKET_SIZE - 7);
	else if ((n % 50) == 21)
		len = 0;
	else
		len = next_rand(&state) % 1500;

	memcpy(buf, "STF\x01", 4);
	buf[4] = len >> 8;
	buf[5] = len & 0xff;
	buf[6] = next_rand(&state);
	buf[7] = 0;
	for (i = 0; i < len; i++)
		buf[8 + i] = next_rand(&state);

	return 8 + len;
}

/* The server's certificate and key, for both peers: the server does not ask
 * the client for a certificate. */
static gnutls_certificate_credentials_t cred;

static void load_credentials(void)
{
	const char *srcdir = getenv("srcdir");
	char cert[512], key[512];
	int ret;

	if (srcdir == NULL)
		srcdir = ".";
	snprintf(cert, sizeof(cert), "%s/certs/server-cert.pem", srcdir);
	snprintf(key, sizeof(key), "%s/certs/server-key.pem", srcdir);

	if (gnutls_certificate_allocate_credentials(&cred) < 0)
		fail("memory error");
	ret = gnutls_certificate_set_x509_key_file(cred, cert, key,
						   GNUTLS_X509_FMT_PEM);
	if (ret < 0)
		fail("cannot load %s: %s", cert, gnutls_strerror(ret));
}

static gnutls_session_t start_session(int fd, unsigned int flags)
{
	gnutls_session_t session = NULL;
	int ret;

	if (gnutls_init(&session, flags) < 0 ||
	    gnutls_set_default_priority(session) < 0)
		fail("cannot set up a TLS session");
	gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE, cred);
	gnutls_transport_set_int(session, fd);

	do {
		ret = gnutls_handshake(session);
	} while (ret < 0 && gnutls_error_is_fatal(ret) == 0);
	if (ret < 0)
		fail("TLS handshake: %s", gnutls_strerror(ret));

	return session;
}

static void send_all(gnutls_session_t session, const void *data, size_t size)
{
	const uint8_t *p = data;
	ssize_t ret;

	while (size > 0) {
		ret = gnutls_record_send(session, p, size);
		if (ret < 0)
			fail("gnutls_record_send: %s", gnutls_strerror(ret));
		p += ret;
		size -= ret;
	}
}

/* Returns the next packet, as cstp_recv_packet() does with kTLS */
static ssize_t recv_packet(worker_st *ws, gnutls_datum_t *data)
{
	ssize_t ret;

	do {
		ret = cstp_recv_stream_packet(ws, data);
	} while (ret == GNUTLS_E_AGAIN || ret == GNUTLS_E_INTERRUPTED);

	return ret;
}

static void expect_packet(worker_st *ws, unsigned int n)
{
	uint8_t expected[CSTP_MAX_PACKET_SIZE];
	size_t size = make_packet(n, expected);
	gnutls_datum_t data;
	const char *what = "contents";
	ssize_t ret;

	ret = recv_packet(ws, &data);
	if (ret <= 0 || ret != (ssize_t)size || data.size != size ||
	    memcmp(data.data, expected, size) != 0) {
		if (ret < 0)
			what = gnutls_strerror(ret);
		fail("packet %u: expected %zu bytes, got %zd (%s)", n, size,
		     ret, what);
	}
}

static void expect_pending(worker_st *ws, bool pending, const char *what)
{
	const char *actual = "true";

	if (cstp_recv_pending(ws) != pending) {
		if (pending)
			actual = "false";
		fail("cstp_recv_pending() is %s %s", actual, what);
	}
}

/* PACKETS packets, in TLS records of random sizes */
static void write_stream(gnutls_session_t session)
{
	uint8_t buf[2 * CSTP_MAX_PACKET_SIZE];
	uint32_t state = 766;
	size_t len = 0, chunk;
	unsigned int n = 0;

	while (n < PACKETS || len > 0) {
		while (n < PACKETS && len < CSTP_MAX_PACKET_SIZE)
			len += make_packet(n++, buf + len);

		chunk = 1 + (next_rand(&state) % CSTP_MAX_PACKET_SIZE);
		if ((next_rand(&state) % 4) == 0)
			chunk = 1 + (chunk % 16);
		if (chunk > len)
			chunk = len;

		send_all(session, buf, chunk);
		memmove(buf, buf + chunk, len - chunk);
		len -= chunk;
	}
}

static void read_stream(worker_st *ws)
{
	unsigned int n;

	for (n = 0; n < PACKETS; n++)
		expect_packet(ws, n);
	expect_pending(ws, false, "at the end of the stream");
}

/* Three packets in one record; then a packet and the first 5 bytes of the
 * next one in a record, and the rest of it in another */
static void write_one_record(gnutls_session_t session)
{
	uint8_t buf[3 * CSTP_MAX_PACKET_SIZE];
	size_t size, first;

	size = make_packet(21, buf);
	size += make_packet(1, buf + size);
	size += make_packet(2, buf + size);
	send_all(session, buf, size);

	first = make_packet(3, buf);
	size = first + make_packet(4, buf + first);
	send_all(session, buf, first + 5);
	send_all(session, buf + first + 5, size - first - 5);
}

static void read_one_record(worker_st *ws)
{
	expect_packet(ws, 21);
	expect_pending(ws, true, "with two packets left in the buffer");
	expect_packet(ws, 1);
	expect_pending(ws, true, "with a packet left in the buffer");
	expect_packet(ws, 2);
	expect_pending(ws, false, "with an empty buffer");
	expect_packet(ws, 3);
	expect_pending(ws, false, "with 5 bytes of a header in the buffer");
	expect_packet(ws, 4);
}

static void expect_error(worker_st *ws)
{
	gnutls_datum_t data;
	ssize_t ret;

	expect_pending(ws, true, "with an invalid header in the buffer");
	ret = recv_packet(ws, &data);
	if (ret != GNUTLS_E_UNEXPECTED_PACKET_LENGTH)
		fail("expected GNUTLS_E_UNEXPECTED_PACKET_LENGTH, got %zd",
		     ret);
}

/* A packet, then a header whose magic is wrong. The rest of what the header
 * announces never comes: the error must not wait for it. */
static void write_bad_magic(gnutls_session_t session)
{
	uint8_t buf[CSTP_MAX_PACKET_SIZE + 8];
	size_t size = make_packet(1, buf);

	memcpy(buf + size, "STF\x02\x00\x10\x00\x00", 8);
	send_all(session, buf, size + 8);
}

static void write_bad_byte7(gnutls_session_t session)
{
	uint8_t buf[CSTP_MAX_PACKET_SIZE + 8];
	size_t size = make_packet(1, buf);

	memcpy(buf + size, "STF\x01\x00\x10\x00\x01", 8);
	send_all(session, buf, size + 8);
}

/* a header announcing one byte more than a TLS record can carry */
static void write_too_long(gnutls_session_t session)
{
	uint8_t buf[CSTP_MAX_PACKET_SIZE + 8];
	size_t size = make_packet(1, buf);
	size_t len = CSTP_MAX_PACKET_SIZE - 7;

	memcpy(buf + size, "STF\x01", 4);
	buf[size + 4] = len >> 8;
	buf[size + 5] = len & 0xff;
	buf[size + 6] = 0;
	buf[size + 7] = 0;
	send_all(session, buf, size + 8);
}

static void read_bad_header(worker_st *ws)
{
	expect_packet(ws, 1);
	expect_error(ws);
}

/* A packet, then half of one, then the end of the connection */
static void write_truncated(gnutls_session_t session)
{
	uint8_t buf[2 * CSTP_MAX_PACKET_SIZE];
	size_t size = make_packet(1, buf);
	size_t next = make_packet(2, buf + size);

	send_all(session, buf, size + (next / 2));
	gnutls_bye(session, GNUTLS_SHUT_WR);
}

static void read_truncated(worker_st *ws)
{
	gnutls_datum_t data;
	ssize_t ret;

	expect_packet(ws, 1);
	ret = recv_packet(ws, &data);
	if (ret != 0)
		fail("expected the end of the connection (0), got %zd", ret);
}

static void run(const char *name, void (*writer)(gnutls_session_t),
		void (*reader)(worker_st *))
{
	gnutls_session_t session;
	worker_st *ws;
	int fd[2], status;
	uint8_t byte;
	pid_t child;

	test_name = name;
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd) < 0)
		fail("socketpair failed");

	/* or the child would print what the parent has buffered */
	fflush(stdout);
	child = fork();
	if (child < 0)
		fail("fork failed");
	if (child == 0) {
		close(fd[0]);
		session = start_session(fd[1], GNUTLS_CLIENT);
		writer(session);
		/* keep the connection until the reader is done */
		while (gnutls_record_recv(session, &byte, 1) > 0)
			;
		gnutls_deinit(session);
		gnutls_certificate_free_credentials(cred);
		exit(0);
	}

	close(fd[1]);
	alarm(60);
	ws = talloc_zero(NULL, worker_st);
	if (ws == NULL)
		fail("memory error");
	ws->session = start_session(fd[0], GNUTLS_SERVER);
	reader(ws);
	alarm(0);

	gnutls_deinit(ws->session);
	talloc_free(ws);
	close(fd[0]);
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		fail("the writer failed");
	printf("ok: %s\n", name);
}

int main(void)
{
	signal(SIGALRM, on_timeout);
	load_credentials();

	run("random record sizes", write_stream, read_stream);
	run("several packets per read", write_one_record, read_one_record);
	run("wrong magic", write_bad_magic, read_bad_header);
	run("non-zero byte 7", write_bad_byte7, read_bad_header);
	run("packet larger than a record", write_too_long, read_bad_header);
	run("truncated packet", write_truncated, read_truncated);

	gnutls_certificate_free_credentials(cred);
	return 0;
}
