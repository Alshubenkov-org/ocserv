/*
 * Copyright (C) 2026 Pavel Lavrukhin
 *
 * This file is part of ocserv.
 *
 * ocserv is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <config.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "worker-dtls-batch.h"

static unsigned test_rx_batch(int sv[2])
{
	struct dtls_batch_st *b = calloc(1, sizeof(*b));
	unsigned fail = 0;
	unsigned i;
	uint8_t pkt[64];
	uint8_t out[64];

	if (b == NULL)
		return 1;
	dtls_batch_init(b);

	/* Send 10 distinct datagrams into sv[1] */
	for (i = 0; i < 10; i++) {
		memset(pkt, (int)(0x30 + i), 32 + i);
		if (send(sv[1], pkt, 32 + i, 0) != (ssize_t)(32 + i)) {
			fprintf(stderr, "FAIL: send %u failed\n", i);
			fail++;
		}
	}

	/* Pop all 10 via batched RX */
	for (i = 0; i < 10; i++) {
		ssize_t r = dtls_rx_batch_pop(b, sv[0], out, sizeof(out));
		memset(pkt, (int)(0x30 + i), 32 + i);
		if (r != (ssize_t)(32 + i) || memcmp(out, pkt, 32 + i) != 0) {
			fprintf(stderr, "FAIL: rx pop %u got=%zd expected=%u\n",
				i, r, 32 + i);
			fail++;
		}
		if (i == 0 && dtls_rx_batch_pending(b) != 9) {
			fprintf(stderr,
				"FAIL: rx pending after first pop=%u (expected 9)\n",
				dtls_rx_batch_pending(b));
			fail++;
		}
	}

	if (dtls_rx_batch_pending(b) != 0) {
		fprintf(stderr, "FAIL: rx pending not 0 after drain\n");
		fail++;
	}

	/* Next pop must return -1 with EAGAIN */
	errno = 0;
	if (dtls_rx_batch_pop(b, sv[0], out, sizeof(out)) != -1 ||
	    (errno != EAGAIN && errno != EWOULDBLOCK)) {
		fprintf(stderr, "FAIL: empty rx pop errno=%d\n", errno);
		fail++;
	}

	/* Truncation safety: send 40 B, read into 16 B */
	memset(pkt, 0xaa, 40);
	if (send(sv[1], pkt, 40, 0) == 40) {
		uint8_t small[20];
		ssize_t r;

		memset(small, 0x55, sizeof(small));
		r = dtls_rx_batch_pop(b, sv[0], small, 16);
		if (r != 16 || small[15] != 0xaa || small[16] != 0x55) {
			fprintf(stderr, "FAIL: rx truncation r=%zd\n", r);
			fail++;
		}
	}

	free(b);
	return fail;
}

static unsigned test_tx_batch(int sv[2])
{
	struct dtls_batch_st *b = calloc(1, sizeof(*b));
	unsigned fail = 0;
	unsigned i;
	uint8_t pkt[64];
	uint8_t out[64];

	if (b == NULL)
		return 1;
	dtls_batch_init(b);

	/* Inactive TX sends immediately */
	memset(pkt, 0x77, 24);
	if (dtls_tx_batch_enqueue(b, sv[0], pkt, 24) != 24 ||
	    dtls_tx_batch_pending(b) != 0) {
		fprintf(stderr, "FAIL: inactive tx did not send immediately\n");
		fail++;
	}
	if (recv(sv[1], out, sizeof(out), MSG_DONTWAIT) != 24 ||
	    memcmp(out, pkt, 24) != 0) {
		fprintf(stderr, "FAIL: inactive tx packet not received\n");
		fail++;
	}

	/* Burst-scoped TX buffers until flush */
	dtls_tx_batch_begin(b);
	for (i = 0; i < 6; i++) {
		memset(pkt, (int)(0x60 + i), 20 + i);
		if (dtls_tx_batch_enqueue(b, sv[0], pkt, 20 + i) !=
		    (ssize_t)(20 + i)) {
			fprintf(stderr, "FAIL: tx enqueue %u failed\n", i);
			fail++;
		}
	}
	if (dtls_tx_batch_pending(b) != 6) {
		fprintf(stderr, "FAIL: tx pending=%u expected 6\n",
			dtls_tx_batch_pending(b));
		fail++;
	}
	if (dtls_tx_batch_flush(b, sv[0]) < 0 ||
	    dtls_tx_batch_pending(b) != 0) {
		fprintf(stderr, "FAIL: tx flush failed\n");
		fail++;
	}
	for (i = 0; i < 6; i++) {
		ssize_t r = recv(sv[1], out, sizeof(out), MSG_DONTWAIT);
		memset(pkt, (int)(0x60 + i), 20 + i);
		if (r != (ssize_t)(20 + i) || memcmp(out, pkt, 20 + i) != 0) {
			fprintf(stderr, "FAIL: tx recv %u got=%zd\n", i, r);
			fail++;
		}
	}

	/* Auto-flush on DTLS_BATCH_SIZE + 3 */
	dtls_tx_batch_begin(b);
	for (i = 0; i < (DTLS_BATCH_SIZE + 3); i++) {
		uint8_t v = (uint8_t)i;
		if (dtls_tx_batch_enqueue(b, sv[0], &v, 1) != 1) {
			fprintf(stderr, "FAIL: auto-flush enqueue %u\n", i);
			fail++;
		}
	}
	if (dtls_tx_batch_pending(b) != 3) {
		fprintf(stderr, "FAIL: auto-flush pending=%u expected 3\n",
			dtls_tx_batch_pending(b));
		fail++;
	}
	if (dtls_tx_batch_flush(b, sv[0]) < 0 ||
	    dtls_tx_batch_pending(b) != 0) {
		fprintf(stderr, "FAIL: auto-flush final flush failed\n");
		fail++;
	}
	for (i = 0; i < (DTLS_BATCH_SIZE + 3); i++) {
		uint8_t v = 0xff;
		if (recv(sv[1], &v, 1, MSG_DONTWAIT) != 1 || v != (uint8_t)i) {
			fprintf(stderr, "FAIL: auto-flush recv %u got=%u\n", i,
				v);
			fail++;
		}
	}

	/* Reset clears pending TX and deactivates batching */
	dtls_tx_batch_begin(b);
	(void)dtls_tx_batch_enqueue(b, sv[0], pkt, 16);
	dtls_batch_reset(b);
	if (dtls_tx_batch_pending(b) != 0 || dtls_rx_batch_pending(b) != 0 ||
	    b->tx_active != 0) {
		fprintf(stderr, "FAIL: dtls_batch_reset did not clear state\n");
		fail++;
	}

	free(b);
	return fail;
}

static unsigned test_negative_bounds(void)
{
	unsigned fail = 0;
	uint8_t buf[16];

	if (dtls_rx_batch_pending(NULL) != 0 ||
	    dtls_tx_batch_pending(NULL) != 0) {
		fprintf(stderr, "FAIL: NULL pending not 0\n");
		fail++;
	}
	if (dtls_rx_batch_pop(NULL, -1, buf, sizeof(buf)) != -1) {
		fprintf(stderr, "FAIL: NULL rx pop did not fail\n");
		fail++;
	}
	if (dtls_tx_batch_enqueue(NULL, -1, buf, sizeof(buf)) != -1) {
		fprintf(stderr, "FAIL: NULL tx enqueue did not fail\n");
		fail++;
	}
	if (dtls_tx_batch_flush(NULL, -1) != 0) {
		fprintf(stderr, "FAIL: NULL tx flush did not return 0\n");
		fail++;
	}
	dtls_batch_reset(NULL);
	return fail;
}

int main(void)
{
	int sv[2];
	unsigned failures = 0;

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) != 0) {
		perror("socketpair");
		return 1;
	}

	failures += test_rx_batch(sv);
	failures += test_tx_batch(sv);
	failures += test_negative_bounds();

	close(sv[0]);
	close(sv[1]);
	return failures ? 1 : 0;
}
