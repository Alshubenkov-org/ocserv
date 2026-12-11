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

#ifndef OC_WORKER_DTLS_BATCH_H
#define OC_WORKER_DTLS_BATCH_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#define DTLS_BATCH_SIZE 16U
/* Multiple of 64 B, strictly larger than max DTLS 1.2/1.3 record (16640 B). */
#define DTLS_BATCH_SLOT_SIZE 16896U

struct dtls_batch_st {
	unsigned int rx_head;
	unsigned int rx_count;
	unsigned int tx_count;
	unsigned int tx_active;
	size_t rx_lens[DTLS_BATCH_SIZE];
	size_t tx_lens[DTLS_BATCH_SIZE];
#ifdef __linux__
	struct mmsghdr rx_msgs[DTLS_BATCH_SIZE];
	struct mmsghdr tx_msgs[DTLS_BATCH_SIZE];
	struct iovec rx_iovs[DTLS_BATCH_SIZE];
	struct iovec tx_iovs[DTLS_BATCH_SIZE];
#endif /* __linux__ */
	uint8_t rx_bufs[DTLS_BATCH_SIZE][DTLS_BATCH_SLOT_SIZE];
	uint8_t tx_bufs[DTLS_BATCH_SIZE][DTLS_BATCH_SLOT_SIZE];
};

void dtls_batch_init(struct dtls_batch_st *b);
void dtls_batch_reset(struct dtls_batch_st *b);

unsigned int dtls_rx_batch_pending(const struct dtls_batch_st *b);
ssize_t dtls_rx_batch_pop(struct dtls_batch_st *b, int fd, void *dst,
			  size_t dst_size);

void dtls_tx_batch_begin(struct dtls_batch_st *b);
unsigned int dtls_tx_batch_pending(const struct dtls_batch_st *b);
ssize_t dtls_tx_batch_enqueue(struct dtls_batch_st *b, int fd, const void *data,
			      size_t size);
int dtls_tx_batch_flush(struct dtls_batch_st *b, int fd);

#endif /* OC_WORKER_DTLS_BATCH_H */
