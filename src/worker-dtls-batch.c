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

#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif /* _GNU_SOURCE */
#endif /* __linux__ */

#include <config.h>

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include "worker-dtls-batch.h"

#ifdef __linux__
static void dtls_batch_init_os(struct dtls_batch_st *b)
{
	unsigned int i;

	for (i = 0; i < DTLS_BATCH_SIZE; i++) {
		memset(&b->rx_msgs[i], 0, sizeof(b->rx_msgs[i]));
		b->rx_iovs[i].iov_base = b->rx_bufs[i];
		b->rx_iovs[i].iov_len = DTLS_BATCH_SLOT_SIZE;
		b->rx_msgs[i].msg_hdr.msg_iov = &b->rx_iovs[i];
		b->rx_msgs[i].msg_hdr.msg_iovlen = 1;

		memset(&b->tx_msgs[i], 0, sizeof(b->tx_msgs[i]));
		b->tx_iovs[i].iov_base = b->tx_bufs[i];
		b->tx_iovs[i].iov_len = 0;
		b->tx_msgs[i].msg_hdr.msg_iov = &b->tx_iovs[i];
		b->tx_msgs[i].msg_hdr.msg_iovlen = 1;
	}
}

static int dtls_rx_fill_os(struct dtls_batch_st *b, int fd)
{
	int n;
	unsigned int i;

	for (i = 0; i < DTLS_BATCH_SIZE; i++) {
		b->rx_iovs[i].iov_len = DTLS_BATCH_SLOT_SIZE;
		b->rx_msgs[i].msg_len = 0;
	}

	n = recvmmsg(fd, b->rx_msgs, DTLS_BATCH_SIZE, MSG_DONTWAIT, NULL);
	if (n < 0 && errno == ENOSYS) {
		ssize_t r = recv(fd, b->rx_bufs[0], DTLS_BATCH_SLOT_SIZE,
				 MSG_DONTWAIT);
		if (r < 0)
			return -1;
		b->rx_lens[0] = (size_t)r;
		b->rx_head = 0;
		b->rx_count = 1;
		return 1;
	}
	if (n <= 0)
		return n;

	for (i = 0; i < (unsigned int)n; i++)
		b->rx_lens[i] = b->rx_msgs[i].msg_len;
	b->rx_head = 0;
	b->rx_count = (unsigned int)n;
	return n;
}

static int dtls_tx_flush_os(struct dtls_batch_st *b, int fd)
{
	unsigned int sent = 0;
	unsigned int i;

	for (i = 0; i < b->tx_count; i++) {
		b->tx_iovs[i].iov_base = b->tx_bufs[i];
		b->tx_iovs[i].iov_len = b->tx_lens[i];
		b->tx_msgs[i].msg_len = 0;
	}

	while (sent < b->tx_count) {
		int n = sendmmsg(fd, &b->tx_msgs[sent], b->tx_count - sent,
				 MSG_DONTWAIT);
		if (n < 0 && errno == ENOSYS) {
			while (sent < b->tx_count) {
				ssize_t r = send(fd, b->tx_bufs[sent],
						 b->tx_lens[sent],
						 MSG_DONTWAIT);
				if (r < 0)
					goto partial;
				sent++;
			}
			break;
		}
		if (n <= 0)
			goto partial;
		sent += (unsigned int)n;
	}

	b->tx_count = 0;
	return 0;

partial:
	if (sent > 0 && sent < b->tx_count) {
		unsigned int rem = b->tx_count - sent;
		unsigned int j;

		for (j = 0; j < rem; j++) {
			memmove(b->tx_bufs[j], b->tx_bufs[sent + j],
				b->tx_lens[sent + j]);
			b->tx_lens[j] = b->tx_lens[sent + j];
		}
		b->tx_count = rem;
	}
	return -1;
}
#else
static void dtls_batch_init_os(struct dtls_batch_st *b)
{
	(void)b;
}

static int dtls_rx_fill_os(struct dtls_batch_st *b, int fd)
{
	ssize_t r = recv(fd, b->rx_bufs[0], DTLS_BATCH_SLOT_SIZE, MSG_DONTWAIT);

	if (r < 0)
		return -1;
	b->rx_lens[0] = (size_t)r;
	b->rx_head = 0;
	b->rx_count = 1;
	return 1;
}

static int dtls_tx_flush_os(struct dtls_batch_st *b, int fd)
{
	unsigned int sent = 0;

	while (sent < b->tx_count) {
		ssize_t r = send(fd, b->tx_bufs[sent], b->tx_lens[sent],
				 MSG_DONTWAIT);
		if (r < 0) {
			if (sent > 0) {
				unsigned int rem = b->tx_count - sent;
				unsigned int j;

				for (j = 0; j < rem; j++) {
					memmove(b->tx_bufs[j],
						b->tx_bufs[sent + j],
						b->tx_lens[sent + j]);
					b->tx_lens[j] = b->tx_lens[sent + j];
				}
				b->tx_count = rem;
			}
			return -1;
		}
		sent++;
	}
	b->tx_count = 0;
	return 0;
}
#endif /* __linux__ */

void dtls_batch_init(struct dtls_batch_st *b)
{
	if (b == NULL)
		return;
	b->rx_head = 0;
	b->rx_count = 0;
	b->tx_count = 0;
	b->tx_active = 0;
	dtls_batch_init_os(b);
}

void dtls_batch_reset(struct dtls_batch_st *b)
{
	if (b == NULL)
		return;
	b->rx_head = 0;
	b->rx_count = 0;
	b->tx_count = 0;
	b->tx_active = 0;
}

unsigned int dtls_rx_batch_pending(const struct dtls_batch_st *b)
{
	if (b == NULL || b->rx_head >= b->rx_count)
		return 0;
	return b->rx_count - b->rx_head;
}

ssize_t dtls_rx_batch_pop(struct dtls_batch_st *b, int fd, void *dst,
			  size_t dst_size)
{
	size_t len;

	if (b == NULL || fd < 0 || (dst == NULL && dst_size > 0)) {
		errno = EINVAL;
		return -1;
	}

	if (b->rx_head >= b->rx_count) {
		int n = dtls_rx_fill_os(b, fd);
		if (n < 0)
			return -1;
		if (n == 0) {
			errno = EAGAIN;
			return -1;
		}
	}

	if ((b->rx_head + 2U) < b->rx_count)
		__builtin_prefetch(b->rx_bufs[b->rx_head + 2U], 0, 3);

	len = b->rx_lens[b->rx_head];
	if (len > dst_size)
		len = dst_size;
	if (len > 0)
		memcpy(dst, b->rx_bufs[b->rx_head], len);
	b->rx_head++;
	if (b->rx_head == b->rx_count) {
		b->rx_head = 0;
		b->rx_count = 0;
	}
	return (ssize_t)len;
}

void dtls_tx_batch_begin(struct dtls_batch_st *b)
{
	if (b == NULL)
		return;
	b->tx_active = 1;
}

unsigned int dtls_tx_batch_pending(const struct dtls_batch_st *b)
{
	if (b == NULL)
		return 0;
	return b->tx_count;
}

ssize_t dtls_tx_batch_enqueue(struct dtls_batch_st *b, int fd, const void *data,
			      size_t size)
{
	if (b == NULL || fd < 0 || (data == NULL && size > 0)) {
		errno = EINVAL;
		return -1;
	}

	if (b->tx_active == 0 || size > DTLS_BATCH_SLOT_SIZE) {
		if (b->tx_count > 0 && dtls_tx_flush_os(b, fd) < 0)
			return -1;
		return send(fd, data, size, 0);
	}

	if (b->tx_count >= DTLS_BATCH_SIZE) {
		if (dtls_tx_flush_os(b, fd) < 0)
			return -1;
	}

	if (size > 0)
		memcpy(b->tx_bufs[b->tx_count], data, size);
	b->tx_lens[b->tx_count] = size;
	b->tx_count++;

	if (b->tx_count >= DTLS_BATCH_SIZE) {
		if (dtls_tx_flush_os(b, fd) < 0 && errno != EAGAIN &&
		    errno != EWOULDBLOCK && errno != EINTR) {
			b->tx_count = 0;
			return -1;
		}
	}
	return (ssize_t)size;
}

int dtls_tx_batch_flush(struct dtls_batch_st *b, int fd)
{
	if (b == NULL)
		return 0;
	b->tx_active = 0;
	if (b->tx_count == 0)
		return 0;
	if (fd < 0) {
		errno = EINVAL;
		return -1;
	}
	return dtls_tx_flush_os(b, fd);
}
