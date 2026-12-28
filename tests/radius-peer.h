/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OCSERV_TEST_RADIUS_PEER_H
#define OCSERV_TEST_RADIUS_PEER_H
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

/* The Python peer supplies the same response for native and full-daemon
 * tests. Pass one decrypted request through the inherited datagram socket.
 * A bounded wait makes a lost fixture fail independently of radcli timers. */
static inline ssize_t radius_peer_reply(const unsigned char *request,
					unsigned char *reply, size_t capacity)
{
	struct pollfd peer = { .fd = STDIN_FILENO, .events = POLLIN };
	size_t len = ((size_t)request[2] << 8) | request[3];
	if (len < 20 || len > 4096 ||
	    send(peer.fd, request, len, 0) != (ssize_t)len ||
	    poll(&peer, 1, 2000) != 1)
		return -1;
	return recv(peer.fd, reply, capacity, 0);
}
#endif /* OCSERV_TEST_RADIUS_PEER_H */
