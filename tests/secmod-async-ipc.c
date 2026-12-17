/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include "vpn.h"
#include "common/common.h"
#include "test-ipc.h"

static int connect_secmod(const char *path)
{
	struct sockaddr_un address = { .sun_family = AF_UNIX };
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	strlcpy(address.sun_path, path, sizeof(address.sun_path));
	if (connect(fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

int main(int argc, char **argv)
{
	SecGetPkMsg request = SEC_GET_PK_MSG__INIT;
	SecGetPkMsg *reply = NULL;
	uint8_t frame[64], cmd;
	uint32_t length;
	int stalled = -1, active = -1, ret = 1;
	void *pool = talloc_new(NULL);
	struct pollfd readable;
	size_t prefix;

	if (argc != 2 || pool == NULL) {
		fprintf(stderr, "FAIL: expected sec-mod socket path\n");
		goto cleanup;
	}
	frame[0] = CMD_SEC_GET_PK;
	request.has_bits = 1;
	length = sec_get_pk_msg__get_packed_size(&request);
	memcpy(frame + 1, &length, sizeof(length));
	sec_get_pk_msg__pack(&request, frame + 5);

	for (prefix = 1; prefix <= 6; prefix += 5) {
		stalled = connect_secmod(argv[1]);
		active = connect_secmod(argv[1]);
		if (stalled < 0 || active < 0 ||
		    write(stalled, frame, prefix) != (ssize_t)prefix) {
			fprintf(stderr, "FAIL: connect/write partial IPC: %s\n",
				strerror(errno));
			goto cleanup;
		}
		if (send_msg(pool, active, CMD_SEC_GET_PK, &request,
			     (pack_size_func)sec_get_pk_msg__get_packed_size,
			     (pack_func)sec_get_pk_msg__pack) < 0)
			goto cleanup;
		readable.fd = active;
		readable.events = POLLIN;
		if (poll(&readable, 1, 1000) != 1) {
			fprintf(stderr,
				"FAIL: a %zu-byte partial IPC frame blocked an independent key request\n",
				prefix);
			goto cleanup;
		}
		/* Decode the complete reply independently of the stalled peer. */
		ipc_frame_st response = { 0 };
		if (test_read_frame(pool, active, &response, CMD_SEC_GET_PK) <
			    0 ||
		    !response.length || response.length > sizeof(frame)) {
			fprintf(stderr, "FAIL: invalid key reply frame\n");
			goto cleanup;
		}
		reply = sec_get_pk_msg__unpack(NULL, response.length,
					       response.data);
		if (reply == NULL || reply->pk == 0 || !reply->has_bits ||
		    reply->bits == 0) {
			fprintf(stderr, "FAIL: missing pk/bits in key reply\n");
			goto cleanup;
		}
		sec_get_pk_msg__free_unpacked(reply, NULL);
		reply = NULL;
		/* Partial input must expire independently of a successful peer.
		 * Waiting for EOF proves the server releases the stalled socket. */
		readable.fd = stalled;
		if (poll(&readable, 1, (MAX_WAIT_SECS + 2) * 1000) != 1 ||
		    recv(stalled, &cmd, 1, 0) != 0) {
			fprintf(stderr,
				"FAIL: incomplete %zu-byte IPC frame did not expire\n",
				prefix);
			goto cleanup;
		}
		close(active);
		close(stalled);
		active = stalled = -1;
		frame[0] = CMD_SEC_GET_PK;
		memcpy(frame + 1, &length, sizeof(length));
		sec_get_pk_msg__pack(&request, frame + 5);
	}
	/* A valid command with an oversized length is rejected from its header;
	 * the peer need not send the declared body to trigger connection close. */
	stalled = connect_secmod(argv[1]);
	length = MAX_MSG_SIZE + 1;
	memcpy(frame + 1, &length, sizeof(length));
	if (stalled < 0 || write(stalled, frame, 5) != 5) {
		fprintf(stderr, "FAIL: could not send oversized IPC header\n");
		goto cleanup;
	}
	readable.fd = stalled;
	if (poll(&readable, 1, 1000) != 1 || recv(stalled, &cmd, 1, 0) != 0) {
		fprintf(stderr, "FAIL: oversized IPC frame was not rejected\n");
		goto cleanup;
	}
	ret = 0;
cleanup:
	if (reply != NULL)
		sec_get_pk_msg__free_unpacked(reply, NULL);
	if (active >= 0)
		close(active);
	if (stalled >= 0)
		close(stalled);
	talloc_free(pool);
	return ret;
}
