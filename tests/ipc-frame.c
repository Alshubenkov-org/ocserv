/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "common/common.h"
#include <stdio.h>
#include <unistd.h>

/* The policy is supplied by the receiving protocol, before allocation. */
static unsigned int limit(uint8_t cmd)
{
	return cmd == 1 ? 16 : 0;
}

int main(void)
{
	void *pool = talloc_new(NULL);
	ipc_frame_st frame = { 0 };
	int fd[2], result = 1;
	uint32_t length = 17;
	uint8_t wire[8] = { 1 };
	if (!pool || socketpair(AF_UNIX, SOCK_STREAM, 0, fd))
		return 1;
	/* Reject an oversized frame before accepting or allocating its body. */
	memcpy(wire + 1, &length, 4);
	if (write(fd[0], wire, 5) != 5 ||
	    ipc_frame_recv(pool, fd[1], &frame, limit) >= 0 || frame.data) {
		fprintf(stderr,
			"FAIL: oversized frame accepted or allocated\n");
		goto cleanup;
	}
	memset(&frame, 0, sizeof(frame));
	length = 3;
	memcpy(wire + 1, &length, 4);
	memcpy(wire + 5, "abc", 3);
	/* Neither an incomplete header nor body may block or report success. */
	for (unsigned int i = 0; i < sizeof(wire); i++) {
		if (write(fd[0], wire + i, 1) != 1 ||
		    ipc_frame_recv(pool, fd[1], &frame, limit) !=
			    (i == sizeof(wire) - 1)) {
			fprintf(stderr, "FAIL: incremental frame byte %u\n", i);
			goto cleanup;
		}
	}
	if (frame.length != 3 || memcmp(frame.data, "abc", 3)) {
		fprintf(stderr, "FAIL: frame contents changed\n");
		goto cleanup;
	}
	result = 0;
cleanup:
	close(fd[0]);
	close(fd[1]);
	talloc_free(pool);
	return result;
}
