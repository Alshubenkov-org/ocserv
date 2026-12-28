/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OCSERV_TEST_IPC_H
#define OCSERV_TEST_IPC_H
#include <poll.h>
#include "common/common.h"

/* Permit the large administrative reply used to force short kernel writes. */
static inline unsigned int test_frame_limit(uint8_t cmd)
{
	if (cmd == CMD_SECM_SESSION_REPLY)
		return 1024 * 1024;
	return MAX_MSG_SIZE;
}

/* Wait for a complete frame using the same incremental reader as main.
 * Each fixture owns the payload below its pool until it has checked it. */
static inline int test_read_frame(void *pool, int fd, ipc_frame_st *frame,
				  uint8_t expected)
{
	struct pollfd pfd = { .fd = fd, .events = POLLIN };
	int ret;
	do {
		if (poll(&pfd, 1, 5000) != 1)
			return -1;
		ret = ipc_frame_recv(pool, fd, frame, test_frame_limit);
	} while (ret == 0);
	if (ret < 0 || frame->header[0] != expected)
		return -1;
	return 0;
}
#endif /* OCSERV_TEST_IPC_H */
