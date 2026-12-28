/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <config.h>
#include <poll.h>
#include <sys/wait.h>
#include "vpn.h"
#include "sec-mod.h"
#include "sec-mod-auth.h"
#include "test-ipc.h"

/* Only the IPC event loop runs in the child. Keep its diagnostics visible. */
void _seclog(const sec_mod_st *sec, int priority, const char *fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
}
void sec_mod_signal(sec_mod_st *sec, int signo)
{
}
void sec_mod_shutdown(sec_mod_st *sec)
{
}

/* The first command produces a frame that cannot fit in the send buffer.
 * The next command produces a distinguishable, short frame on either fd. */
static size_t reply_size(const void *msg)
{
	return *(const uint8_t *)msg == CMD_SECM_SESSION_OPEN ? 1024 * 1024 : 1;
}

static size_t pack_reply(const void *msg, uint8_t *out)
{
	size_t size = reply_size(msg);
	memset(out, *(const uint8_t *)msg, size);
	return size;
}

static bool pending_test;
static bool ceiling_test;
static bool full_queue_test;

/* Use the payload to distinguish the two completions on the wire. */
static int send_reply(sec_mod_st *sec, int fd, uint8_t value)
{
	return sec_mod_send_msg(sec, fd, CMD_SECM_SESSION_REPLY, &value,
				reply_size, pack_reply) < 0 ?
		       ERR_BAD_COMMAND :
		       0;
}

/* A large first frame stalls the socket until the parent drains it.
 * Fill the remaining ordinary slots with small frames in the same turn,
 * before the loop can read another command or the parent can make room. */
static int fill_reply_queue(sec_mod_st *sec, int fd)
{
	uint8_t value = 'F';

	if (send_reply(sec, fd, CMD_SECM_SESSION_OPEN) < 0)
		return ERR_BAD_COMMAND;
	for (unsigned int i = 1; i < SECMOD_REPLY_HIGH_WATER; i++) {
		if (send_reply(sec, fd, value) < 0)
			return ERR_BAD_COMMAND;
	}

	/* A statistics report cannot spend a pending session's reply slot. */
	if (sec_mod_send_msg(sec, fd, CMD_SECM_STATS, &value, reply_size,
			     pack_reply) >= 0) {
		fprintf(stderr,
			"FAIL: statistics exceeded the ordinary queue limit\n");
		return ERR_BAD_COMMAND;
	}
	return 0;
}

/* Reserve all deferred replies through the production admission API. */
static int reserve_all(sec_mod_st *sec)
{
	for (unsigned int i = 0; i < SECMOD_MAX_PENDING_OPENS; i++) {
		if (!sec_mod_open_reserve(sec)) {
			fprintf(stderr, "FAIL: reservation %u refused\n",
				i + 1);
			return ERR_BAD_COMMAND;
		}
	}
	return 0;
}

/* Model a burst of completions while main cannot drain the ordinary queue.
 * Keep the last reservation until the absolute frame bound is checked. */
static int queue_completions(sec_mod_st *sec)
{
	int fd = sec->cmd_fd;

	if (fill_reply_queue(sec, fd) < 0)
		return ERR_BAD_COMMAND;
	for (unsigned int i = 0; i < SECMOD_MAX_PENDING_OPENS; i++) {
		/* Number each completion so the reader can detect reordering.
		 * The marker matching SESSION_OPEN also forces partial writes. */
		if (send_reply(sec, fd, (uint8_t)i) < 0) {
			fprintf(stderr, "FAIL: completion %u refused\n", i);
			return ERR_BAD_COMMAND;
		}
		if (((i + 1) == SECMOD_MAX_PENDING_OPENS) &&
		    (send_reply(sec, fd, 'X') >= 0)) {
			fprintf(stderr,
				"FAIL: extra reply accepted at capacity\n");
			return ERR_BAD_COMMAND;
		}
		sec_mod_open_release(sec);
	}

	/* Only the independent channel can let the parent start draining. */
	return send_reply(sec, sec->cmd_fd_sync, 'B');
}

int sec_mod_dispatch(sec_mod_st *sec, int fd, pid_t pid, bool main, uint8_t cmd,
		     uint8_t *data, size_t length)
{
	static unsigned int opens;
	static bool released;

	/* A second command runs only after the parent drains the burst.
	 * Reacquire every credit to catch even a single leaked reservation. */
	if (full_queue_test) {
		if ((fd != sec->cmd_fd) || (cmd != CMD_SECM_SESSION_OPEN) ||
		    (reserve_all(sec) < 0))
			return ERR_BAD_COMMAND;
		if (!released) {
			released = true;
			return queue_completions(sec);
		}
		for (unsigned int i = 0; i < SECMOD_MAX_PENDING_OPENS; i++)
			sec_mod_open_release(sec);
		return send_reply(sec, fd, 'D');
	}

	/* Fill the production reservation budget through the public API.
	 * The next open and cancellation arrive on the congested channel. */
	if (ceiling_test) {
		if (fd != sec->cmd_fd)
			return ERR_BAD_COMMAND;
		if (cmd == CMD_SECM_SESSION_CLOSE && opens && !released) {
			sec_mod_open_release(sec);
			released = true;
			return send_reply(sec, fd, 'A');
		}
		if (cmd != CMD_SECM_SESSION_OPEN)
			return ERR_BAD_COMMAND;
		if (!opens) {
			/* Fill the budget before testing cancellation at capacity. */
			if (reserve_all(sec) < 0)
				return ERR_BAD_COMMAND;
			opens = SECMOD_MAX_PENDING_OPENS;
			return send_reply(sec, sec->cmd_fd_sync, 'B');
		}
		/* The refusal must leave the next cancellation readable. */
		if (!sec_mod_open_reserve(sec))
			return send_reply(sec, fd, 'C');
		/* The excess open must fail before cancellation returns a slot. */
		if (!released) {
			fprintf(stderr, "FAIL: excess reservation accepted\n");
			return ERR_BAD_COMMAND;
		}
		sec_mod_open_release(sec);
		return send_reply(sec, fd, 'D');
	}
	/* Two opens remain pending until a close arrives on the same fd.
	 * Model one successful Start and one cancelled Start completing in the
	 * same turn, before the parent is allowed to read the first frame. */
	if (pending_test) {
		if (cmd == CMD_SECM_SESSION_OPEN && ++opens <= 2)
			return sec_mod_open_reserve(sec) ? 0 : ERR_BAD_COMMAND;
		/* A later open can use the credit released by the close. */
		if (cmd == CMD_SECM_SESSION_OPEN && !released)
			return ERR_BAD_COMMAND;
		if (cmd == CMD_SECM_SESSION_CLOSE && opens == 2 && !released) {
			if (fill_reply_queue(sec, sec->cmd_fd) < 0)
				return ERR_BAD_COMMAND;
			sec_mod_open_release(sec);
			if (send_reply(sec, sec->cmd_fd,
				       CMD_SECM_SESSION_CLOSE) < 0)
				return ERR_BAD_COMMAND;
			sec_mod_open_release(sec);
			released = true;
			/* Signal only after both completions and all fillers are
			 * queued on the congested socket. */
			return send_reply(sec, sec->cmd_fd_sync, cmd);
		}
	}
	/* In the immediate case the next request must wait for queue space. */
	if (!pending_test && (cmd == CMD_SECM_SESSION_OPEN))
		return fill_reply_queue(sec, fd);
	return send_reply(sec, fd, cmd);
}

/* Check the frame boundary and every byte across partial kernel writes. */
static int check_reply(int fd, uint8_t cmd)
{
	ipc_frame_st frame = { 0 };
	int ret = -1;
	if (test_read_frame(NULL, fd, &frame, CMD_SECM_SESSION_REPLY) < 0 ||
	    frame.length != reply_size(&cmd))
		goto out;
	for (size_t i = 0; i < frame.length; i++)
		if (frame.data[i] != cmd)
			goto out;
	ret = 0;
out:
	talloc_free(frame.data);
	return ret;
}

/* All fillers must arrive between the partial frame and the next reply. */
static int drain_reply_queue(int fd)
{
	if (check_reply(fd, CMD_SECM_SESSION_OPEN) < 0)
		return -1;
	for (unsigned int i = 1; i < SECMOD_REPLY_HIGH_WATER; i++) {
		if (check_reply(fd, 'F') < 0) {
			fprintf(stderr, "FAIL: missing queued reply %u\n", i);
			return -1;
		}
	}
	return 0;
}

/* The fixture dispatches on the command alone. Let the IPC library encode
 * even empty requests so these cases do not depend on the header layout. */
static int command(int fd, uint8_t cmd)
{
	return send_msg(NULL, fd, cmd, NULL, NULL, NULL);
}

/* Queue the cancellation without waiting for the preceding open to finish. */
static int open_and_close(int fd)
{
	if (command(fd, CMD_SECM_SESSION_OPEN) < 0)
		return -1;
	return command(fd, CMD_SECM_SESSION_CLOSE);
}

int main(int argc, char **argv)
{
	int async[2], sync[2], idle[2], buffer = 4096, ret = 1;
	struct pollfd ready;
	struct timeval timeout = { .tv_sec = 5 };
	pid_t child;

	/* Select the deferred completion or reservation limit scenario. */
	if ((argc == 2) && !strcmp(argv[1], "--pending"))
		pending_test = true;
	if ((argc == 2) && !strcmp(argv[1], "--ceiling"))
		ceiling_test = true;
	/* Saturate both reply classes before the first read. */
	if ((argc == 2) && !strcmp(argv[1], "--full-queue"))
		full_queue_test = true;
	/* The undisturbed pipe stands in for an idle worker listener. Closing
	 * the parent channels also terminates the event loop on test failure. */
	signal(SIGPIPE, SIG_IGN);
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, async) ||
	    socketpair(AF_UNIX, SOCK_STREAM, 0, sync) || pipe(idle) ||
	    setsockopt(async[1], SOL_SOCKET, SO_SNDBUF, &buffer,
		       sizeof(buffer)) ||
	    setsockopt(async[0], SOL_SOCKET, SO_RCVTIMEO, &timeout,
		       sizeof(timeout)) ||
	    setsockopt(sync[0], SOL_SOCKET, SO_RCVTIMEO, &timeout,
		       sizeof(timeout)))
		return 1;
	child = fork();
	if (child < 0)
		return 1;
	if (child == 0) {
		sec_mod_st *sec = talloc_zero(NULL, sec_mod_st);
		if (!sec)
			_exit(1);
		close(async[0]);
		close(sync[0]);
		sec->cmd_fd = async[1];
		sec->cmd_fd_sync = sync[1];
		sec_mod_run(sec, idle[0]);
		_exit(1);
	}
	close(async[1]);
	close(sync[1]);
	close(idle[0]);
	close(idle[1]);

	/* Wait for the independent acknowledgement before reading even
	 * the first byte on the blocked channel. Check every frame in order. */
	if (full_queue_test) {
		if ((command(async[0], CMD_SECM_SESSION_OPEN) < 0) ||
		    (check_reply(sync[0], 'B') < 0) ||
		    (drain_reply_queue(async[0]) < 0))
			goto out;
		for (unsigned int i = 0; i < SECMOD_MAX_PENDING_OPENS; i++) {
			if (check_reply(async[0], (uint8_t)i) < 0) {
				fprintf(stderr,
					"FAIL: expected completion %u\n", i);
				goto out;
			}
		}
		/* A fresh acknowledgement also detects a stray extra frame. */
		if ((command(async[0], CMD_SECM_SESSION_OPEN) >= 0) &&
		    (check_reply(async[0], 'D') == 0))
			ret = 0;
		goto out;
	}

	/* Send the excess open and the cancellation on the same stream. No
	 * timer or independent completion is available to release a credit. */
	if (ceiling_test) {
		if (command(async[0], CMD_SECM_SESSION_OPEN) >= 0 &&
		    check_reply(sync[0], 'B') == 0 &&
		    open_and_close(async[0]) >= 0 &&
		    check_reply(async[0], 'C') == 0 &&
		    check_reply(async[0], 'A') == 0 &&
		    command(async[0], CMD_SECM_SESSION_OPEN) >= 0 &&
		    check_reply(async[0], 'D') == 0)
			ret = 0;
		goto out;
	}

	/* Do not drain the congested channel before the independent acknowledgement.
	 * A third open must still work after both credits have been returned. */
	if (pending_test) {
		if (command(async[0], CMD_SECM_SESSION_OPEN) >= 0 &&
		    open_and_close(async[0]) >= 0 &&
		    check_reply(sync[0], CMD_SECM_SESSION_CLOSE) == 0 &&
		    drain_reply_queue(async[0]) == 0 &&
		    check_reply(async[0], CMD_SECM_SESSION_CLOSE) == 0 &&
		    command(async[0], CMD_SECM_SESSION_OPEN) >= 0 &&
		    check_reply(async[0], CMD_SECM_SESSION_OPEN) == 0)
			ret = 0;
		goto out;
	}

	/* Start the delay only once the first reply is readable. The second
	 * channel must answer while the first is still under backpressure. */
	ready = (struct pollfd){ .fd = async[0], .events = POLLIN };
	if (open_and_close(async[0]) < 0 || poll(&ready, 1, 5000) != 1 ||
	    !(ready.revents & POLLIN))
		goto out;
	sleep(MAX_WAIT_SECS + 1);
	if (command(sync[0], CMD_SECM_SESSION_CLOSE) < 0 ||
	    check_reply(sync[0], CMD_SECM_SESSION_CLOSE) ||
	    drain_reply_queue(async[0]) ||
	    check_reply(async[0], CMD_SECM_SESSION_CLOSE)) {
		fprintf(stderr,
			"FAIL: the independent channel or the ordered "
			"replies on the paused channel did not complete\n");
		goto out;
	}
	ret = 0;
out:
	if (ret != 0)
		fprintf(stderr, "FAIL: unexpected reply order in %s mode\n",
			argc > 1 ? argv[1] : "backpressure");
	kill(child, SIGKILL);
	waitpid(child, NULL, 0);
	close(async[0]);
	close(sync[0]);
	return ret;
}
