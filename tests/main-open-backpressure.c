/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "main.h"
#include <unistd.h>
#include "test-ipc.h"

struct ev_loop *main_loop;
static unsigned int expired;
/* Record the real admission timer firing while the peer is still paused. */
int handle_cookie_auth_res(main_server_st *s, proc_st *p, unsigned int command,
			   int result)
{
	if (result != ERR_AUTH_UNAVAILABLE)
		abort();
	expired++;
	return 0;
}

/* This worker accepts the failed admission reply and remains connected. */
void remove_proc(main_server_st *s, proc_st *p, unsigned int flags)
{
	abort();
}

/* Forward main's diagnostics without starting a daemon logger. */
void _mslog(const main_server_st *s, const proc_st *p, int level,
	    const char *fmt, ...)
{
	va_list args;
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
}

#define CHECK(expr)                                           \
	do {                                                  \
		if (!(expr)) {                                \
			fprintf(stderr, "FAIL: %s\n", #expr); \
			exit(1);                              \
		}                                             \
	} while (0)

/* Read one complete command from the peer side of the stream. */
static void check_command(int fd, uint8_t cmd, uint64_t id)
{
	ipc_frame_st frame = { 0 };
	CHECK(test_read_frame(NULL, fd, &frame, cmd) == 0);
	const uint8_t *body = frame.data;
	size_t size = frame.length;
	if (cmd == CMD_SECM_SESSION_OPEN) {
		/* Check the surviving open, not just its command byte. */
		SecmSessionOpenMsg *msg =
			secm_session_open_msg__unpack(NULL, size, body);
		CHECK(msg && msg->has_request_id && msg->request_id == id);
		CHECK(msg->remote_ip && !strcmp(msg->remote_ip, "127.0.0.1"));
		secm_session_open_msg__free_unpacked(msg, NULL);
	} else {
		/* An open which reached the peer needs its correlated cancellation. */
		SecmSessionCloseMsg *msg =
			secm_session_close_msg__unpack(NULL, size, body);
		CHECK(msg && msg->has_cancel_request_id &&
		      msg->cancel_request_id == id);
		secm_session_close_msg__free_unpacked(msg, NULL);
	}
	talloc_free(frame.data);
}

int main(void)
{
	int fd[2], capacity = 4096;
	char padding[256] = { 0 };
	ssize_t n;
	size_t filled = 0;
	main_server_st *s = talloc_zero(NULL, main_server_st);
	proc_st *first = talloc_zero(s, proc_st),
		*second = talloc_zero(s, proc_st);
	sec_mod_instance_st instance = { .server = s };
	struct sockaddr_in peer = { .sin_family = AF_INET,
				    .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
	main_loop = ev_loop_new(0);
	/* Main must serialize its own canonical peer address with each open. */
	memcpy(&first->remote_addr, &peer, sizeof(peer));
	memcpy(&second->remote_addr, &peer, sizeof(peer));
	first->remote_addr_len = second->remote_addr_len = sizeof(peer);

	/* Fill the real blocking socket. A blocking writer never reaches the
	 * timer below, so bound even that failure independently of libev. */
	alarm(5);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
	CHECK(setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &capacity,
			 sizeof(capacity)) == 0);
	while ((n = send(fd[0], padding, sizeof(padding), MSG_DONTWAIT)) > 0)
		filled += n;
	CHECK(filled && (errno == EAGAIN || errno == EWOULDBLOCK));
	instance.sec_mod_fd = fd[0];
	s->sec_mod_instances = &instance;

	/* Expire an entirely unwritten open while another worker remains pending. */
	CHECK(session_open(&instance, first, first->sid, SID_SIZE) ==
	      ERR_AUTH_PENDING);
	CHECK(session_open(&instance, second, second->sid, SID_SIZE) ==
	      ERR_AUTH_PENDING);
	uint64_t id = second->session_request_id;
	CHECK(ev_is_active(&first->session_timer));
	ev_timer_stop(main_loop, &first->session_timer);
	ev_timer_set(&first->session_timer, 0., 0.);
	ev_timer_start(main_loop, &first->session_timer);
	ev_run(main_loop, EVRUN_ONCE);
	CHECK(expired == 1 && !first->session_request_id);

	/* Release backpressure, deliver the surviving open and check that its
	 * later cancellation follows it on the same stream. */
	while (filled) {
		n = read(fd[1], padding, MIN(filled, sizeof(padding)));
		CHECK(n > 0);
		filled -= n;
	}
	ev_run(main_loop, EVRUN_NOWAIT);
	check_command(fd[1], CMD_SECM_SESSION_OPEN, id);
	session_open_cancel(s, second);
	ev_run(main_loop, EVRUN_NOWAIT);
	check_command(fd[1], CMD_SECM_SESSION_CLOSE, id);
	CHECK(recv(fd[1], padding, sizeof(padding), MSG_DONTWAIT) < 0 &&
	      (errno == EAGAIN || errno == EWOULDBLOCK));
	/* Hold a prefix at the peer, then cancel before it receives the rest.
	 * Relay both fragments to the public frame reader in stream order. */
	int relay[2];
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, relay) == 0);
	CHECK(session_open(&instance, first, first->sid, SID_SIZE) ==
	      ERR_AUTH_PENDING);
	id = first->session_request_id;
	CHECK(read(fd[1], padding, 2) == 2);
	CHECK(write(relay[0], padding, 2) == 2);
	session_open_cancel(s, first);
	talloc_free(first);
	ev_run(main_loop, EVRUN_NOWAIT);
	while ((n = recv(fd[1], padding, sizeof(padding), MSG_DONTWAIT)) > 0)
		CHECK(write(relay[0], padding, n) == n);
	check_command(relay[1], CMD_SECM_SESSION_OPEN, id);
	check_command(relay[1], CMD_SECM_SESSION_CLOSE, id);
	close(relay[0]);
	close(relay[1]);
	/* Fill the local admission queue on one paused instance. A new worker
	 * must fail promptly; cancelling an unsent open frees exactly one slot. */
	while ((n = send(fd[0], padding, sizeof(padding), MSG_DONTWAIT)) > 0)
		;
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
	/* Discover saturation through session_open. The guard bounds a broken
	 * implementation without assuming a particular queue capacity. */
	proc_st **waiting = NULL;
	size_t i;
	for (i = 0; i < 4096; i++) {
		waiting = talloc_realloc(s, waiting, proc_st *, i + 1);
		CHECK(waiting);
		waiting[i] = talloc_zero(s, proc_st);
		CHECK(waiting[i]);
		/* Queued admissions carry independent copies of this address. */
		memcpy(&waiting[i]->remote_addr, &peer, sizeof(peer));
		waiting[i]->remote_addr_len = sizeof(peer);
		int result = session_open(&instance, waiting[i],
					  waiting[i]->sid, SID_SIZE);
		if (result != ERR_AUTH_PENDING) {
			CHECK(result < 0 && !waiting[i]->session_request_id);
			break;
		}
	}
	CHECK(i > 0 && i < 4096);
	CHECK(session_open(&instance, second, second->sid, SID_SIZE) < 0 &&
	      !second->session_request_id &&
	      !ev_is_active(&second->session_timer));
	session_open_cancel(s, waiting[0]);
	CHECK(session_open(&instance, second, second->sid, SID_SIZE) ==
	      ERR_AUTH_PENDING);
	session_open_cancel(s, second);
	for (size_t j = 1; j < i; j++)
		session_open_cancel(s, waiting[j]);
	CHECK(!instance.command_count &&
	      !ev_is_active(&instance.command_writer));
	close(fd[0]);
	close(fd[1]);
	ev_loop_destroy(main_loop);
	talloc_free(s);
	return 0;
}
