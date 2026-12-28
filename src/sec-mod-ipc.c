/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#include "vpn.h"
#include "sec-mod.h"
#include "sec-mod-auth.h"
#include "common/system.h"
#include "gnulib/cloexec.h"

/* This module owns IPC connections and the libev watchers that drive them.
 * sec-mod.c dispatches complete commands and controls process lifetime. */

/* Both watchers belong to sec_mod_run. Only one is active at a time,
 * so descriptor exhaustion cannot keep a readable listener spinning. */
typedef struct worker_listener_st {
	sec_mod_st *sec;
	ev_io io;
	ev_timer retry;
	bool reported;
} worker_listener_st;

typedef struct sec_mod_reply_st {
	struct list_node node;
	size_t size;
	size_t offset;
	uint8_t data[];
} sec_mod_reply_st;

struct sec_mod_conn_st {
	/* Owned by sec-mod, not by the temporary protobuf decoding pool.
	 * A backend may keep this connection pending after dispatch returns. */
	struct list_node node;
	sec_mod_st *sec;
	ev_io io;
	ev_timer timer;
	pid_t pid;
	bool main;
	bool finished;
	bool dispatching;
	bool cancelled;
	ipc_frame_st frame;
	struct list_head replies;
	unsigned int reply_count;
	unsigned int pending_opens;
	void (*cancel)(void *);
	void *cancel_data;
};

static void conn_watch(sec_mod_conn_st *conn);
static int conn_write(sec_mod_conn_st *conn);

static void conn_free(sec_mod_conn_st *conn)
{
	sec_mod_st *sec = conn->sec;
	sec_mod_reply_st *reply;

	ev_io_stop(sec->loop, &conn->io);
	ev_timer_stop(sec->loop, &conn->timer);
	list_del(&conn->node);
	if (conn->cancel != NULL) {
		void (*cancel)(void *) = conn->cancel;

		/* Detach before calling the backend: cancellation must remove its
		 * watchers before either the connection or backend state is freed. */
		conn->cancel = NULL;
		cancel(conn->cancel_data);
	}
	if (conn->frame.data != NULL)
		safe_memset(conn->frame.data, 0, conn->frame.length);
	list_for_each_off(&conn->replies, reply,
			  offsetof(sec_mod_reply_st, node))
		safe_memset(reply->data, 0, reply->size);
	close(conn->io.fd);
	talloc_free(conn);
}

static void conn_error(sec_mod_conn_st *conn)
{
	/* An immediate backend result can observe EOF while conn_read still
	 * owns the decoded frame. Defer destruction until dispatch unwinds. */
	if (conn->dispatching) {
		conn->cancelled = true;
		return;
	}
	if (conn->main) {
		seclog(conn->sec, LOG_ERR, "lost main IPC connection");
		exit(EXIT_FAILURE);
	}
	conn_free(conn);
}

void sec_mod_pending_cancel(sec_mod_conn_st *conn)
{
	if (conn != NULL)
		conn_error(conn);
}

static void conn_timeout(EV_P_ ev_timer *w, int revents)
{
	sec_mod_conn_st *conn = w->data;

	/* A ready IPC timeout must not abort shutdown before the main loop
	 * unwinds and closes these connections in its defined teardown order. */
	if (conn->sec->shutdown_requested)
		return;
	seclog(conn->sec, LOG_DEBUG, "IPC operation timed out");
	conn_error(conn);
}

static void conn_deadline(sec_mod_conn_st *conn, double timeout)
{
	ev_timer_stop(conn->sec->loop, &conn->timer);
	ev_timer_set(&conn->timer, timeout, 0.);
	ev_timer_start(conn->sec->loop, &conn->timer);
}

/* Resolve the watched IPC descriptor while its connection is still live.
 * A late backend completion may run after the channel has closed. */
static sec_mod_conn_st *conn_find_by_iofd(sec_mod_st *sec, int fd)
{
	sec_mod_conn_st *conn;

	list_for_each_off(&sec->connections, conn,
			  offsetof(sec_mod_conn_st, node))
	{
		if (conn->io.fd == fd)
			return conn;
	}
	return NULL;
}

/* The accounting operation holds one reply credit from submission through
 * its final reply attempt. Teardown can close main's fd before the client
 * database cancels its remaining operations. */
bool sec_mod_open_reserve(sec_mod_st *sec)
{
	sec_mod_conn_st *conn = conn_find_by_iofd(sec, sec->cmd_fd);

	/* Reject only work which needs a future reply credit. An unrelated
	 * reconnect or cancellation can still be dispatched on the same fd. */
	if (conn == NULL || conn->pending_opens >= SECMOD_MAX_PENDING_OPENS)
		return false;
	conn->pending_opens++;
	return true;
}

/* Teardown may close the channel before cancelling the last Start. */
void sec_mod_open_release(sec_mod_st *sec)
{
	sec_mod_conn_st *conn = conn_find_by_iofd(sec, sec->cmd_fd);
	if (conn != NULL)
		conn->pending_opens--;
}

sec_mod_conn_st *sec_mod_pending_begin(sec_mod_st *sec, int fd, double timeout,
				       void (*cancel)(void *), void *data)
{
	sec_mod_conn_st *conn = conn_find_by_iofd(sec, fd);

	/* Pending auth owns a single worker connection. Main multiplexes its
	 * requests by ID and must remain available to receive cancellations. */
	if (conn == NULL || conn->main || conn->cancel != NULL ||
	    cancel == NULL || timeout < 0.)
		return NULL;
	conn->cancel = cancel;
	conn->cancel_data = data;
	/* auth-timeout=0 disables the overall authentication deadline. The
	 * backend still owns its per-exchange retries and network timeout. */
	if (timeout > 0.)
		conn_deadline(conn, timeout);
	else
		ev_timer_stop(sec->loop, &conn->timer);
	return conn;
}

void sec_mod_pending_complete(sec_mod_conn_st *conn)
{
	conn->cancel = NULL;
	conn->cancel_data = NULL;
	conn->finished = true;
	conn_deadline(conn, MAX_WAIT_SECS);
	/* A backend may finish synchronously inside dispatch. Let the IO
	 * callback release conn after it has finished using the input frame. */
	ev_io_stop(conn->sec->loop, &conn->io);
	ev_io_set(&conn->io, conn->io.fd, EV_READ | EV_WRITE);
	ev_io_start(conn->sec->loop, &conn->io);
}

bool sec_mod_pending_alive(sec_mod_conn_st *conn)
{
	uint8_t byte;
	ssize_t ret;

	/* The backend and EOF watchers can be ready in the same loop turn.
	 * Check EOF before applying a result, regardless of callback ordering. */
	do {
		ret = recv(conn->io.fd, &byte, 1, MSG_PEEK);
	} while (ret < 0 && errno == EINTR);
	/* Only a live connection with no unexpected input can take a reply. */
	if ((ret < 0) && ((errno == EAGAIN) || (errno == EWOULDBLOCK)))
		return true;
	return false;
}

int sec_mod_send_msg(sec_mod_st *sec, int fd, uint8_t cmd, const void *msg,
		     pack_size_func get_size, pack_func pack)
{
	sec_mod_conn_st *conn = conn_find_by_iofd(sec, fd);
	sec_mod_reply_st *reply;
	unsigned int limit = SECMOD_REPLY_HIGH_WATER;
	size_t size = msg ? get_size(msg) : 0;
	uint32_t length = size;

	/* Several accounting Starts can finish in the same dispatch. Drain a
	 * previously queued frame before enforcing the output queue limit. This
	 * is a nonblocking send; a slow main still gets bounded buffering. */
	if (conn != NULL && conn->main && conn_write(conn) < 0)
		return -1;

	/* Administrative replies (for example, the cookie list) may exceed
	 * the worker request limit. Preserve that existing main IPC contract. */
	if (conn == NULL || size > INT_MAX - 5 ||
	    (!conn->main && size > MAX_MSG_SIZE))
		return -1;
	/* New commands stop at the ordinary high-water mark. Only an open
	 * reply from work already admitted on this fd can use the reserved
	 * slots. Both classes share the FIFO and its absolute frame bound. */
	if (cmd == CMD_SECM_SESSION_REPLY && conn->pending_opens != 0)
		limit += SECMOD_MAX_PENDING_OPENS;
	if (conn->reply_count >= limit)
		return -1;
	reply = talloc_zero_size(conn, sizeof(*reply) + size + 5);
	if (reply == NULL)
		return -1;
	reply->size = size + 5;
	reply->data[0] = cmd;
	memcpy(reply->data + 1, &length, sizeof(length));
	if (size && pack(msg, reply->data + 5) != size) {
		talloc_free(reply);
		return -1;
	}
	list_add_tail(&conn->replies, &reply->node);
	conn->reply_count++;
	/* Worker replies have a delivery deadline. On a persistent main fd,
	 * EV_WRITE resumes the queued frame when main has room to read it. */
	if (!conn->main && !ev_is_active(&conn->timer))
		conn_deadline(conn, MAX_WAIT_SECS);
	/* Completions outside conn_io can also fill the main reply queue.
	 * Update read interest as soon as this reply takes its slot. */
	conn_watch(conn);
	return size + 5;
}

static int conn_write(sec_mod_conn_st *conn)
{
	sec_mod_reply_st *reply =
		list_top(&conn->replies, sec_mod_reply_st, node);
	ssize_t ret;

	if (reply == NULL)
		return 0;
	ret = send(conn->io.fd, reply->data + reply->offset,
		   reply->size - reply->offset, 0);
	/* A transient send error leaves the current frame at the head. */
	if ((ret < 0) && ((errno == EINTR) || (errno == EAGAIN)))
		return 0;
	if (ret <= 0)
		return -1;
	reply->offset += ret;
	if (reply->offset == reply->size) {
		list_del(&reply->node);
		conn->reply_count--;
		safe_memset(reply->data, 0, reply->size);
		talloc_free(reply);
	}
	return 0;
}

/* Worker and main commands entering sec-mod share the regular bound;
 * the dispatcher remains responsible for channel-specific command checks. */
static unsigned int sec_mod_command_limit(uint8_t cmd)
{
	return MAX_MSG_SIZE;
}

static int conn_read(sec_mod_conn_st *conn)
{
	ssize_t ret;
	int result;
	uint8_t unexpected;

	/* A backend callback may have filled this queue after EV_READ became
	 * ready. Leave the next command on the socket until writing resumes. */
	if (conn->main && (conn->reply_count >= SECMOD_REPLY_HIGH_WATER))
		return 0;
	if (conn->cancel != NULL || conn->finished) {
		/* Workers use one command per connection. Readability while a
		 * result is pending means EOF or an unexpected second command. */
		ret = recv(conn->io.fd, &unexpected, 1, 0);
		/* Keep the watcher active on a transient read error. */
		if ((ret < 0) && ((errno == EAGAIN) || (errno == EINTR)))
			return 0;
		return -1;
	}
	/* Start the main-channel assembly deadline on its first readable event. */
	if (conn->main && conn->frame.header_read == 0)
		conn_deadline(conn, MAIN_SEC_MOD_TIMEOUT);
	ret = ipc_frame_recv(conn, conn->io.fd, &conn->frame,
			     sec_mod_command_limit);
	if (ret <= 0)
		return ret;
	conn->dispatching = true;
	result = sec_mod_dispatch(conn->sec, conn->io.fd, conn->pid, conn->main,
				  conn->frame.header[0], conn->frame.data,
				  conn->frame.length);
	conn->dispatching = false;
	if (conn->cancelled)
		return -1;
	safe_memset(conn->frame.data, 0, conn->frame.length);
	talloc_free(conn->frame.data);
	conn->frame.data = NULL;
	conn->frame.header_read = conn->frame.received = conn->frame.length = 0;
	if (conn->main && result == ERR_BAD_COMMAND)
		return -1;
	if (conn->cancel == NULL) {
		conn->finished = !conn->main;
		/* A complete main frame ends its input assembly deadline even
		 * when the ordered output queue still contains partial writes. */
		if (!conn->main && conn->reply_count)
			conn_deadline(conn, MAX_WAIT_SECS);
		else
			ev_timer_stop(conn->sec->loop, &conn->timer);
	}
	return 0;
}

static void conn_watch(sec_mod_conn_st *conn)
{
	/* Only a full output queue pauses reads. Even at the Start limit,
	 * consume complete frames so an excess open cannot hide a cancellation. */
	bool pause_read = false;

	if (conn->main && (conn->reply_count >= SECMOD_REPLY_HIGH_WATER))
		pause_read = true;

	/* Release a one-shot worker channel only after its reply drains. */
	if (conn->finished && conn->reply_count == 0) {
		conn_free(conn);
		return;
	}
	ev_io_stop(conn->sec->loop, &conn->io);
	/* A paused channel always has replies to drain with EV_WRITE. */
	ev_io_set(&conn->io, conn->io.fd,
		  (pause_read ? 0 : EV_READ) |
			  (conn->reply_count ? EV_WRITE : 0));
	ev_io_start(conn->sec->loop, &conn->io);
	if (conn->main) {
		/* Time spent deliberately not reading a partial frame is not a
		 * peer timeout. Restart its assembly deadline when reads resume. */
		if (pause_read || conn->frame.header_read == 0)
			ev_timer_stop(conn->sec->loop, &conn->timer);
		else if (!conn->dispatching && !ev_is_active(&conn->timer))
			conn_deadline(conn, MAIN_SEC_MOD_TIMEOUT);
	}
}

static void conn_io(EV_P_ ev_io *w, int revents)
{
	sec_mod_conn_st *conn = w->data;
	/* A signal may precede this ready callback in the same loop iteration.
	 * Leave teardown to sec_mod_run, without dispatching another operation. */
	if (conn->sec->shutdown_requested)
		return;

	if ((revents & EV_ERROR) ||
	    ((revents & EV_READ) && conn_read(conn) < 0) ||
	    ((revents & EV_WRITE) && conn_write(conn) < 0)) {
		conn_error(conn);
		return;
	}
	conn_watch(conn);
}

static int conn_new(sec_mod_st *sec, int fd, pid_t pid, bool main)
{
	sec_mod_conn_st *conn;
	int flags = fcntl(fd, F_GETFL);

	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;
	conn = talloc_zero(sec, sec_mod_conn_st);
	if (conn == NULL)
		return -1;
	conn->sec = sec;
	conn->pid = pid;
	conn->main = main;
	list_head_init(&conn->replies);
	list_add_tail(&sec->connections, &conn->node);
	ev_io_init(&conn->io, conn_io, fd, EV_READ);
	conn->io.data = conn;
	ev_timer_init(&conn->timer, conn_timeout, 0., 0.);
	conn->timer.data = conn;
	/* A worker must deliver its command within the existing deadline. */
	if (!main)
		conn_deadline(conn, MAX_WAIT_SECS);
	ev_io_start(sec->loop, &conn->io);
	return 0;
}

/* The one-shot timer expires before this callback. A shutdown signal
 * in the same dispatch must not reactivate the worker listener. */
static void resume_worker_accept(EV_P_ ev_timer *w, int revents)
{
	worker_listener_st *listener = w->data;

	if (!listener->sec->shutdown_requested)
		ev_io_start(listener->sec->loop, &listener->io);
}

static void accept_worker(EV_P_ ev_io *w, int revents)
{
	worker_listener_st *listener = w->data;
	sec_mod_st *sec = listener->sec;
	uid_t uid;
	pid_t pid;
	int fd;

	/* Do not admit workers after the shutdown signal has been observed. */
	if (sec->shutdown_requested)
		return;
	fd = accept(w->fd, NULL, NULL);
	if (fd < 0) {
		int error = errno;

		/* A queued connection keeps the socket readable even when
		 * accept cannot allocate a descriptor. Pause only this watcher
		 * so existing IPC and backend operations can release resources. */
		if ((error == EMFILE) || (error == ENFILE)) {
			ev_io_stop(sec->loop, w);

			/* An earlier callback may have occupied the loop. Start
			 * a fresh delay from this failure, including on retries. */
			ev_now_update(sec->loop);
			ev_timer_set(&listener->retry, 1., 0.);
			ev_timer_start(sec->loop, &listener->retry);

			/* Report a continuous shortage once, even across retries. */
			if (!listener->reported) {
				listener->reported = true;
				seclog(sec, LOG_WARNING,
				       "pausing worker IPC acceptance: %s",
				       strerror(error));
			}
		}
		return;
	}

	/* A successful accept ends the shortage. Check the peer before
	 * registering the connection with the event loop as usual. */
	listener->reported = false;
	set_cloexec_flag(fd, 1);
	if ((check_upeer_id("sec-mod", GETSCONFIG(sec)->log_level, fd,
			    GETSCONFIG(sec)->uid, GETSCONFIG(sec)->gid, &uid,
			    &pid) < 0) ||
	    (conn_new(sec, fd, pid, false) < 0))
		close(fd);
}

static void signal_cb(EV_P_ ev_signal *w, int revents)
{
	sec_mod_signal(w->data, w->signum);
}

void sec_mod_connections_close(sec_mod_st *sec)
{
	sec_mod_conn_st *conn;

	while ((conn = list_top(&sec->connections, sec_mod_conn_st, node)))
		conn_free(conn);
}

void sec_mod_run(sec_mod_st *sec, int fd)
{
	worker_listener_st listener = { .sec = sec };
	ev_signal signals[3];
	int signums[] = { SIGTERM, SIGINT, SIGALRM };
	sigset_t mask;
	unsigned int i;
	int flags = fcntl(fd, F_GETFL);

	sec->loop = ev_loop_new(EVFLAG_AUTO);
	list_head_init(&sec->connections);
	if (sec->loop == NULL || flags < 0 ||
	    fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
	    conn_new(sec, sec->cmd_fd, 0, true) < 0 ||
	    conn_new(sec, sec->cmd_fd_sync, 0, true) < 0)
		exit(EXIT_FAILURE);
	/* Only the listener starts active. A failed accept arms the timer. */
	ev_init(&listener.retry, resume_worker_accept);
	listener.retry.data = &listener;
	ev_io_init(&listener.io, accept_worker, fd, EV_READ);
	listener.io.data = &listener;
	ev_io_start(sec->loop, &listener.io);
	sigemptyset(&mask);
	for (i = 0; i < ARRAY_SIZE(signals); i++) {
		ev_signal_init(&signals[i], signal_cb, signums[i]);
		signals[i].data = sec;
		ev_signal_start(sec->loop, &signals[i]);
		sigaddset(&mask, signums[i]);
	}
	sigprocmask(SIG_UNBLOCK, &mask, NULL);
	ev_run(sec->loop, 0);
	/* Unwind the normal event loop before teardown. Its listener and signal
	 * watchers live on this stack and must not run during accounting drain.
	 * Closing IPC can make main send another SIGTERM. Block managed signals
	 * before libev restores their handlers, so it cannot interrupt the bounded
	 * drain or re-enter teardown; no maintenance alarm may restart work. */
	sigprocmask(SIG_BLOCK, &mask, NULL);
	/* The listener may be paused when the signal breaks the loop. */
	ev_timer_stop(sec->loop, &listener.retry);
	ev_io_stop(sec->loop, &listener.io);
	for (i = 0; i < ARRAY_SIZE(signals); i++)
		ev_signal_stop(sec->loop, &signals[i]);
	alarm(0);
	if (sec->shutdown_requested)
		sec_mod_shutdown(sec);
	exit(EXIT_FAILURE);
}
