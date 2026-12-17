/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include <errno.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include "vpn.h"
#include "sec-mod.h"

static int main_peer, sync_peer, failures, progress;
static int expected_failures = 2;
static int warnings;
static struct rlimit saved;
static bool sustained;
static bool process_limit, stop_early;
static struct timespec last_failure;

/* Use the production listener and dispatch loop with a local peer. Only
 * the test executable redirects accept() through the linker wrapper. */
int __real_accept(int fd, struct sockaddr *addr, socklen_t *len);
int __wrap_accept(int fd, struct sockaddr *addr, socklen_t *len);

/* Fail immediately so a spinning listener cannot obscure the first error. */
static void fail(const char *reason)
{
	fprintf(stderr, "FAIL: %s (failures=%d, main commands=%d, errno=%d)\n",
		reason, failures, progress, errno);
	exit(1);
}

/* Only this test process loses the ability to open descriptors. Keep the
 * original hard limit so the queued worker can be admitted on recovery. */
static void lower_limit(void)
{
	struct rlimit low;

	if (getrlimit(RLIMIT_NOFILE, &saved) < 0)
		fail("getrlimit");
	low = saved;
	low.rlim_cur = 0;
	if (setrlimit(RLIMIT_NOFILE, &low) < 0)
		fail("lowering the test descriptor limit");
}

/* Restore immediately for the short fault or after all sustained retries. */
static void restore_limit(void)
{
	if (setrlimit(RLIMIT_NOFILE, &saved) < 0)
		fail("restoring the test descriptor limit");
}

/* Keep one worker queued through repeated failures. Main must get a turn
 * during each pause. Allow timer jitter but reject immediate retries. */
int __wrap_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
	struct timespec now;
	int peer = main_peer;

	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
		fail("reading monotonic time");
	if (failures) {
		double delay = difftime(now.tv_sec, last_failure.tv_sec) +
			       ((now.tv_nsec - last_failure.tv_nsec) / 1e9);
		if (delay < 0.5) {
			fprintf(stderr, "accept retry after %.3f seconds\n",
				delay);
			fail("listener retried without pausing");
		}
		if (progress != failures)
			fail("main stalled while worker acceptance was paused");
	}

	/* Release the sustained limit only on the next timed retry. No
	 * second connect may be needed to admit the original worker. */
	if (failures == expected_failures) {
		if (sustained)
			restore_limit();
		return __real_accept(fd, addr, len);
	}

	/* Exercise a real EMFILE on every attempt. For the sustained case
	 * both libev and the main channels run under the same shortage. */
	if (process_limit) {
		if (!sustained || !failures)
			lower_limit();
		if ((__real_accept(fd, addr, len) >= 0) || (errno != EMFILE))
			fail("expected accept to fail with EMFILE");
		if (!sustained)
			restore_limit();
	}

	/* Alternate the established main channels during the sustained fault. */
	if (sustained && (failures == 1))
		peer = sync_peer;
	last_failure = now;
	failures++;
	if (send_msg(NULL, peer, CMD_SECM_SESSION_CLOSE, NULL, NULL, NULL) < 0)
		fail("sending a command on the established main channel");
	/* Never exhaust the host's shared file table to produce ENFILE. */
	errno = ENFILE;
	if (process_limit)
		errno = EMFILE;
	return -1;
}

/* Log the production listener diagnostics in the Meson test log. */
void _seclog(const sec_mod_st *sec, int priority, const char *fmt, ...)
{
	va_list args;

	/* Repeated attempts during one shortage should log only once. */
	if (priority == LOG_WARNING)
		warnings++;
	va_start(args, fmt);
	vfprintf(stderr, fmt, args);
	va_end(args);
	fputc('\n', stderr);
}

/* The test drives shutdown through the main channel. */
void sec_mod_signal(sec_mod_st *sec, int signo)
{
	fail("unexpected signal");
}

/* Check the source of each complete frame before ending the event loop. */
int sec_mod_dispatch(sec_mod_st *sec, int fd, pid_t pid, bool from_main,
		     uint8_t cmd, uint8_t *data, size_t length)
{
	if (from_main) {
		if (cmd != CMD_SECM_SESSION_CLOSE)
			fail("unexpected main command");
		/* A successful dup would mean that the limit was restored
		 * before the main command actually ran. */
		if (sustained && ((dup(fd) >= 0) || (errno != EMFILE)))
			fail("descriptor limit lifted during main dispatch");
		progress++;
		if (!stop_early)
			return 0;
	} else if (stop_early || (cmd != CMD_SEC_SIGN) ||
		   (progress != expected_failures)) {
		fail("unexpected worker dispatch");
	}

	/* Also exercise shutdown with the retry timer still pending. */
	sec->shutdown_requested = true;
	ev_break(sec->loop, EVBREAK_ALL);
	return 0;
}

/* No listener or retry timer may survive into backend shutdown. */
void sec_mod_shutdown(sec_mod_st *sec)
{
	/* A single warning must cover the entire continuous shortage. */
	if (sustained && (warnings != 1)) {
		fprintf(stderr, "expected one warning, got %d\n", warnings);
		fail("incorrect warning count");
	}
	sec_mod_connections_close(sec);
	if (ev_run(sec->loop, EVRUN_NOWAIT) != 0)
		fail("active watcher after IPC shutdown");
	ev_loop_destroy(sec->loop);
	talloc_free(sec);
	exit(0);
}

int main(int argc, char **argv)
{
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	char dir[] = "/tmp/ocserv-accept-XXXXXX";
	struct list_head hosts;
	vhost_cfg_st host = { 0 };
	sec_mod_st *sec = talloc_zero(NULL, sec_mod_st);
	int listener, worker, async[2], sync[2];

	/* Set up both main channels and a worker already waiting in the backlog. */
	if ((argc != 2) || !sec)
		fail("expected a test mode and a sec-mod context");
	if (!strcmp(argv[1], "emfile"))
		process_limit = true;
	else if (!strcmp(argv[1], "emfile-sustained")) {
		/* Keep the process out of descriptors for three timer periods. */
		process_limit = true;
		sustained = true;
		expected_failures = 3;
	} else if (!strcmp(argv[1], "shutdown"))
		stop_early = true;
	else if (strcmp(argv[1], "enfile"))
		fail("unknown test mode");

	/* Create a private listener without relying on an external server. */
	listener = socket(AF_UNIX, SOCK_STREAM, 0);
	worker = socket(AF_UNIX, SOCK_STREAM, 0);
	if ((listener < 0) || (worker < 0) ||
	    socketpair(AF_UNIX, SOCK_STREAM, 0, async) ||
	    socketpair(AF_UNIX, SOCK_STREAM, 0, sync) || !mkdtemp(dir))
		fail("creating IPC test endpoints");
	snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/ipc", dir);
	if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) ||
	    listen(listener, 1) ||
	    connect(worker, (struct sockaddr *)&addr, sizeof(addr)))
		fail("queueing a local worker");
	unlink(addr.sun_path);
	rmdir(dir);
	if (send_msg(NULL, worker, CMD_SEC_SIGN, NULL, NULL, NULL) < 0)
		fail("sending the queued worker command");

	/* Use the current credentials for the normal worker peer check. */
	list_head_init(&hosts);
	list_add(&hosts, &host.list);
	host.static_config.uid = geteuid();
	host.static_config.gid = getegid();
	sec->vconfig = &hosts;
	sec->cmd_fd = async[0];
	sec->cmd_fd_sync = sync[0];
	main_peer = async[1];
	sync_peer = sync[1];
	sec_mod_run(sec, listener);
	return 1;
}
