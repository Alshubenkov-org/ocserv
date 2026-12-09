/*
 * Copyright (C) 2026 ocserv contributors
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

/* The system calls of the ACME helper (see acme-mod.c), for the servers
 * that isolate their workers. The helper resolves names, talks HTTPS to
 * the certificate authority and exchanges messages with main and sec-mod;
 * it has no reason to start or signal a process, or to change a file.
 */

#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "acme.h"
#include "log.h"
#include "main.h"

#ifdef HAVE_LIBSECCOMP

#include <seccomp.h>
#include <signal.h>
#include <sys/ioctl.h>

/* opening a file may neither create nor empty it */
#define ACME_OPEN_MASK (O_ACCMODE | O_CREAT | O_TRUNC)
#define ACME_RDONLY(n) SCMP_CMP(n, SCMP_CMP_MASKED_EQ, ACME_OPEN_MASK, O_RDONLY)

#ifdef USE_SECCOMP_TRAP
#define ACME_SECCOMP_ERR SCMP_ACT_TRAP

static void acme_sigsys_action(int sig, siginfo_t *info, void *ucontext)
{
	(void)sig;
	(void)ucontext;

	oc_syslog(LOG_ERR, "acme: seccomp trap: syscall %d at %p",
		  info->si_syscall, info->si_call_addr);
	exit(EXIT_FAILURE);
}

static int acme_set_sigsys_handler(void)
{
	struct sigaction sa = {};

	sa.sa_sigaction = acme_sigsys_action;
	sa.sa_flags = SA_SIGINFO;

	return sigaction(SIGSYS, &sa, NULL);
}
#else
#define ACME_SECCOMP_ERR SCMP_ACT_ERRNO(ENOSYS)

static int acme_set_sigsys_handler(void)
{
	return 0;
}
#endif

int acme_disable_system_calls(main_server_st *s)
{
	scmp_filter_ctx ctx;
	int ret;

	if (acme_set_sigsys_handler() != 0)
		return -1;

	ctx = seccomp_init(ACME_SECCOMP_ERR);
	if (ctx == NULL) {
		mslog(s, NULL, LOG_DEBUG, "acme: could not initialize seccomp");
		return -1;
	}

#define ADD_SYSCALL(name, ...)                                                 \
	do {                                                                   \
		ret = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, SCMP_SYS(name),    \
				       __VA_ARGS__);                           \
		/* libseccomp returns EDOM for pseudo-syscalls due to a bug */ \
		if (ret < 0 && ret != -EDOM) {                                 \
			mslog(s, NULL, LOG_DEBUG,                              \
			      "could not add " #name " to seccomp filter: %s", \
			      strerror(-ret));                                 \
			ret = -1;                                              \
			goto fail;                                             \
		}                                                              \
	} while (0)

	/* The test suite's wrappers keep their sockets as files */
	if (getenv("SOCKET_WRAPPER_DIR") != NULL) {
		ADD_SYSCALL(readlink, 0);
		ADD_SYSCALL(readlinkat, 0);
		ADD_SYSCALL(unlink, 0);
		ADD_SYSCALL(unlinkat, 0);
	}

	/* time, and the pauses between two polls of the server */
	ADD_SYSCALL(time, 0);
	ADD_SYSCALL(gettimeofday, 0);
	ADD_SYSCALL(clock_gettime, 0);
#ifdef __SNR_clock_gettime64
	ADD_SYSCALL(clock_gettime64, 0);
#endif
	ADD_SYSCALL(clock_nanosleep, 0);
#ifdef __SNR_clock_nanosleep_time64
	ADD_SYSCALL(clock_nanosleep_time64, 0);
#endif
	ADD_SYSCALL(nanosleep, 0);
	ADD_SYSCALL(restart_syscall, 0);
	ADD_SYSCALL(alarm, 0);
	ADD_SYSCALL(setitimer, 0);

	/* memory, including that of the name service modules of libc */
	ADD_SYSCALL(brk, 0);
	ADD_SYSCALL(mmap, 0);
	ADD_SYSCALL(mmap2, 0);
	ADD_SYSCALL(munmap, 0);
	ADD_SYSCALL(mremap, 0);
	ADD_SYSCALL(mprotect, 0);
	ADD_SYSCALL(madvise, 0);
	ADD_SYSCALL(futex, 0);
#ifdef __SNR_futex_time64
	ADD_SYSCALL(futex_time64, 0);
#endif
	ADD_SYSCALL(getrandom, 0);

	/* signals: libcurl ignores SIGPIPE around its transfers */
	ADD_SYSCALL(rt_sigaction, 0);
	ADD_SYSCALL(sigprocmask, 0);
	ADD_SYSCALL(rt_sigprocmask, 0);
	ADD_SYSCALL(sigreturn, 0);
	ADD_SYSCALL(rt_sigreturn, 0);

	/* files are read only: the trust store of the system, the
	 * resolver's configuration and the modules it names */
	ADD_SYSCALL(open, 1, ACME_RDONLY(1));
	ADD_SYSCALL(openat, 1, ACME_RDONLY(2));
	ADD_SYSCALL(access, 0);
	ADD_SYSCALL(faccessat, 0);
#ifdef __SNR_faccessat2
	ADD_SYSCALL(faccessat2, 0);
#endif
	ADD_SYSCALL(stat, 0);
	ADD_SYSCALL(lstat, 0);
	ADD_SYSCALL(fstat, 0);
	ADD_SYSCALL(stat64, 0);
	ADD_SYSCALL(fstat64, 0);
	ADD_SYSCALL(newfstatat, 0);
#ifdef __SNR_statx
	ADD_SYSCALL(statx, 0);
#endif
	ADD_SYSCALL(getdents64, 0);
	ADD_SYSCALL(getcwd, 0);
	ADD_SYSCALL(lseek, 0);
	ADD_SYSCALL(_llseek, 0);
	ADD_SYSCALL(read, 0);
	ADD_SYSCALL(pread64, 0);
	ADD_SYSCALL(readv, 0);
	ADD_SYSCALL(write, 0);
	ADD_SYSCALL(writev, 0);
	ADD_SYSCALL(close, 0);
	ADD_SYSCALL(fcntl, 0);
	ADD_SYSCALL(fcntl64, 0);
	ADD_SYSCALL(ioctl, 1, SCMP_A1(SCMP_CMP_EQ, (int)FIONREAD));
	ADD_SYSCALL(ioctl, 1, SCMP_A1(SCMP_CMP_EQ, (int)FIONBIO));

	/* the network: the resolver, the certificate authority, and the
	 * sockets of main, sec-mod and syslog */
	ADD_SYSCALL(socket, 0);
	ADD_SYSCALL(connect, 0);
	ADD_SYSCALL(bind, 0);
	ADD_SYSCALL(getsockname, 0);
	ADD_SYSCALL(getpeername, 0);
	ADD_SYSCALL(getsockopt, 0);
	ADD_SYSCALL(setsockopt, 0);
	ADD_SYSCALL(send, 0);
	ADD_SYSCALL(sendto, 0);
	ADD_SYSCALL(sendmsg, 0);
	ADD_SYSCALL(sendmmsg, 0);
	ADD_SYSCALL(recv, 0);
	ADD_SYSCALL(recvfrom, 0);
	ADD_SYSCALL(recvmsg, 0);
	ADD_SYSCALL(shutdown, 0);
	ADD_SYSCALL(poll, 0);
	ADD_SYSCALL(ppoll, 0);
#ifdef __SNR_ppoll_time64
	ADD_SYSCALL(ppoll_time64, 0);
#endif
	/* how libcurl wakes its own transfer up */
	ADD_SYSCALL(eventfd2, 0);
	ADD_SYSCALL(pipe, 0);
	ADD_SYSCALL(pipe2, 0);
	ADD_SYSCALL(socketpair, 0);

	/* asked by libc and the libraries, and harmless */
	ADD_SYSCALL(getpid, 0);
	ADD_SYSCALL(gettid, 0);
	ADD_SYSCALL(getuid, 0);
	ADD_SYSCALL(geteuid, 0);
	ADD_SYSCALL(getgid, 0);
	ADD_SYSCALL(getegid, 0);
	ADD_SYSCALL(getuid32, 0);
	ADD_SYSCALL(geteuid32, 0);
	ADD_SYSCALL(getgid32, 0);
	ADD_SYSCALL(getegid32, 0);
	ADD_SYSCALL(uname, 0);
	ADD_SYSCALL(sysinfo, 0);
	ADD_SYSCALL(getrlimit, 0);
	ADD_SYSCALL(ugetrlimit, 0);
	ADD_SYSCALL(prlimit64, 0);

	ADD_SYSCALL(exit, 0);
	ADD_SYSCALL(exit_group, 0);

	ret = seccomp_load(ctx);
	if (ret < 0) {
		mslog(s, NULL, LOG_DEBUG, "acme: cannot load seccomp filter");
		ret = -1;
		goto fail;
	}

	ret = 0;

fail:
	seccomp_release(ctx);
	return ret;
}
#else
int acme_disable_system_calls(main_server_st *s)
{
	return 0;
}
#endif
