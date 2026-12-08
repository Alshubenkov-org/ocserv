/*
 * Copyright (C) 2026 Pavel Lavrukhin
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_ocpasswd(const char *bin, const char *passwd_path,
			const char *user, const char *input, int drop_privs)
{
	int pipefd[2];
	pid_t pid;
	int status = 0;

	if (pipe(pipefd) != 0)
		return -1;

	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return -1;
	}
	if (pid == 0) {
		close(pipefd[1]);
		if (dup2(pipefd[0], STDIN_FILENO) < 0)
			_exit(126);
		close(pipefd[0]);
		if (drop_privs && geteuid() == 0) {
			if (setgid(65534) != 0 || setuid(65534) != 0)
				_exit(125);
		}
		execl(bin, bin, "-c", passwd_path, user, (char *)NULL);
		_exit(127);
	}

	close(pipefd[0]);
	if (input != NULL) {
		size_t len = strlen(input);
		ssize_t written = write(pipefd[1], input, len);
		(void)written;
	}
	close(pipefd[1]);

	while (waitpid(pid, &status, 0) < 0) {
		if (errno != EINTR)
			return -1;
	}
	if (WIFEXITED(status))
		return WEXITSTATUS(status);
	return -1;
}

static int read_entire_file(const char *path, char *buf, size_t buf_size,
			    size_t *out_len)
{
	int fd = open(path, O_RDONLY);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, buf_size - 1);
	close(fd);
	if (n < 0)
		return -1;
	buf[n] = '\0';
	*out_len = (size_t)n;
	return 0;
}

int main(void)
{
	const char *bin = getenv("OCPASSWD");
	char dir_tmpl[] = "/tmp/oc29-ocpasswd-XXXXXX";
	char *dir;
	char db_path[512];
	char subdir_path[512];
	char tmp_path[520];
	char buf[4096];
	size_t len = 0;
	const char *orig = "alice:*:$6$salt$originalhash\n";
	int fd;
	int rc;

	if (bin == NULL || bin[0] == '\0') {
		fprintf(stderr, "FAIL: OCPASSWD env var not set\n");
		return 1;
	}

	dir = mkdtemp(dir_tmpl);
	if (dir == NULL) {
		perror("mkdtemp");
		return 1;
	}
	if (chmod(dir, 0777) != 0) {
		perror("chmod dir");
		return 1;
	}

	/* 1. Negative test: unreadable existing passwd DB (EACCES) must fail
	 * closed and preserve original bytes without leaving a .tmp file. */
	snprintf(db_path, sizeof(db_path), "%s/passwd.eacces", dir);
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", db_path);
	fd = open(db_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0) {
		perror("open eacces db");
		return 1;
	}
	if (write(fd, orig, strlen(orig)) != (ssize_t)strlen(orig)) {
		close(fd);
		return 1;
	}
	close(fd);
	if (chmod(db_path, 0000) != 0) {
		perror("chmod 0000");
		return 1;
	}

	rc = run_ocpasswd(bin, db_path, "bob", "secret123\nsecret123\n", 1);
	if (chmod(db_path, 0600) != 0) {
		perror("restore chmod");
		return 1;
	}
	if (rc != EXIT_FAILURE) {
		fprintf(stderr,
			"FAIL: ocpasswd unexpected exit %d on unreadable DB (EACCES)\n",
			rc);
		return 1;
	}
	if (access(tmp_path, F_OK) == 0) {
		fprintf(stderr, "FAIL: leftover .tmp file after EACCES\n");
		return 1;
	}
	if (read_entire_file(db_path, buf, sizeof(buf), &len) != 0 ||
	    len != strlen(orig) || memcmp(buf, orig, len) != 0) {
		fprintf(stderr,
			"FAIL: unreadable DB was modified or truncated\n");
		return 1;
	}
	unlink(db_path);

	/* 2. Negative test: directory as passwd DB triggers getline() ferror()
	 * (EISDIR) and must fail closed without replacing the directory. */
	snprintf(subdir_path, sizeof(subdir_path), "%s/passwd.dir", dir);
	snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", subdir_path);
	if (mkdir(subdir_path, 0755) != 0) {
		perror("mkdir");
		return 1;
	}
	rc = run_ocpasswd(bin, subdir_path, "bob", "secret123\nsecret123\n", 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr,
			"FAIL: ocpasswd unexpected exit %d on directory DB (EISDIR)\n",
			rc);
		return 1;
	}
	if (access(tmp_path, F_OK) == 0) {
		fprintf(stderr, "FAIL: leftover .tmp file after EISDIR\n");
		return 1;
	}
	rmdir(subdir_path);

	/* 3. Positive test: non-existent DB (ENOENT) creates file, and a
	 * second invocation appends without dropping the first user. */
	snprintf(db_path, sizeof(db_path), "%s/passwd.new", dir);
	rc = run_ocpasswd(bin, db_path, "alice", "pass1111\npass1111\n", 0);
	if (rc != 0) {
		fprintf(stderr, "FAIL: ocpasswd failed creating new DB (%d)\n",
			rc);
		return 1;
	}
	rc = run_ocpasswd(bin, db_path, "bob", "pass2222\npass2222\n", 0);
	if (rc != 0) {
		fprintf(stderr, "FAIL: ocpasswd failed updating DB (%d)\n", rc);
		return 1;
	}
	if (read_entire_file(db_path, buf, sizeof(buf), &len) != 0 ||
	    strstr(buf, "alice:") == NULL || strstr(buf, "bob:") == NULL) {
		fprintf(stderr, "FAIL: updated DB missing expected users: %s\n",
			buf);
		return 1;
	}

	unlink(db_path);
	rmdir(dir);
	printf("PASS: oc29-ocpasswd-hardening (EACCES, EISDIR, ENOENT/update)\n");
	return 0;
}
