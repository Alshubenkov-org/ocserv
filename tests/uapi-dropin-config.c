/*
 * Copyright (C) 2026 OpenConnect VPN Server contributors
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * Test: UAPI layered configuration and drop-in directories (REQ-CONFIG-UAPI-001).
 */

#include <config.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <talloc.h>

#include "../src/main.h"
#include "../src/tlslib.h"
#include <snapshot.h>

/* TLS stubs: config.c calls these; no real TLS is needed. */
void tls_vhost_init(struct vhost_cfg_st *v)
{
	(void)v;
}
void tls_vhost_deinit(struct vhost_cfg_st *v)
{
	(void)v;
}
void tls_load_files(struct main_server_st *s, struct vhost_cfg_st *v,
		    unsigned int silent)
{
	(void)s;
	(void)v;
	(void)silent;
}
void tls_load_prio(struct main_server_st *s, struct vhost_cfg_st *v)
{
	(void)s;
	(void)v;
}
void tls_reload_crl(struct main_server_st *s, struct vhost_cfg_st *v,
		    unsigned int force)
{
	(void)s;
	(void)v;
	(void)force;
}
void *calc_sha1_hash(void *pool, char *file, unsigned int cert)
{
	(void)pool;
	(void)file;
	(void)cert;
	return NULL;
}

unsigned int switch_comp_priority(void *pool, const char *modstring)
{
	(void)pool;
	(void)modstring;
	return 1;
}

char **pam_auth_group_list = NULL;
unsigned int pam_auth_group_list_size = 0;
char **gssapi_auth_group_list = NULL;
unsigned int gssapi_auth_group_list_size = 0;
char **plain_auth_group_list = NULL;
unsigned int plain_auth_group_list_size = 0;

#include "../src/ip-util.c"
#include "../src/config-ports.c"
#include "../src/subconfig.c"
#include "../src/config-kkdcp.c"
#include "../src/config-copy.c"
#include "../src/config.c"

static void join_path(char *dst, size_t dst_size, const char *dir,
		      const char *name)
{
	int n = snprintf(dst, dst_size, "%s/%s", dir, name);

	assert(n > 0 && (size_t)n < dst_size);
}

static void write_text_file(const char *path, const char *content)
{
	FILE *fp = fopen(path, "w");

	assert(fp != NULL);
	assert(fputs(content, fp) >= 0);
	assert(fclose(fp) == 0);
}

static void test_resolve_main_cfg(const char *root)
{
	char etc_dir[512];
	char run_dir[512];
	char vendor_dir[512];
	char path[1024];
	char out[1024];

	join_path(etc_dir, sizeof(etc_dir), root, "etc");
	join_path(run_dir, sizeof(run_dir), root, "run");
	join_path(vendor_dir, sizeof(vendor_dir), root, "vendor");
	assert(mkdir(etc_dir, 0700) == 0);
	assert(mkdir(run_dir, 0700) == 0);
	assert(mkdir(vendor_dir, 0700) == 0);

	/* Explicit non-default path is returned unchanged. */
	assert(uapi_resolve_main_cfg("/custom/explicit.conf", etc_dir, run_dir,
				     vendor_dir, out, sizeof(out)) == 0);
	assert(strcmp(out, "/custom/explicit.conf") == 0);

	/* Only vendor exists -> vendor wins. */
	join_path(path, sizeof(path), vendor_dir, "ocserv.conf");
	write_text_file(path, "keepalive = 10\n");
	assert(uapi_resolve_main_cfg(DEFAULT_CFG_FILE, etc_dir, run_dir,
				     vendor_dir, out, sizeof(out)) == 0);
	assert(strcmp(out, path) == 0);

	/* Run + vendor -> run wins. */
	join_path(path, sizeof(path), run_dir, "ocserv.conf");
	write_text_file(path, "keepalive = 20\n");
	assert(uapi_resolve_main_cfg(DEFAULT_CFG_FILE, etc_dir, run_dir,
				     vendor_dir, out, sizeof(out)) == 0);
	assert(strcmp(out, path) == 0);

	/* Etc + run + vendor -> etc wins. */
	join_path(path, sizeof(path), etc_dir, "ocserv.conf");
	write_text_file(path, "keepalive = 30\n");
	assert(uapi_resolve_main_cfg(DEFAULT_CFG_FILE, etc_dir, run_dir,
				     vendor_dir, out, sizeof(out)) == 0);
	assert(strcmp(out, path) == 0);
}

static void test_collect_dropins(void *pool, const char *root)
{
	char vdir[512];
	char rdir[512];
	char edir[512];
	char fpath[1024];
	char expected[1024];
	const char *dirs[3];
	char **files = NULL;
	size_t count = 0;

	join_path(vdir, sizeof(vdir), root, "v.d");
	join_path(rdir, sizeof(rdir), root, "r.d");
	join_path(edir, sizeof(edir), root, "e.d");
	assert(mkdir(vdir, 0700) == 0);
	assert(mkdir(rdir, 0700) == 0);
	assert(mkdir(edir, 0700) == 0);

	/* Vendor: 10-base.conf, 20-mid.conf, 30-masked.conf */
	join_path(fpath, sizeof(fpath), vdir, "10-base.conf");
	write_text_file(fpath, "dpd = 100\n");
	join_path(fpath, sizeof(fpath), vdir, "20-mid.conf");
	write_text_file(fpath, "dpd = 200\n");
	join_path(fpath, sizeof(fpath), vdir, "30-masked.conf");
	write_text_file(fpath, "dpd = 300\n");

	/* Run: overrides 20-mid.conf, adds 40-run.conf, ignored non-.conf */
	join_path(fpath, sizeof(fpath), rdir, "20-mid.conf");
	write_text_file(fpath, "dpd = 250\n");
	join_path(fpath, sizeof(fpath), rdir, "40-run.conf");
	write_text_file(fpath, "dpd = 400\n");
	join_path(fpath, sizeof(fpath), rdir, "README.txt");
	write_text_file(fpath, "ignored\n");
	join_path(fpath, sizeof(fpath), rdir, ".hidden.conf");
	write_text_file(fpath, "ignored\n");

	/* Etc: masks 30-masked.conf via /dev/null, overrides 20-mid.conf */
	join_path(fpath, sizeof(fpath), edir, "30-masked.conf");
	assert(symlink("/dev/null", fpath) == 0);
	join_path(fpath, sizeof(fpath), edir, "20-mid.conf");
	write_text_file(fpath, "dpd = 299\n");

	dirs[0] = vdir;
	dirs[1] = rdir;
	dirs[2] = edir;

	assert(uapi_collect_dropins(pool, dirs, 3, &files, &count) == 0);
	assert(count == 3);

	join_path(expected, sizeof(expected), vdir, "10-base.conf");
	assert(strcmp(files[0], expected) == 0);
	join_path(expected, sizeof(expected), edir, "20-mid.conf");
	assert(strcmp(files[1], expected) == 0);
	join_path(expected, sizeof(expected), rdir, "40-run.conf");
	assert(strcmp(files[2], expected) == 0);
	talloc_free(files);

	/* Missing directories are silently ignored. */
	dirs[0] = "/nonexistent-ocserv-uapi-dir-1";
	assert(uapi_collect_dropins(pool, dirs, 1, &files, &count) == 0);
	assert(count == 0);
	talloc_free(files);

	/* Negative test: directory with .conf suffix fails closed. */
	join_path(fpath, sizeof(fpath), edir, "99-bad.conf");
	assert(mkdir(fpath, 0700) == 0);
	dirs[0] = vdir;
	dirs[1] = rdir;
	dirs[2] = edir;
	assert(uapi_collect_dropins(pool, dirs, 3, &files, &count) != 0);
	assert(rmdir(fpath) == 0);
}

static struct vhost_cfg_st *find_named_vhost(struct list_head *head,
					     const char *name)
{
	struct vhost_cfg_st *v = NULL;

	list_for_each_off(head, v, offsetof(struct vhost_cfg_st, list))
	{
		if (v->name != NULL && strcmp(v->name, name) == 0)
			return v;
	}
	return NULL;
}

static void test_parse_and_worker_snapshot(void *pool, const char *root,
					   const char *srcdir)
{
	char cfg_path[512];
	char dropin_dir[512];
	char fpath[1024];
	char base_cfg[2048];
	struct list_head head;
	struct vhost_cfg_st *defv;
	struct vhost_cfg_st *namedv;

	join_path(cfg_path, sizeof(cfg_path), root, "ocserv.conf");
	join_path(dropin_dir, sizeof(dropin_dir), root, "ocserv.conf.d");
	assert(mkdir(dropin_dir, 0700) == 0);

	snprintf(base_cfg, sizeof(base_cfg),
		 "auth = \"plain[%s/data/test1.passwd]\"\n"
		 "tcp-port = 4443\n"
		 "socket-file = %s/ocserv-uapi.sock\n"
		 "server-cert = %s/certs/server-cert.pem\n"
		 "server-key = %s/certs/server-key.pem\n"
		 "device = vpns\n"
		 "ipv4-network = 192.0.2.0\n"
		 "ipv4-netmask = 255.255.255.0\n"
		 "keepalive = 100\n"
		 "dpd = 200\n"
		 "banner = main-banner\n",
		 srcdir, root, srcdir, srcdir);
	write_text_file(cfg_path, base_cfg);

	join_path(fpath, sizeof(fpath), dropin_dir, "10-base.conf");
	write_text_file(fpath, "keepalive = 300\ndpd = 250\n");

	join_path(fpath, sizeof(fpath), dropin_dir, "50-site.conf");
	write_text_file(fpath, "keepalive = 500\n"
			       "[vhost:dropin.example.com]\n"
			       "banner = vhost-dropin-banner\n");

	join_path(fpath, sizeof(fpath), dropin_dir, "60-masked.conf");
	assert(symlink("/dev/null", fpath) == 0);

	/* Top-level option with UTF-8 BOM after a drop-in that ended in [vhost:...]
	 * must apply to the default vhost in both main and worker snapshot parsing. */
	join_path(fpath, sizeof(fpath), dropin_dir, "65-after-vhost.conf");
	write_text_file(fpath, "\xEF\xBB\xBF"
			       "dpd = 650\n");

	join_path(fpath, sizeof(fpath), dropin_dir, "README.txt");
	write_text_file(fpath, "invalid = !@#\n");

	list_head_init(&head);
	assert(vhost_add(pool, &head, NULL, 0) != NULL);
#if defined(PROC_FS_SUPPORTED)
	assert(snapshot_init(pool, &config_snapshot, "/tmp/ocserv-uapi-") == 0);
#endif
	parse_cfg_file(pool, cfg_path, &head, 0);

	defv = default_vhost(&head);
	assert(defv != NULL);
	assert(defv->config->keepalive == 500);
	assert(defv->config->dpd == 650);
	assert(strcmp(defv->config->banner, "main-banner") == 0);

	namedv = find_named_vhost(&head, "dropin.example.com");
	assert(namedv != NULL);
	assert(namedv->config->keepalive == 500);
	assert(namedv->config->dpd == 250);
	assert(strcmp(namedv->config->banner, "vhost-dropin-banner") == 0);

#if defined(PROC_FS_SUPPORTED)
	/* Worker parses solely from the combined snapshot FD. */
	{
		struct list_head whead;
		struct vhost_cfg_st *wdef;
		struct vhost_cfg_st *wnamed;

		list_head_init(&whead);
		assert(vhost_add(pool, &whead, NULL, 0) != NULL);
		parse_cfg_file(pool, cfg_path, &whead, CFG_FLAG_WORKER);

		wdef = default_vhost(&whead);
		assert(wdef != NULL);
		assert(wdef->config->keepalive == 500);
		assert(wdef->config->dpd == 650);
		assert(strcmp(wdef->config->banner, "main-banner") == 0);

		wnamed = find_named_vhost(&whead, "dropin.example.com");
		assert(wnamed != NULL);
		assert(wnamed->config->keepalive == 500);
		assert(wnamed->config->dpd == 250);
		assert(strcmp(wnamed->config->banner, "vhost-dropin-banner") ==
		       0);
	}
	snapshot_terminate(config_snapshot);
	config_snapshot = NULL;
#endif

	/* Negative test: invalid drop-in directory entry must fail closed. */
	join_path(fpath, sizeof(fpath), dropin_dir, "99-invalid.conf");
	assert(mkdir(fpath, 0700) == 0);
	{
		pid_t pid = fork();

		assert(pid >= 0);
		if (pid == 0) {
			struct list_head fhead;

			list_head_init(&fhead);
			assert(vhost_add(pool, &fhead, NULL, 0) != NULL);
			parse_cfg_file(pool, cfg_path, &fhead, 0);
			_exit(0);
		} else {
			int status = 0;

			assert(waitpid(pid, &status, 0) == pid);
			assert(WIFEXITED(status));
			assert(WEXITSTATUS(status) != 0);
		}
	}
	assert(rmdir(fpath) == 0);
}

static void rm_tree(const char *path)
{
	DIR *dp = opendir(path);
	struct dirent *de;

	if (dp == NULL) {
		unlink(path);
		return;
	}
	while ((de = readdir(dp)) != NULL) {
		char child[1024];
		struct stat lst;

		if (strcmp(de->d_name, ".") == 0 ||
		    strcmp(de->d_name, "..") == 0)
			continue;
		join_path(child, sizeof(child), path, de->d_name);
		if (lstat(child, &lst) == 0 && S_ISDIR(lst.st_mode))
			rm_tree(child);
		else
			unlink(child);
	}
	closedir(dp);
	rmdir(path);
}

int main(void)
{
	char tmpl[] = "/tmp/ocserv-uapi-test-XXXXXX";
	const char *srcdir = getenv("srcdir");
	char *root;
	void *pool;

	if (srcdir == NULL)
		srcdir = ".";

	root = mkdtemp(tmpl);
	assert(root != NULL);

	pool = talloc_init("uapi-dropin-test");
	assert(pool != NULL);

	test_resolve_main_cfg(root);
	test_collect_dropins(pool, root);
	test_parse_and_worker_snapshot(pool, root, srcdir);

	talloc_free(pool);
	rm_tree(root);
	return 0;
}
