/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <config.h>

#include <curl/curl.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "auth/openidconnect.h"
#include "common-config.h"

#define HARNESS_ERR 99

typedef size_t (*write_cb_t)(char *ptr, size_t size, size_t nmemb,
			     void *userdata);

static char expected_ca[512];
static char last_url[512];
static char last_cainfo[512];
static int saw_cainfo;
static int saw_capath;
static int capath_is_null;
static int saw_ssl_options;
static int ssl_options_is_zero;
static int require_system_trust;
static unsigned int perform_calls;
static unsigned int expected_performs;
static int check_performs_on_exit;
static unsigned int discovery_ok;
static unsigned int jwks_ok;
static unsigned int token_ok;
static write_cb_t cur_write_cb;
static void *cur_write_data;

CURLcode __real_curl_easy_setopt(CURL *curl, CURLoption option, ...);

static void verify_perform_count_at_exit(void)
{
	if (!check_performs_on_exit)
		return;
	if (perform_calls != expected_performs) {
		fprintf(stderr,
			"FAIL: curl_easy_perform count=%u expected=%u\n",
			perform_calls, expected_performs);
		_exit(HARNESS_ERR);
	}
}

CURLcode __wrap_curl_easy_setopt(CURL *curl, CURLoption option, ...)
{
	va_list ap;
	CURLcode rc = CURLE_OK;
	int opt_class = ((int)option / 10000) * 10000;

	va_start(ap, option);
	if (option == CURLOPT_URL) {
		const char *url = va_arg(ap, const char *);
		const char *safe_url = "";

		if (url != NULL)
			safe_url = url;
		snprintf(last_url, sizeof(last_url), "%s", safe_url);
		rc = __real_curl_easy_setopt(curl, option, url);
	} else if (option == CURLOPT_CAINFO) {
		const char *ca = va_arg(ap, const char *);
		const char *safe_ca = "";

		saw_cainfo = 1;
		if (ca != NULL)
			safe_ca = ca;
		snprintf(last_cainfo, sizeof(last_cainfo), "%s", safe_ca);
		rc = __real_curl_easy_setopt(curl, option, ca);
	} else if (option == CURLOPT_CAPATH) {
		const char *capath = va_arg(ap, const char *);

		saw_capath = 1;
		if (capath == NULL)
			capath_is_null = 1;
		else
			capath_is_null = 0;
		rc = __real_curl_easy_setopt(curl, option, capath);
	} else if (option == CURLOPT_SSL_OPTIONS) {
		long flags = va_arg(ap, long);

		saw_ssl_options = 1;
		if (flags == 0L)
			ssl_options_is_zero = 1;
		else
			ssl_options_is_zero = 0;
		rc = __real_curl_easy_setopt(curl, option, flags);
	} else if (option == CURLOPT_WRITEFUNCTION) {
		cur_write_cb = va_arg(ap, write_cb_t);
		rc = __real_curl_easy_setopt(curl, option, cur_write_cb);
	} else if (option == CURLOPT_WRITEDATA) {
		cur_write_data = va_arg(ap, void *);
		rc = __real_curl_easy_setopt(curl, option, cur_write_data);
	} else if (opt_class == CURLOPTTYPE_LONG) {
		long val = va_arg(ap, long);

		rc = __real_curl_easy_setopt(curl, option, val);
	} else if ((opt_class == CURLOPTTYPE_OBJECTPOINT) ||
		   (opt_class == 40000)) {
		void *ptr = va_arg(ap, void *);

		rc = __real_curl_easy_setopt(curl, option, ptr);
	} else if (opt_class == CURLOPTTYPE_FUNCTIONPOINT) {
		write_cb_t fn = va_arg(ap, write_cb_t);

		rc = __real_curl_easy_setopt(curl, option, fn);
	} else if (opt_class == CURLOPTTYPE_OFF_T) {
		curl_off_t off = va_arg(ap, curl_off_t);

		rc = __real_curl_easy_setopt(curl, option, off);
	} else {
		rc = CURLE_UNKNOWN_OPTION;
	}
	va_end(ap);
	return rc;
}

CURLcode __wrap_curl_easy_perform(CURL *curl)
{
	const char *doc = NULL;
	size_t len;

	(void)curl;
	perform_calls++;
	if (require_system_trust != 0) {
		if ((saw_cainfo != 0) || (saw_capath != 0) ||
		    (saw_ssl_options != 0)) {
			fprintf(stderr,
				"FAIL: system trust overridden "
				"(cainfo=%d capath=%d ssl_options=%d)\n",
				saw_cainfo, saw_capath, saw_ssl_options);
			_exit(HARNESS_ERR);
		}
		return CURLE_PEER_FAILED_VERIFICATION;
	}
	if ((saw_cainfo == 0) || (strcmp(last_cainfo, expected_ca) != 0))
		return CURLE_PEER_FAILED_VERIFICATION;
	if ((saw_capath == 0) || (capath_is_null == 0) ||
	    (saw_ssl_options == 0) || (ssl_options_is_zero == 0))
		return CURLE_SSL_CACERT_BADFILE;

	if (strstr(last_url, "/.well-known/openid-configuration") != NULL) {
		discovery_ok++;
		doc = "{\"issuer\":\"https://idp.example.test\","
		      "\"authorization_endpoint\":"
		      "\"https://idp.example.test/authorize\","
		      "\"token_endpoint\":\"https://idp.example.test/token\","
		      "\"jwks_uri\":\"https://idp.example.test/jwks\"}";
	} else if (strstr(last_url, "/jwks") != NULL) {
		jwks_ok++;
		doc = "{\"keys\":[]}";
	} else if (strstr(last_url, "/token") != NULL) {
		token_ok++;
		doc = "{\"error\":\"invalid_grant\"}";
	} else {
		return CURLE_HTTP_RETURNED_ERROR;
	}

	saw_cainfo = 0;
	saw_capath = 0;
	capath_is_null = 0;
	saw_ssl_options = 0;
	ssl_options_is_zero = 0;
	last_cainfo[0] = '\0';

	if ((cur_write_cb == NULL) || (cur_write_data == NULL))
		return CURLE_WRITE_ERROR;
	len = strlen(doc);
	if (cur_write_cb((char *)doc, 1, len, cur_write_data) != len)
		return CURLE_WRITE_ERROR;
	return CURLE_OK;
}

static int run_oidc_case(const char *json_path, const char *json_extra,
			 const char *subopts, unsigned int exp_performs,
			 int expect_system_trust)
{
	FILE *fp;
	pid_t pid;
	int status = 0;

	fp = fopen(json_path, "w");
	if (fp == NULL) {
		fprintf(stderr, "FAIL: fopen(%s): %s\n", json_path,
			strerror(errno));
		return -1;
	}
	if (fprintf(fp,
		    "{\n"
		    "  \"openid_configuration_url\": "
		    "\"https://idp.example.test/"
		    ".well-known/openid-configuration\",\n"
		    "  \"client_id\": \"ocserv-test\",\n"
		    "  \"redirect_uri\": "
		    "\"https://vpn.example.test/sso/callback\",\n"
		    "  \"required_claims\": {},\n"
		    "  \"user_name_claim\": \"sub\"%s\n"
		    "}\n",
		    json_extra) < 0) {
		fclose(fp);
		fprintf(stderr, "FAIL: fprintf(%s) failed\n", json_path);
		return -1;
	}
	if (fclose(fp) != 0) {
		fprintf(stderr, "FAIL: fclose(%s): %s\n", json_path,
			strerror(errno));
		return -1;
	}

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork(): %s\n", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		void *pool = talloc_new(NULL);
		void *cfg;
		void *vctx = NULL;
		char *brackets;
		char *auth_url = NULL;
		char *state = NULL;
		char *tok = NULL;
		char *sso_tok = NULL;
		sso_key_data_st kd;

		memset(&kd, 0x5a, sizeof(kd));
		kd.sec_mod_instance_index = 0;
		perform_calls = 0;
		expected_performs = exp_performs;
		check_performs_on_exit = 1;
		require_system_trust = expect_system_trust;
		saw_cainfo = 0;
		saw_capath = 0;
		capath_is_null = 0;
		saw_ssl_options = 0;
		ssl_options_is_zero = 0;
		last_cainfo[0] = '\0';
		discovery_ok = 0;
		jwks_ok = 0;
		token_ok = 0;
		if (atexit(verify_perform_count_at_exit) != 0)
			_exit(HARNESS_ERR);

		if (pool == NULL) {
			fprintf(stderr, "FAIL: talloc_new returned NULL\n");
			_exit(HARNESS_ERR);
		}
		if ((subopts != NULL) && (subopts[0] != '\0'))
			brackets = talloc_asprintf(
				pool, "[config=%s,mode=browser,%s]", json_path,
				subopts);
		else
			brackets = talloc_asprintf(
				pool, "[config=%s,mode=browser]", json_path);
		if (brackets == NULL) {
			fprintf(stderr, "FAIL: talloc_asprintf NULL\n");
			_exit(HARNESS_ERR);
		}

		cfg = oidc_get_brackets_string(pool, NULL, brackets);
		if (cfg == NULL)
			exit(EXIT_FAILURE);
		oidc_auth_funcs.vhost_init(&vctx, pool, cfg);

		if ((oidc_auth_funcs.sso_start == NULL) ||
		    (oidc_auth_funcs.sso_finish == NULL)) {
			fprintf(stderr, "FAIL: sso vtable missing\n");
			_exit(HARNESS_ERR);
		}
		if (oidc_auth_funcs.sso_start(vctx, pool, &kd, "192.0.2.10",
					      NULL, &auth_url, &state) < 0) {
			fprintf(stderr, "FAIL: sso_start failed\n");
			_exit(HARNESS_ERR);
		}
		(void)oidc_auth_funcs.sso_finish(vctx, pool, &kd, "code-1",
						 state, &tok, &sso_tok);
		if ((discovery_ok != 1) || (jwks_ok != 1) || (token_ok != 1) ||
		    (perform_calls != exp_performs)) {
			fprintf(stderr,
				"FAIL: HTTPS CA coverage got=(%u,%u,%u,%u) "
				"expected=(1,1,1,%u)\n",
				discovery_ok, jwks_ok, token_ok, perform_calls,
				exp_performs);
			_exit(HARNESS_ERR);
		}

		if (oidc_auth_funcs.vhost_deinit != NULL)
			oidc_auth_funcs.vhost_deinit(vctx);
		talloc_free(pool);
		check_performs_on_exit = 0;
		_exit(0);
	}

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid(): %s\n", strerror(errno));
		return -1;
	}
	if (!WIFEXITED(status)) {
		fprintf(stderr, "FAIL: child did not exit normally\n");
		return -1;
	}
	return WEXITSTATUS(status);
}

int main(void)
{
	const char *srcdir = getenv("srcdir");
	char other_pem[512];
	char json_path[256];
	char empty_pem[256];
	char subopt_buf[1200];
	char extra_buf[600];
	FILE *empty_fp;
	unsigned int failures = 0;
	int n;
	int rc;

	if (srcdir == NULL)
		srcdir = ".";

	n = snprintf(expected_ca, sizeof(expected_ca), "%s/certs/ca.pem",
		     srcdir);
	if ((n <= 0) || ((size_t)n >= sizeof(expected_ca))) {
		fprintf(stderr, "FAIL: ca.pem path truncated\n");
		return 1;
	}
	n = snprintf(other_pem, sizeof(other_pem), "%s/certs/server-cert.pem",
		     srcdir);
	if ((n <= 0) || ((size_t)n >= sizeof(other_pem))) {
		fprintf(stderr, "FAIL: server-cert.pem path truncated\n");
		return 1;
	}
	n = snprintf(json_path, sizeof(json_path), "./oidc-ca-bundle-%d.json",
		     (int)getpid());
	if ((n <= 0) || ((size_t)n >= sizeof(json_path))) {
		fprintf(stderr, "FAIL: json_path truncated\n");
		return 1;
	}
	n = snprintf(empty_pem, sizeof(empty_pem), "./oidc-empty-ca-%d.pem",
		     (int)getpid());
	if ((n <= 0) || ((size_t)n >= sizeof(empty_pem))) {
		fprintf(stderr, "FAIL: empty_pem path truncated\n");
		return 1;
	}
	empty_fp = fopen(empty_pem, "w");
	if (empty_fp == NULL) {
		fprintf(stderr, "FAIL: fopen(%s): %s\n", empty_pem,
			strerror(errno));
		return 1;
	}
	if (fclose(empty_fp) != 0) {
		fprintf(stderr, "FAIL: fclose(%s): %s\n", empty_pem,
			strerror(errno));
		return 1;
	}

	/* 1. Negative: system trust preserved and private CA rejected (1). */
	rc = run_oidc_case(json_path, "", "", 1, 1);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: unconfigured CA got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 2. Positive: provider-ca covers discovery, JWKS, and token (3). */
	snprintf(subopt_buf, sizeof(subopt_buf), "provider-ca=%s", expected_ca);
	rc = run_oidc_case(json_path, "", subopt_buf, 3, 0);
	if (rc != 0) {
		fprintf(stderr, "FAIL: valid provider-ca got=%d expected=0\n",
			rc);
		failures++;
	}

	/* 3. Positive: ca_file covers discovery, JWKS, and token (3). */
	snprintf(extra_buf, sizeof(extra_buf), ",\n  \"ca_file\": \"%s\"",
		 expected_ca);
	rc = run_oidc_case(json_path, extra_buf, "", 3, 0);
	if (rc != 0) {
		fprintf(stderr, "FAIL: valid ca_file got=%d expected=0\n", rc);
		failures++;
	}

	/* 4. Positive: matching provider-ca and ca_file paths succeed (3). */
	rc = run_oidc_case(json_path, extra_buf, subopt_buf, 3, 0);
	if (rc != 0) {
		fprintf(stderr,
			"FAIL: matching provider-ca/ca_file got=%d "
			"expected=0\n",
			rc);
		failures++;
	}

	/* 5. Positive: matching duplicate provider-ca suboptions succeed. */
	snprintf(subopt_buf, sizeof(subopt_buf),
		 "provider-ca=%s,provider-ca=%s", expected_ca, expected_ca);
	rc = run_oidc_case(json_path, "", subopt_buf, 3, 0);
	if (rc != 0) {
		fprintf(stderr,
			"FAIL: matching duplicate provider-ca got=%d "
			"expected=0\n",
			rc);
		failures++;
	}

	/* 6. Negative: unreadable provider-ca rejected before curl (0). */
	rc = run_oidc_case(json_path, "",
			   "provider-ca=/nonexistent/oidc-ca.pem", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr,
			"FAIL: nonexistent provider-ca got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 7. Negative: conflicting provider-ca and ca_file rejected (0). */
	snprintf(subopt_buf, sizeof(subopt_buf), "provider-ca=%s", expected_ca);
	snprintf(extra_buf, sizeof(extra_buf), ",\n  \"ca_file\": \"%s\"",
		 other_pem);
	rc = run_oidc_case(json_path, extra_buf, subopt_buf, 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: conflicting paths got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 8. Negative: conflicting duplicate provider-ca rejected (0). */
	snprintf(subopt_buf, sizeof(subopt_buf),
		 "provider-ca=%s,provider-ca=%s", expected_ca, other_pem);
	rc = run_oidc_case(json_path, "", subopt_buf, 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr,
			"FAIL: conflicting duplicate provider-ca got=%d "
			"expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 9. Negative: empty provider-ca suboption rejected before curl (0). */
	rc = run_oidc_case(json_path, "", "provider-ca=", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: empty provider-ca got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 10. Negative: non-string ca_file rejected before curl (0). */
	rc = run_oidc_case(json_path, ",\n  \"ca_file\": 42", "", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: non-string ca_file got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 11. Negative: directory provider-ca rejected before curl (0). */
	rc = run_oidc_case(json_path, "", "provider-ca=/tmp", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: dir provider-ca got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 12. Negative: directory ca_file rejected before curl (0). */
	rc = run_oidc_case(json_path, ",\n  \"ca_file\": \"/tmp\"", "", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: dir ca_file got=%d expected=%d\n", rc,
			EXIT_FAILURE);
		failures++;
	}

	/* 13. Negative: 0-byte provider-ca file rejected before curl (0). */
	snprintf(subopt_buf, sizeof(subopt_buf), "provider-ca=%s", empty_pem);
	rc = run_oidc_case(json_path, "", subopt_buf, 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: 0-byte provider-ca got=%d expected=%d\n",
			rc, EXIT_FAILURE);
		failures++;
	}

	/* 14. Negative: 0-byte ca_file rejected before curl (0). */
	snprintf(extra_buf, sizeof(extra_buf), ",\n  \"ca_file\": \"%s\"",
		 empty_pem);
	rc = run_oidc_case(json_path, extra_buf, "", 0, 0);
	if (rc != EXIT_FAILURE) {
		fprintf(stderr, "FAIL: 0-byte ca_file got=%d expected=%d\n", rc,
			EXIT_FAILURE);
		failures++;
	}

	if ((unlink(empty_pem) != 0) && (errno != ENOENT)) {
		fprintf(stderr, "FAIL: unlink(%s): %s\n", empty_pem,
			strerror(errno));
		failures++;
	}
	if ((unlink(json_path) != 0) && (errno != ENOENT)) {
		fprintf(stderr, "FAIL: unlink(%s): %s\n", json_path,
			strerror(errno));
		failures++;
	}

	return (failures != 0) ? 1 : 0;
}
