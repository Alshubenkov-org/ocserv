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

/* The helper of the ACME (RFC 8555) client for the server certificate of
 * a vhost.
 *
 * The main process decides when a certificate is due and forks this helper
 * for it (see main-acme.c); the helper talks to the certificate authority
 * and exits. It does so without privileges, and stores nothing: what it
 * obtains is handed to main, which checks and writes it. The helper never
 * holds the server's private key either: the certificate request and the
 * tls-alpn-01 (RFC 8737) challenge certificate are signed by sec-mod, the
 * way a worker has its TLS handshake signed. The challenge is answered by
 * the workers, from the certificate main leaves for them (see
 * acme-challenge.c).
 */

#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <netdb.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include <curl/curl.h>
#include <gnutls/abstract.h>
#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <jansson.h>

#include "acme.h"
#include "common/base64-helper.h"
#include "common/common.h"
#include "common/system.h"
#include "ipc.pb-c.h"
#include "main.h"
#include "tlslib.h"
#include "vhost.h"
#include "vpn.h"

/* the helper is forked before sec-mod is known to accept connections */
#define ACME_SECMOD_WAIT 30
/* main answers at once; it is not waited for longer */
#define ACME_MAIN_TIMEOUT 30
#define ACME_HTTP_TIMEOUT 60L
#define ACME_POLL_INTERVAL 2
#define ACME_POLL_MAX 60
#define ACME_MAX_RESPONSE (256 * 1024)

#define ACME_P256_SIZE 32
#define ACME_BAD_NONCE "urn:ietf:params:acme:error:badNonce"

typedef struct acme_st {
	main_server_st *s;
	vhost_cfg_st *vhost;
	struct static_cfg_st *sc;
	/* to main */
	int fd;
	CURL *curl;
	/* the addresses of the authority's hosts, for libcurl */
	struct curl_slist *resolve;

	gnutls_privkey_t account_key;
	char *jwk;
	char *thumbprint;
	char *kid;

	/* the public half comes from the current certificate; the private
	 * half stays in sec-mod */
	gnutls_pubkey_t server_pubkey;
	gnutls_privkey_t server_key;

	char *nonce;
	char *new_nonce;
	char *new_account;
	char *new_order;

	/* the last response */
	long status;
	char *body;
	size_t body_size;
	char *location;
} acme_st;

#define acme_log(ctx, prio, fmt, ...)               \
	mslog((ctx)->s, NULL, prio, "%sacme: " fmt, \
	      PREFIX_VHOST((ctx)->vhost), ##__VA_ARGS__)

static char *acme_b64url(void *pool, const void *data, size_t size)
{
	size_t out_size = BASE64_ENCODE_RAW_LENGTH(size) + 1;
	char *out;

	out = talloc_size(pool, out_size);
	if (out != NULL)
		oc_base64url_encode(data, size, out, out_size);

	return out;
}

/* nonces and challenge tokens are base64url strings (RFC 8555, 6.5.1 and
 * 8.1), and are refused otherwise as they end up in what we sign */
static bool acme_is_b64url(const char *str)
{
	if (str == NULL || str[0] == 0)
		return false;

	for (; *str != 0; str++) {
		if (!isalnum((unsigned char)*str) && *str != '-' && *str != '_')
			return false;
	}

	return true;
}

static int acme_fixed_int(uint8_t out[ACME_P256_SIZE], const gnutls_datum_t *v)
{
	const uint8_t *p = v->data;
	size_t size = v->size;

	while (size > 0 && p[0] == 0) {
		p++;
		size--;
	}
	if (size > ACME_P256_SIZE)
		return -1;

	memset(out, 0, ACME_P256_SIZE);
	memcpy(out + (ACME_P256_SIZE - size), p, size);
	return 0;
}

/* Sends a request to main and waits for its answer. Returns zero if main
 * did what was asked.
 */
static int acme_ask_main(acme_st *ctx, uint8_t cmd, const void *msg,
			 pack_size_func get_size, pack_func pack)
{
	AcmeReplyMsg *reply = NULL;
	int ret;

	PROTOBUF_ALLOCATOR(pa, ctx);

	ret = send_msg(ctx, ctx->fd, cmd, msg, get_size, pack);
	if (ret >= 0)
		ret = recv_msg(ctx, ctx->fd, CMD_ACME_REPLY, (void *)&reply,
			       (unpack_func)acme_reply_msg__unpack,
			       ACME_MAIN_TIMEOUT);
	if (ret < 0 || reply == NULL) {
		acme_log(ctx, LOG_ERR, "no answer of main to '%s'",
			 cmd_request_to_str(cmd));
		return -1;
	}

	ret = -1;
	if (reply->accepted)
		ret = 0;
	acme_reply_msg__free_unpacked(reply, &pa);
	return ret;
}

/* libcurl looks names up in a thread, which this process cannot create
 * once its privileges are dropped. The addresses of the host in url are
 * looked up here instead, and given to libcurl.
 */
static int acme_resolve(acme_st *ctx, const char *url)
{
	const char *p = url + strlen("https://");
	char host[256], addr[NI_MAXHOST], port[8] = "443";
	struct addrinfo hints, *res = NULL, *ai;
	struct curl_slist *list;
	const char *sep = "";
	char *entry;
	size_t len;
	int ret;

	/* an IPv6 address needs no lookup */
	if (p[0] == '[')
		return 0;

	len = strcspn(p, ":/?#");
	if (len == 0 || len >= sizeof(host))
		goto fail;
	memcpy(host, p, len);
	host[len] = 0;
	p += len;

	if (p[0] == ':') {
		len = strspn(p + 1, "0123456789");
		if (len == 0 || len >= sizeof(port))
			goto fail;
		memcpy(port, p + 1, len);
		port[len] = 0;
	}

	entry = talloc_asprintf(ctx, "%s:%s:", host, port);
	if (entry == NULL)
		return -1;

	for (list = ctx->resolve; list != NULL; list = list->next) {
		if (strncasecmp(list->data, entry, strlen(entry)) == 0) {
			talloc_free(entry);
			return 0;
		}
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_socktype = SOCK_STREAM;
	hints.ai_flags = AI_ADDRCONFIG;
	ret = getaddrinfo(host, NULL, &hints, &res);
	if (ret != 0) {
		acme_log(ctx, LOG_ERR, "cannot resolve %s: %s", host,
			 gai_strerror(ret));
		talloc_free(entry);
		return -1;
	}

	len = strlen(entry);
	for (ai = res; ai != NULL && entry != NULL; ai = ai->ai_next) {
		if (getnameinfo(ai->ai_addr, ai->ai_addrlen, addr, sizeof(addr),
				NULL, 0, NI_NUMERICHOST) != 0)
			continue;
		if (entry[len] != 0)
			sep = ",";
		entry = talloc_asprintf_append(entry, "%s%s", sep, addr);
	}
	freeaddrinfo(res);

	list = NULL;
	if (entry != NULL && entry[len] != 0)
		list = curl_slist_append(ctx->resolve, entry);
	talloc_free(entry);
	if (list == NULL) {
		acme_log(ctx, LOG_ERR, "no address to reach %s at", host);
		return -1;
	}

	ctx->resolve = list;
	return 0;

fail:
	acme_log(ctx, LOG_ERR, "cannot find the host in %s", url);
	return -1;
}

static void acme_take_header(acme_st *ctx, char **dst, const char *name,
			     const char *line, size_t size)
{
	size_t name_size = strlen(name);

	if (size <= name_size || strncasecmp(line, name, name_size) != 0)
		return;
	line += name_size;
	size -= name_size;

	while (size > 0 && isspace((unsigned char)line[0])) {
		line++;
		size--;
	}
	while (size > 0 && isspace((unsigned char)line[size - 1]))
		size--;

	talloc_free(*dst);
	*dst = talloc_strndup(ctx, line, size);
}

static size_t acme_header_cb(char *ptr, size_t size, size_t nmemb,
			     void *userdata)
{
	acme_st *ctx = userdata;

	acme_take_header(ctx, &ctx->nonce, "replay-nonce:", ptr, size * nmemb);
	acme_take_header(ctx, &ctx->location, "location:", ptr, size * nmemb);
	return size * nmemb;
}

static size_t acme_write_cb(char *ptr, size_t size, size_t nmemb,
			    void *userdata)
{
	acme_st *ctx = userdata;
	size_t len = size * nmemb;
	char *p;

	if ((ctx->body_size + len) > ACME_MAX_RESPONSE)
		return 0;

	p = talloc_realloc_size(ctx, ctx->body, ctx->body_size + len + 1);
	if (p == NULL)
		return 0;

	memcpy(p + ctx->body_size, ptr, len);
	ctx->body = p;
	ctx->body_size += len;
	ctx->body[ctx->body_size] = 0;
	return len;
}

/* Sends a POST with the given body, or without one a GET (or HEAD) request.
 * The response is left in ctx; an HTTP error status is not a failure here.
 */
static int acme_http(acme_st *ctx, const char *url, const char *post, bool head)
{
	struct curl_slist *headers = NULL;
	CURL *c = ctx->curl;
	CURLcode res;
	int ret = -1;

	/* the URLs after the first come from the server's responses */
	if (strncmp(url, "https://", 8) != 0) {
		acme_log(ctx, LOG_ERR, "refusing the non-https URL %s", url);
		return -1;
	}

	if (acme_resolve(ctx, url) < 0)
		return -1;

	talloc_free(ctx->body);
	ctx->body = NULL;
	ctx->body_size = 0;
	talloc_free(ctx->location);
	ctx->location = NULL;
	ctx->status = 0;

	curl_easy_reset(c);
	res = curl_easy_setopt(c, CURLOPT_URL, url);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_USERAGENT,
				       PACKAGE "/" VERSION);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_TIMEOUT, ACME_HTTP_TIMEOUT);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_HEADERFUNCTION,
				       acme_header_cb);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_HEADERDATA, ctx);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, acme_write_cb);
	if (res == CURLE_OK)
		res = curl_easy_setopt(c, CURLOPT_WRITEDATA, ctx);
	if (res == CURLE_OK && ctx->sc->acme_ca_file != NULL)
		res = curl_easy_setopt(c, CURLOPT_CAINFO,
				       ctx->sc->acme_ca_file);
	if (res == CURLE_OK && ctx->resolve != NULL)
		res = curl_easy_setopt(c, CURLOPT_RESOLVE, ctx->resolve);
	if (res == CURLE_OK && post == NULL && head)
		res = curl_easy_setopt(c, CURLOPT_NOBODY, 1L);

	if (res == CURLE_OK && post != NULL) {
		headers = curl_slist_append(
			NULL, "Content-Type: application/jose+json");
		if (headers == NULL)
			goto cleanup;
		res = curl_easy_setopt(c, CURLOPT_HTTPHEADER, headers);
		if (res == CURLE_OK)
			res = curl_easy_setopt(c, CURLOPT_POSTFIELDS, post);
	}

	if (res == CURLE_OK)
		res = curl_easy_perform(c);
	if (res == CURLE_OK)
		res = curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE,
					&ctx->status);
	if (res != CURLE_OK) {
		acme_log(ctx, LOG_ERR, "request to %s failed: %s", url,
			 curl_easy_strerror(res));
		goto cleanup;
	}
	ret = 0;

cleanup:
	curl_slist_free_all(headers);
	return ret;
}

static json_t *acme_json(acme_st *ctx)
{
	json_t *obj = NULL;

	if (ctx->body != NULL)
		obj = json_loadb(ctx->body, ctx->body_size, 0, NULL);
	if (obj == NULL)
		acme_log(ctx, LOG_ERR, "the server's response is not JSON");

	return obj;
}

/* the type of the problem document (RFC 7807) in the last response, if it is
 * one; the returned object owns the string */
static json_t *acme_problem(acme_st *ctx, const char **type,
			    const char **detail)
{
	json_t *obj = NULL;

	*type = "unknown error";
	*detail = "";

	if (ctx->body != NULL)
		obj = json_loadb(ctx->body, ctx->body_size, 0, NULL);
	if (obj != NULL)
		json_unpack(obj, "{s?s, s?s}", "type", type, "detail", detail);

	return obj;
}

/* The compact encoding of obj, allocated on pool; NULL if obj is NULL */
static char *acme_json_dump(void *pool, const json_t *obj)
{
	size_t size;
	char *out;

	if (obj == NULL)
		return NULL;

	size = json_dumpb(obj, NULL, 0, JSON_COMPACT);
	if (size == 0)
		return NULL;

	out = talloc_size(pool, size + 1);
	if (out == NULL)
		return NULL;

	if (json_dumpb(obj, out, size, JSON_COMPACT) != size) {
		talloc_free(out);
		return NULL;
	}
	out[size] = 0;

	return out;
}

/* The flattened JWS (RFC 7515, 7.2.2) of payload, as RFC 8555, 6.2 wants it:
 * ES256, the nonce and the URL in the protected header, and the account
 * identified by its URL once it has one, or by its public key before that.
 */
static char *acme_jws(acme_st *ctx, const char *url, const char *payload)
{
	uint8_t raw[2 * ACME_P256_SIZE];
	gnutls_datum_t data, sig = { NULL, 0 };
	gnutls_datum_t r = { NULL, 0 }, s = { NULL, 0 };
	json_t *header = NULL, *jws = NULL;
	char *header_str = NULL;
	char *prot = NULL, *pay = NULL, *input = NULL, *sig64 = NULL;
	char *out = NULL;
	int ret;

	if (ctx->kid != NULL)
		header = json_pack("{s:s, s:s, s:s, s:s}", "alg", "ES256",
				   "kid", ctx->kid, "nonce", ctx->nonce, "url",
				   url);
	else
		header = json_pack("{s:s, s:o, s:s, s:s}", "alg", "ES256",
				   "jwk", json_loads(ctx->jwk, 0, NULL),
				   "nonce", ctx->nonce, "url", url);
	if (header == NULL)
		goto cleanup;

	header_str = acme_json_dump(ctx, header);
	if (header_str == NULL)
		goto cleanup;

	prot = acme_b64url(ctx, header_str, strlen(header_str));
	pay = acme_b64url(ctx, payload, strlen(payload));
	if (prot == NULL || pay == NULL)
		goto cleanup;

	input = talloc_asprintf(ctx, "%s.%s", prot, pay);
	if (input == NULL)
		goto cleanup;

	data.data = (void *)input;
	data.size = strlen(input);
	ret = gnutls_privkey_sign_data2(
		ctx->account_key, GNUTLS_SIGN_ECDSA_SHA256, 0, &data, &sig);
	if (ret >= 0)
		ret = gnutls_decode_rs_value(&sig, &r, &s);
	if (ret < 0 || acme_fixed_int(raw, &r) < 0 ||
	    acme_fixed_int(raw + ACME_P256_SIZE, &s) < 0) {
		acme_log(ctx, LOG_ERR, "cannot sign with the account key");
		goto cleanup;
	}

	sig64 = acme_b64url(ctx, raw, sizeof(raw));
	if (sig64 == NULL)
		goto cleanup;

	jws = json_pack("{s:s, s:s, s:s}", "protected", prot, "payload", pay,
			"signature", sig64);
	out = acme_json_dump(ctx, jws);

cleanup:
	json_decref(header);
	json_decref(jws);
	talloc_free(header_str);
	gnutls_free(sig.data);
	gnutls_free(r.data);
	gnutls_free(s.data);
	talloc_free(prot);
	talloc_free(pay);
	talloc_free(input);
	talloc_free(sig64);
	return out;
}

/* POSTs the signed payload to url; an empty payload makes it a POST-as-GET.
 * Fails on an HTTP error status, after logging the server's reason.
 */
static int acme_post(acme_st *ctx, const char *url, const char *payload)
{
	const char *type, *detail;
	unsigned int attempt;
	json_t *problem;
	char *jws;
	int ret;

	for (attempt = 0;; attempt++) {
		if (ctx->nonce == NULL &&
		    acme_http(ctx, ctx->new_nonce, NULL, true) < 0)
			return -1;
		if (!acme_is_b64url(ctx->nonce)) {
			acme_log(ctx, LOG_ERR,
				 "the server gave no usable nonce");
			return -1;
		}

		jws = acme_jws(ctx, url, payload);
		talloc_free(ctx->nonce);
		ctx->nonce = NULL;
		if (jws == NULL)
			return -1;

		ret = acme_http(ctx, url, jws, false);
		talloc_free(jws);
		if (ret < 0)
			return -1;
		if (ctx->status < 400)
			return 0;

		problem = acme_problem(ctx, &type, &detail);
		/* the server asks to repeat the request with its new nonce
		 * (RFC 8555, 6.5) */
		if (attempt == 0 && strcmp(type, ACME_BAD_NONCE) == 0) {
			json_decref(problem);
			continue;
		}

		acme_log(ctx, LOG_ERR, "%s: HTTP status %ld: %s (%s)", url,
			 ctx->status, detail, type);
		json_decref(problem);
		return -1;
	}
}

/* Fetches the object at url until its status is other than transient.
 * Returns the object, and its status in *status.
 */
static json_t *acme_wait_status(acme_st *ctx, const char *url,
				const char *transient, const char **status)
{
	unsigned int i;
	json_t *obj;

	for (i = 0; i < ACME_POLL_MAX; i++) {
		if (acme_post(ctx, url, "") < 0)
			return NULL;

		obj = acme_json(ctx);
		if (obj == NULL)
			return NULL;

		if (json_unpack(obj, "{s:s}", "status", status) < 0) {
			acme_log(ctx, LOG_ERR, "%s has no status", url);
			json_decref(obj);
			return NULL;
		}
		if (strcmp(*status, transient) != 0)
			return obj;

		json_decref(obj);
		sleep(ACME_POLL_INTERVAL);
	}

	acme_log(ctx, LOG_ERR, "%s is still %s; giving up", url, transient);
	return NULL;
}

/* The account key is an ECDSA P-256 key kept in acme-state-dir, and is
 * created on first use. Its JWK and RFC 7638 thumbprint are derived here.
 */
static int acme_load_account_key(acme_st *ctx)
{
	gnutls_datum_t data = { NULL, 0 };
	gnutls_datum_t x = { NULL, 0 }, y = { NULL, 0 };
	uint8_t raw[ACME_P256_SIZE], digest[32];
	gnutls_x509_privkey_t xkey = NULL;
	gnutls_pubkey_t pubkey = NULL;
	gnutls_ecc_curve_t curve;
	const char *reason = "error";
	char *file, *x64, *y64;
	int ret = -1, gret;

	file = talloc_asprintf(ctx, "%s/account.key", ctx->sc->acme_state_dir);
	if (file == NULL)
		return -1;

	gret = gnutls_x509_privkey_init(&xkey);
	if (gret < 0)
		goto cleanup;

	if (access(file, F_OK) == 0) {
		gret = gnutls_load_file(file, &data);
		if (gret >= 0)
			gret = gnutls_x509_privkey_import2(
				xkey, &data, GNUTLS_X509_FMT_PEM, NULL, 0);
	} else {
		gret = gnutls_x509_privkey_generate(
			xkey, GNUTLS_PK_ECDSA,
			GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0);
		if (gret >= 0)
			gret = gnutls_x509_privkey_export2_pkcs8(
				xkey, GNUTLS_X509_FMT_PEM, NULL,
				GNUTLS_PKCS_PLAIN, &data);
		if (gret >= 0 && acme_write_file(file, data.data, data.size,
						 0600, NULL) < 0) {
			acme_log(ctx, LOG_ERR, "cannot write %s: %s", file,
				 strerror(errno));
			goto cleanup;
		}
	}
	if (gret < 0)
		goto cleanup;

	gret = gnutls_privkey_init(&ctx->account_key);
	if (gret < 0)
		goto cleanup;
	gret = gnutls_privkey_import_x509(ctx->account_key, xkey,
					  GNUTLS_PRIVKEY_IMPORT_AUTO_RELEASE);
	if (gret < 0)
		goto cleanup;
	xkey = NULL;

	gret = gnutls_pubkey_init(&pubkey);
	if (gret >= 0)
		gret = gnutls_pubkey_import_privkey(pubkey, ctx->account_key, 0,
						    0);
	if (gret >= 0)
		gret = gnutls_pubkey_export_ecc_raw2(pubkey, &curve, &x, &y,
						     GNUTLS_EXPORT_FLAG_NO_LZ);
	if (gret < 0)
		goto cleanup;

	if (curve != GNUTLS_ECC_CURVE_SECP256R1 ||
	    acme_fixed_int(raw, &x) < 0) {
		gret = GNUTLS_E_ECC_UNSUPPORTED_CURVE;
		goto cleanup;
	}
	x64 = acme_b64url(ctx, raw, sizeof(raw));
	if (acme_fixed_int(raw, &y) < 0) {
		gret = GNUTLS_E_ECC_UNSUPPORTED_CURVE;
		goto cleanup;
	}
	y64 = acme_b64url(ctx, raw, sizeof(raw));
	if (x64 == NULL || y64 == NULL)
		goto cleanup;

	/* the members in the order RFC 7638, 3 hashes them in */
	ctx->jwk = talloc_asprintf(
		ctx,
		"{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}",
		x64, y64);
	if (ctx->jwk == NULL)
		goto cleanup;

	gret = gnutls_hash_fast(GNUTLS_DIG_SHA256, ctx->jwk, strlen(ctx->jwk),
				digest);
	if (gret < 0)
		goto cleanup;

	ctx->thumbprint = acme_b64url(ctx, digest, sizeof(digest));
	if (ctx->thumbprint != NULL)
		ret = 0;

cleanup:
	if (gret < 0)
		reason = gnutls_strerror(gret);
	if (ret < 0)
		acme_log(ctx, LOG_ERR, "cannot use the account key %s: %s",
			 file, reason);
	if (xkey != NULL)
		gnutls_x509_privkey_deinit(xkey);
	if (pubkey != NULL)
		gnutls_pubkey_deinit(pubkey);
	gnutls_free(data.data);
	gnutls_free(x.data);
	gnutls_free(y.data);
	talloc_free(file);
	return ret;
}

/* The new certificate is for the key of the current one: its public half
 * is taken from the certificate file, and signing is done by sec-mod.
 */
static int acme_load_server_key(acme_st *ctx)
{
	gnutls_datum_t data = { NULL, 0 };
	gnutls_pcert_st *pcert;
	unsigned int pcert_size;
	int ret;

	ret = gnutls_load_file(ctx->sc->cert[0], &data);
	if (ret >= 0) {
		ret = tls_import_cert_chain(ctx, &data, &pcert, &pcert_size);
		gnutls_free(data.data);
	}
	if (ret >= 0) {
		ctx->server_pubkey = pcert[0].pubkey;
		ret = tls_secmod_privkey_init(
			ctx, ctx->vhost->name, 0, ctx->server_pubkey,
			ctx->s->sec_mod_instances[0].full_socket_file,
			&ctx->server_key);
	}
	if (ret < 0)
		acme_log(ctx, LOG_ERR, "cannot use the certificate in %s: %s",
			 ctx->sc->cert[0], gnutls_strerror(ret));

	return ret;
}

/* The certificate request for the names in acme-requested-domain, in the
 * base64url encoding of its DER form (RFC 8555, 7.4).
 */
static char *acme_csr(acme_st *ctx)
{
	gnutls_datum_t der = { NULL, 0 };
	gnutls_digest_algorithm_t dig;
	gnutls_x509_crq_t crq = NULL;
	char *out = NULL;
	unsigned int i;
	int ret;

	ret = gnutls_x509_crq_init(&crq);
	if (ret >= 0)
		ret = gnutls_x509_crq_set_version(crq, 1);
	for (i = 0; ret >= 0 && i < ctx->sc->acme_domain_size; i++)
		ret = gnutls_x509_crq_set_subject_alt_name(
			crq, GNUTLS_SAN_DNSNAME, ctx->sc->acme_domain[i],
			strlen(ctx->sc->acme_domain[i]), GNUTLS_FSAN_APPEND);
	if (ret >= 0)
		ret = gnutls_x509_crq_set_pubkey(crq, ctx->server_pubkey);
	if (ret >= 0)
		ret = gnutls_pubkey_get_preferred_hash_algorithm(
			ctx->server_pubkey, &dig, NULL);
	if (ret >= 0)
		ret = gnutls_x509_crq_privkey_sign(crq, ctx->server_key, dig,
						   0);
	/* catches a server-key that is not the key of server-cert */
	if (ret >= 0)
		ret = gnutls_x509_crq_verify(crq, 0);
	if (ret >= 0)
		ret = gnutls_x509_crq_export2(crq, GNUTLS_X509_FMT_DER, &der);
	if (ret >= 0)
		out = acme_b64url(ctx, der.data, der.size);

	if (crq != NULL)
		gnutls_x509_crq_deinit(crq);
	gnutls_free(der.data);
	return out;
}

/* Asks main to put in place, for the workers, the challenge certificate
 * of domain, or without one to withdraw it.
 */
static int acme_send_challenge(acme_st *ctx, const char *domain,
			       const gnutls_datum_t *pem)
{
	AcmeChallengeMsg msg = ACME_CHALLENGE_MSG__INIT;

	msg.domain = (char *)domain;
	if (pem != NULL) {
		msg.has_cert = 1;
		msg.cert.data = pem->data;
		msg.cert.len = pem->size;
	}

	return acme_ask_main(
		ctx, CMD_ACME_CHALLENGE, &msg,
		(pack_size_func)acme_challenge_msg__get_packed_size,
		(pack_func)acme_challenge_msg__pack);
}

/* Makes the certificate that answers the tls-alpn-01 challenge of domain
 * and has main put it in place: self-signed with the server's key, with
 * the name and the digest of the key authorization in a critical
 * acmeIdentifier extension (RFC 8737, 3).
 */
static int acme_set_challenge(acme_st *ctx, const char *domain,
			      const char *token)
{
	/* the DER header of an OCTET STRING of 32 bytes, and the bytes */
	uint8_t ext[2 + 32] = { 0x04, 0x20 };
	gnutls_datum_t pem = { NULL, 0 };
	gnutls_digest_algorithm_t dig;
	gnutls_x509_crt_t crt = NULL;
	time_t now = time(NULL);
	uint8_t serial[8];
	char *keyauth;
	int ret;

	keyauth = talloc_asprintf(ctx, "%s.%s", token, ctx->thumbprint);
	if (keyauth == NULL)
		return -1;

	ret = gnutls_hash_fast(GNUTLS_DIG_SHA256, keyauth, strlen(keyauth),
			       ext + 2);
	if (ret >= 0)
		ret = gnutls_rnd(GNUTLS_RND_NONCE, serial, sizeof(serial));
	serial[0] = (serial[0] & 0x7f) | 0x40;

	if (ret >= 0)
		ret = gnutls_x509_crt_init(&crt);
	if (ret >= 0)
		ret = gnutls_x509_crt_set_version(crt, 3);
	if (ret >= 0)
		ret = gnutls_x509_crt_set_serial(crt, serial, sizeof(serial));
	if (ret >= 0)
		ret = gnutls_x509_crt_set_activation_time(crt, now - 3600);
	if (ret >= 0)
		ret = gnutls_x509_crt_set_expiration_time(crt,
							  now + (24 * 3600));
	if (ret >= 0)
		ret = gnutls_x509_crt_set_dn_by_oid(crt,
						    GNUTLS_OID_X520_COMMON_NAME,
						    0, "ACME challenge",
						    strlen("ACME challenge"));
	if (ret >= 0)
		ret = gnutls_x509_crt_set_subject_alt_name(
			crt, GNUTLS_SAN_DNSNAME, domain, strlen(domain),
			GNUTLS_FSAN_SET);
	if (ret >= 0)
		ret = gnutls_x509_crt_set_extension_by_oid(
			crt, ACME_OID_IDENTIFIER, ext, sizeof(ext), 1);
	if (ret >= 0)
		ret = gnutls_x509_crt_set_pubkey(crt, ctx->server_pubkey);
	if (ret >= 0)
		ret = gnutls_pubkey_get_preferred_hash_algorithm(
			ctx->server_pubkey, &dig, NULL);
	if (ret >= 0)
		ret = gnutls_x509_crt_privkey_sign(crt, crt, ctx->server_key,
						   dig, 0);
	if (ret >= 0)
		ret = gnutls_x509_crt_export2(crt, GNUTLS_X509_FMT_PEM, &pem);

	if (ret < 0)
		acme_log(ctx, LOG_ERR,
			 "cannot make the challenge certificate of %s: %s",
			 domain, gnutls_strerror(ret));
	else
		ret = acme_send_challenge(ctx, domain, &pem);

	if (crt != NULL)
		gnutls_x509_crt_deinit(crt);
	gnutls_free(pem.data);
	talloc_free(keyauth);
	return ret;
}

static void acme_log_challenge_error(acme_st *ctx, json_t *authz,
				     const char *domain)
{
	const char *type, *detail, *ctype;
	json_t *challenges, *c;
	size_t i;

	if (json_unpack(authz, "{s:o}", "challenges", &challenges) < 0)
		return;

	json_array_foreach(challenges, i, c)
	{
		if (json_unpack(c, "{s:s, s:{s:s, s:s}}", "type", &ctype,
				"error", "type", &type, "detail", &detail) < 0)
			continue;
		acme_log(ctx, LOG_ERR, "%s: %s failed: %s (%s)", domain, ctype,
			 detail, type);
	}
}

/* Completes the authorization at url, unless it is valid already, by
 * answering its tls-alpn-01 challenge.
 */
static int acme_authorize(acme_st *ctx, const char *url)
{
	const char *status, *type, *value, *ctype, *cur, *ctoken;
	const char *domain = NULL, *chal_url = NULL, *token = NULL;
	json_t *authz = NULL, *result = NULL, *challenges, *c;
	unsigned int i;
	size_t idx;
	int ret = -1;

	if (acme_post(ctx, url, "") < 0)
		return -1;

	authz = acme_json(ctx);
	if (authz == NULL)
		return -1;

	if (json_unpack(authz, "{s:s, s:{s:s, s:s}, s:o}", "status", &status,
			"identifier", "type", &type, "value", &value,
			"challenges", &challenges) < 0) {
		acme_log(ctx, LOG_ERR, "malformed authorization at %s", url);
		goto cleanup;
	}

	if (strcmp(status, "valid") == 0) {
		ret = 0;
		goto cleanup;
	}

	/* only names we asked for get a challenge certificate */
	for (i = 0; i < ctx->sc->acme_domain_size; i++) {
		if (strcmp(type, "dns") == 0 &&
		    strcasecmp(value, ctx->sc->acme_domain[i]) == 0)
			domain = ctx->sc->acme_domain[i];
	}
	if (domain == NULL || strcmp(status, "pending") != 0) {
		acme_log(ctx, LOG_ERR, "unusable authorization (%s) for %s",
			 status, value);
		goto cleanup;
	}

	json_array_foreach(challenges, idx, c)
	{
		if (json_unpack(c, "{s:s, s:s, s:s}", "type", &ctype, "url",
				&cur, "token", &ctoken) < 0)
			continue;
		if (strcmp(ctype, "tls-alpn-01") == 0) {
			chal_url = cur;
			token = ctoken;
		}
	}
	if (chal_url == NULL || !acme_is_b64url(token)) {
		acme_log(ctx, LOG_ERR,
			 "%s: the server offers no tls-alpn-01 challenge",
			 domain);
		goto cleanup;
	}

	if (acme_set_challenge(ctx, domain, token) >= 0 &&
	    acme_post(ctx, chal_url, "{}") >= 0)
		result = acme_wait_status(ctx, url, "pending", &status);
	acme_send_challenge(ctx, domain, NULL);

	if (result == NULL)
		goto cleanup;

	if (strcmp(status, "valid") != 0) {
		acme_log(ctx, LOG_ERR, "%s: the authorization is %s", domain,
			 status);
		acme_log_challenge_error(ctx, result, domain);
		goto cleanup;
	}

	acme_log(ctx, LOG_INFO, "%s: authorized", domain);
	ret = 0;

cleanup:
	json_decref(authz);
	json_decref(result);
	return ret;
}

/* Orders a certificate for the names in acme-requested-domain and the key
 * behind csr. On success the chain, in PEM, is the response left in ctx.
 */
static int acme_order(acme_st *ctx, const char *csr)
{
	json_t *req = NULL, *order = NULL, *ids, *authzs, *a;
	const char *status, *finalize, *cert_url;
	char *payload = NULL, *order_url = NULL;
	unsigned int i;
	size_t idx;
	int ret = -1;

	ids = json_array();
	for (i = 0; ids != NULL && i < ctx->sc->acme_domain_size; i++)
		json_array_append_new(ids, json_pack("{s:s, s:s}", "type",
						     "dns", "value",
						     ctx->sc->acme_domain[i]));
	req = json_pack("{s:o}", "identifiers", ids);
	payload = acme_json_dump(ctx, req);
	if (payload == NULL)
		goto cleanup;

	if (acme_post(ctx, ctx->new_order, payload) < 0)
		goto cleanup;
	if (ctx->location == NULL) {
		acme_log(ctx, LOG_ERR, "the new order has no URL");
		goto cleanup;
	}
	order_url = talloc_strdup(ctx, ctx->location);
	order = acme_json(ctx);
	if (order_url == NULL || order == NULL)
		goto cleanup;

	if (json_unpack(order, "{s:o}", "authorizations", &authzs) < 0) {
		acme_log(ctx, LOG_ERR, "the new order has no authorizations");
		goto cleanup;
	}
	json_array_foreach(authzs, idx, a)
	{
		if (!json_is_string(a) ||
		    acme_authorize(ctx, json_string_value(a)) < 0)
			goto cleanup;
	}

	json_decref(order);
	order = acme_wait_status(ctx, order_url, "pending", &status);
	if (order == NULL)
		goto cleanup;
	if (strcmp(status, "ready") != 0 ||
	    json_unpack(order, "{s:s}", "finalize", &finalize) < 0) {
		acme_log(ctx, LOG_ERR, "the order is %s, not ready", status);
		goto cleanup;
	}

	json_decref(req);
	talloc_free(payload);
	req = json_pack("{s:s}", "csr", csr);
	payload = acme_json_dump(ctx, req);
	if (payload == NULL || acme_post(ctx, finalize, payload) < 0)
		goto cleanup;

	json_decref(order);
	order = acme_wait_status(ctx, order_url, "processing", &status);
	if (order == NULL)
		goto cleanup;
	if (strcmp(status, "valid") != 0 ||
	    json_unpack(order, "{s:s}", "certificate", &cert_url) < 0) {
		acme_log(ctx, LOG_ERR, "the order is %s, not valid", status);
		goto cleanup;
	}

	ret = acme_post(ctx, cert_url, "");

cleanup:
	json_decref(req);
	json_decref(order);
	talloc_free(payload);
	talloc_free(order_url);
	return ret;
}

/* Hands the chain the authority issued, which is the last response, to
 * main. Main installs it if the server will be able to use it.
 */
static int acme_submit(acme_st *ctx)
{
	AcmeCertMsg msg = ACME_CERT_MSG__INIT;

	if (ctx->body_size > ACME_MAX_CHAIN) {
		acme_log(ctx, LOG_ERR,
			 "the issued certificate chain is too large (%u bytes)",
			 (unsigned int)ctx->body_size);
		return -1;
	}

	msg.chain.data = (uint8_t *)ctx->body;
	msg.chain.len = ctx->body_size;

	return acme_ask_main(ctx, CMD_ACME_CERT, &msg,
			     (pack_size_func)acme_cert_msg__get_packed_size,
			     (pack_func)acme_cert_msg__pack);
}

static int acme_register(acme_st *ctx)
{
	const char *nonce, *account, *order;
	json_t *dir = NULL, *req = NULL;
	char *payload = NULL;
	int ret = -1;

	if (acme_http(ctx, ctx->sc->acme_url, NULL, false) < 0)
		return -1;
	if (ctx->status != 200) {
		acme_log(ctx, LOG_ERR, "%s: HTTP status %ld", ctx->sc->acme_url,
			 ctx->status);
		return -1;
	}

	dir = acme_json(ctx);
	if (dir == NULL)
		return -1;
	if (json_unpack(dir, "{s:s, s:s, s:s}", "newNonce", &nonce,
			"newAccount", &account, "newOrder", &order) < 0) {
		acme_log(ctx, LOG_ERR, "%s is not an ACME directory",
			 ctx->sc->acme_url);
		goto cleanup;
	}
	ctx->new_nonce = talloc_strdup(ctx, nonce);
	ctx->new_account = talloc_strdup(ctx, account);
	ctx->new_order = talloc_strdup(ctx, order);
	if (ctx->new_nonce == NULL || ctx->new_account == NULL ||
	    ctx->new_order == NULL)
		goto cleanup;

	/* answers with the existing account when the key has one */
	if (ctx->sc->acme_contact != NULL)
		req = json_pack("{s:b, s:[s]}", "termsOfServiceAgreed", 1,
				"contact", ctx->sc->acme_contact);
	else
		req = json_pack("{s:b}", "termsOfServiceAgreed", 1);
	payload = acme_json_dump(ctx, req);
	if (payload == NULL || acme_post(ctx, ctx->new_account, payload) < 0)
		goto cleanup;

	if (ctx->location == NULL) {
		acme_log(ctx, LOG_ERR, "the account has no URL");
		goto cleanup;
	}
	ctx->kid = talloc_strdup(ctx, ctx->location);
	if (ctx->kid != NULL)
		ret = 0;

cleanup:
	json_decref(dir);
	json_decref(req);
	talloc_free(payload);
	return ret;
}

/* The certificate authorities the server at acme-url is verified with are
 * read by libcurl, after the privileges are dropped.
 */
static int acme_check_ca(acme_st *ctx)
{
	const char *file = ctx->sc->acme_ca_file;

	if (file == NULL || access(file, R_OK) == 0)
		return 0;

	acme_log(ctx, LOG_ERR,
		 "acme-ca-file %s cannot be read as run-as-user: %s", file,
		 strerror(errno));
	return -1;
}

/* The helper is a copy of the main process, and must not keep what main
 * had open: after its privileges are dropped it could not have opened it.
 * Main closes its standard input and output, so these numbers may be
 * anything it opened since; here they become /dev/null.
 */
static int acme_close_fds(acme_st *ctx)
{
	struct static_cfg_st *gc = GETSCONFIG(ctx->s);
	struct rlimit rl;
	int flags = LOG_PID;
	int fd, max = 1024;

	if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < (1 << 20))
		max = rl.rlim_cur;

	if (ctx->fd <= STDERR_FILENO) {
		fd = fcntl(ctx->fd, F_DUPFD, STDERR_FILENO + 1);
		if (fd < 0)
			return -1;
		ctx->fd = fd;
	}

	closelog();
	for (fd = 0; fd < max; fd++) {
		if (fd != STDERR_FILENO && fd != ctx->fd)
			close(fd);
	}

	if (gc->syslog) {
#ifdef LOG_PERROR
		if (gc->log_stderr)
			flags |= LOG_PERROR;
#endif
		openlog("ocserv", flags, gc->syslog_facility);
	}

	/* the lowest free number is that of the standard input */
	if (open("/dev/null", O_RDWR) != STDIN_FILENO ||
	    dup2(STDIN_FILENO, STDOUT_FILENO) < 0) {
		acme_log(ctx, LOG_ERR, "cannot open /dev/null: %s",
			 strerror(errno));
		return -1;
	}

	return 0;
}

/* From here on the process talks to the certificate authority, and holds
 * no privilege it could be made to misuse: it runs as the workers do, and
 * can neither start a process nor be traced by one.
 */
static int acme_drop_privileges(acme_st *ctx)
{
	struct static_cfg_st *gc = GETSCONFIG(ctx->s);
	struct rlimit rl = { 0, 0 };

	if (gc->gid != (gid_t)-1 && (getgid() == 0 || getegid() == 0)) {
		if (setgid(gc->gid) == -1 || setgroups(1, &gc->gid) == -1) {
			acme_log(ctx, LOG_ERR, "cannot set gid to %d: %s",
				 (int)gc->gid, strerror(errno));
			return -1;
		}
	}

	if (gc->uid != (uid_t)-1 && (getuid() == 0 || geteuid() == 0)) {
		if (setuid(gc->uid) == -1) {
			acme_log(ctx, LOG_ERR, "cannot set uid to %d: %s",
				 (int)gc->uid, strerror(errno));
			return -1;
		}
	}

	if (setrlimit(RLIMIT_NPROC, &rl) == -1)
		acme_log(ctx, LOG_ERR, "cannot enforce NPROC limit: %s",
			 strerror(errno));
	if (gc->pr_dumpable != 1)
		pr_set_undumpable("acme");
	/* a change of the user clears what main-acme.c asked for */
	kill_on_parent_kill(SIGTERM);

	if (GETRCONFIG(ctx->s)->isolate != 0 &&
	    acme_disable_system_calls(ctx->s) < 0) {
		acme_log(ctx, LOG_INFO, "could not load the seccomp filter");
	}

	return 0;
}

/* The helper: obtains a certificate for the vhost and hands it to main
 * over fd. Returns zero if main installed it.
 */
int acme_mod_run(main_server_st *s, vhost_cfg_st *vhost, int fd)
{
	acme_st *ctx;
	char *csr = NULL;
	unsigned int i;
	int ret = -1;

	ctx = talloc_zero(s, acme_st);
	if (ctx == NULL)
		return -1;
	ctx->s = s;
	ctx->vhost = vhost;
	ctx->sc = &vhost->static_config;
	ctx->fd = fd;

	if (acme_close_fds(ctx) < 0 ||
	    curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
		goto cleanup;

	/* the files are read, and the account key is created, with the
	 * privileges of main; nothing is asked of the network before they
	 * are given up */
	if (acme_load_account_key(ctx) < 0 || acme_load_server_key(ctx) < 0 ||
	    acme_drop_privileges(ctx) < 0 || acme_check_ca(ctx) < 0)
		goto cleanup;

	ctx->curl = curl_easy_init();
	if (ctx->curl == NULL)
		goto cleanup;

	for (i = 0; i < ACME_SECMOD_WAIT; i++) {
		csr = acme_csr(ctx);
		if (csr != NULL)
			break;
		sleep(1);
	}
	if (csr == NULL) {
		acme_log(ctx, LOG_ERR,
			 "cannot sign a request with the key of %s",
			 ctx->sc->cert[0]);
		goto cleanup;
	}

	if (acme_register(ctx) < 0 || acme_order(ctx, csr) < 0 ||
	    acme_submit(ctx) < 0)
		goto cleanup;

	ret = 0;

cleanup:
	if (ctx->curl != NULL)
		curl_easy_cleanup(ctx->curl);
	curl_slist_free_all(ctx->resolve);
	if (ctx->account_key != NULL)
		gnutls_privkey_deinit(ctx->account_key);
	if (ctx->server_key != NULL)
		gnutls_privkey_deinit(ctx->server_key);
	talloc_free(ctx);
	return ret;
}
