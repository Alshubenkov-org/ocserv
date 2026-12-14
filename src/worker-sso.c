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

#include <config.h>

#ifdef SUPPORT_SSO_BROWSER

#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <ipc.pb-c.h>

#include <vpn.h>
#include <worker.h>
#include <common.h>
#include <tlslib.h>
#include "common-config.h"
#include "html.h"
#include <ccan/str/hex/hex.h>

/*
 * The port Cisco's external browser protocol uses for the client's local
 * listener, and the path it expects the token on.
 */
#define SSO_EXTERNAL_BROWSER_PORT (29786)

/*
 * Whether the OpenID Connect browser login is offered on this virtual host,
 * that is, whether its OpenID Connect method is configured with
 * mode=browser. There is at most one OpenID Connect or SAML method. The
 * configured methods are checked rather than the enabled ones, as the
 * worker disables a method once it fails over to the next one.
 */
bool oidc_browser_login_enabled(worker_st *ws)
{
	unsigned int i;

	for (i = 0; i < WSSCONFIG(ws)->auth_methods; i++) {
		const auth_struct_st *auth = &WSSCONFIG(ws)->auth[i];

		if ((auth->type & AUTH_TYPE_OIDC) && auth->additional != NULL)
			return ((const oidc_cfg_st *)auth->additional)->mode ==
			       OIDC_MODE_BROWSER;
	}

	return false;
}

/* Whether a SAML method, whose only login is the browser one, is configured. */
bool saml_login_enabled(worker_st *ws)
{
	unsigned int i;

	for (i = 0; i < WSSCONFIG(ws)->auth_methods; i++) {
		if (WSSCONFIG(ws)->auth[i].type & AUTH_TYPE_SAML)
			return true;
	}

	return false;
}

/* Whether any browser login is offered on this virtual host. */
bool sso_browser_login_enabled(worker_st *ws)
{
	if (oidc_browser_login_enabled(ws))
		return true;
	return saml_login_enabled(ws);
}

/*
 * The index of the sec-mod instance which a state or a token of a browser
 * login names: its first bytes, in hex, as in the session ID. The browser
 * and the client may reach the server from different addresses, and so be
 * served by workers assigned to different instances. The sec-mod instance
 * authenticates the value, which is all that this is for.
 */
bool sso_value_sec_mod_instance_index(const char *value,
				      unsigned int *sec_mod_instance_index)
{
	uint8_t idx[SEC_MOD_INSTANCE_INDEX_SIZE];

	if (value == NULL ||
	    !hex_decode(value, 2 * sizeof(idx), idx, sizeof(idx)))
		return false;

	*sec_mod_instance_index = sec_mod_instance_index_get(idx);
	return true;
}

#ifdef SUPPORT_OIDC_AUTH
/*
 * Extract a query string parameter. Returns a newly allocated,
 * URL-decoded value, or NULL when the parameter is absent.
 */
static char *oidc_query_param(worker_st *ws, const char *url, const char *name)
{
	const char *query = strchr(url, '?');
	const char *p;
	size_t namelen = strlen(name);

	if (query == NULL)
		return NULL;

	p = query + 1;
	while (*p != 0) {
		const char *end = strchr(p, '&');
		size_t len = (end != NULL) ? (size_t)(end - p) : strlen(p);

		if (len > namelen + 1 && strncmp(p, name, namelen) == 0 &&
		    p[namelen] == '=') {
			return unescape_url(ws, p + namelen + 1,
					    len - namelen - 1, NULL);
		}

		if (end == NULL)
			break;
		p = end + 1;
	}

	return NULL;
}
#endif /* SUPPORT_OIDC_AUTH */

/*
 * Ask the security module to begin an authorization request and return
 * the URL the browser is to open, at the provider. The caller owns the
 * result.
 */
char *sso_get_login_url(worker_st *ws, unsigned int external_browser)
{
	SecSsoStartMsg req = SEC_SSO_START_MSG__INIT;
	SecSsoStartReplyMsg *rep = NULL;
	char *url = NULL;
	int ret, sd = -1;

	PROTOBUF_ALLOCATOR(pa, ws);

	req.vhost = ws->vhost->name;
	req.remote_ip = ws->remote_ip_str;

	/*
	 * The key is only of use when the client drives a browser of its
	 * own; otherwise the token travels in a cookie.
	 */
	if (external_browser && ws->req.strap_dh_pubkey[0] != 0)
		req.strap_dh_pubkey = ws->req.strap_dh_pubkey;

	sd = connect_to_secmod(ws);
	if (sd == -1) {
		oclog(ws, LOG_ERR, "failed connecting to sec mod");
		return NULL;
	}

	ret = send_msg_to_secmod(
		ws, sd, CMD_SEC_SSO_START, &req,
		(pack_size_func)sec_sso_start_msg__get_packed_size,
		(pack_func)sec_sso_start_msg__pack);
	if (ret < 0) {
		oclog(ws, LOG_ERR, "failed sending sso start to sec mod");
		close(sd);
		return NULL;
	}

	ret = recv_msg(ws, sd, CMD_SEC_SSO_START_REPLY, (void *)&rep,
		       (unpack_func)sec_sso_start_reply_msg__unpack,
		       WSRCONFIG(ws)->auth_timeout);
	close(sd);

	if (ret < 0) {
		oclog(ws, LOG_ERR, "error receiving sso start reply");
		return NULL;
	}

	if (rep->ok && rep->authorization_url != NULL)
		url = talloc_strdup(ws, rep->authorization_url);
	else
		oclog(ws, LOG_ERR, "sec-mod could not start the login");

	sec_sso_start_reply_msg__free_unpacked(rep, &pa);
	return url;
}

/*
 * The page the browser lands on once the login is done. A client with an
 * embedded browser only uses it as a signal and never renders it, but with
 * an external browser the user is left looking at this window.
 */
int get_sso_final_handler(worker_st *ws, unsigned int http_ver)
{
	static const char page[] =
		"<!DOCTYPE html><html><head>"
		"<meta charset=\"utf-8\"><title>Signed in</title></head>"
		"<body><p>You are signed in. You can close this window.</p>"
		"</body></html>";
	int ret;

	oclog(ws, LOG_HTTP_DEBUG, "SSO: the final page was reached");

	cstp_cork(ws);
	ret = cstp_printf(ws, "HTTP/1.%u 200 OK\r\n", http_ver);
	if (ret >= 0)
		ret = cstp_puts(ws,
				"Content-Type: text/html; charset=utf-8\r\n");
	if (ret >= 0)
		ret = cstp_printf(ws, "Content-Length: %d\r\n",
				  (int)(sizeof(page) - 1));
	if (ret >= 0)
		ret = cstp_puts(ws, "\r\n");
	if (ret >= 0)
		ret = cstp_send(ws, page, sizeof(page) - 1);
	if (ret >= 0)
		ret = cstp_uncork(ws);

	return ret;
}

/*
 * The identity provider sent the user back with the answer to the login
 * named by state: an authorization code, or an assertion. Hand it to
 * sec-mod, which establishes the identity and returns a fresh token; the
 * token is handed only to this browser.
 */
/* what sso_finish_handler() returns for a login the provider's daemon refused */
#define SSO_REFUSED (-3)

static int sso_finish_handler(worker_st *ws, unsigned int http_ver, char *code,
			      char *state)
{
	int failure = -1;
	SecSsoFinishMsg req = SEC_SSO_FINISH_MSG__INIT;
	SecSsoFinishReplyMsg *rep = NULL;
	const char *secret = "";
	char *secret_param = NULL;
	char *location = NULL;
	char *token_cookie = NULL;
	unsigned int sec_mod_instance_index;
	int ret, sd = -1;

	PROTOBUF_ALLOCATOR(pa, ws);

	req.vhost = ws->vhost->name;
	req.state = state;
	req.code = code;

	if (!sso_value_sec_mod_instance_index(state, &sec_mod_instance_index)) {
		oclog(ws, LOG_INFO, "the presented state names no instance");
		goto fail;
	}

	sd = connect_to_specific_secmod(ws, sec_mod_instance_index);
	if (sd == -1) {
		oclog(ws, LOG_ERR, "failed connecting to sec mod");
		goto fail;
	}

	ret = send_msg_to_secmod(
		ws, sd, CMD_SEC_SSO_FINISH, &req,
		(pack_size_func)sec_sso_finish_msg__get_packed_size,
		(pack_func)sec_sso_finish_msg__pack);
	if (ret < 0) {
		oclog(ws, LOG_ERR, "failed sending sso finish to sec mod");
		close(sd);
		goto fail;
	}

	ret = recv_msg(ws, sd, CMD_SEC_SSO_FINISH_REPLY, (void *)&rep,
		       (unpack_func)sec_sso_finish_reply_msg__unpack,
		       WSRCONFIG(ws)->auth_timeout);
	close(sd);

	if (ret < 0) {
		oclog(ws, LOG_ERR, "error receiving sso finish reply");
		goto fail;
	}

	if (!rep->ok || (rep->token == NULL && rep->sso_token == NULL)) {
		oclog(ws, LOG_INFO, "the browser login was not accepted");
		if (rep->has_refused && rep->refused)
			failure = SSO_REFUSED;
		goto fail;
	}

	oclog(ws, LOG_HTTP_DEBUG, "the browser login completed");

	/*
	 * With camouflage enabled the browser must present the secret to
	 * reach the final page as well.
	 */
	if (WSRCONFIG(ws)->camouflage &&
	    WSRCONFIG(ws)->camouflage_secret != NULL) {
		secret_param = talloc_asprintf(
			ws, "?%s", WSRCONFIG(ws)->camouflage_secret);
		if (secret_param == NULL)
			goto fail;
		secret = secret_param;
	}

	if (rep->sso_token != NULL) {
		/*
		 * The client is driving a browser of its own and listens for
		 * the token on a local port; hand it over there. The value is
		 * encrypted to the key the client sent, so it is safe to put
		 * in a redirect.
		 */
		const char *host = ws->req.full_hostname[0] ?
					   ws->req.full_hostname :
					   ws->our_ip_str;
		char *final_url;
		char *escaped = NULL;
		char *escaped_final = NULL;

		final_url = talloc_asprintf(
			ws, "https://%s/+CSCOE+/saml_ac_login.html%s", host,
			secret);
		if (final_url == NULL)
			goto fail;

		escaped = escape_url(ws, rep->sso_token, strlen(rep->sso_token),
				     NULL);
		escaped_final =
			escape_url(ws, final_url, strlen(final_url), NULL);
		talloc_free(final_url);

		if (escaped != NULL && escaped_final != NULL)
			location = talloc_asprintf(
				ws, "http://localhost:%d/api/sso/%s?return=%s",
				SSO_EXTERNAL_BROWSER_PORT, escaped,
				escaped_final);
		talloc_free(escaped);
		talloc_free(escaped_final);
	} else {
		/* the embedded browser picks the token out of this cookie */
		token_cookie = talloc_asprintf(
			ws,
			"Set-Cookie: acSamlv2Token=%s; Path=/; Secure; HttpOnly\r\n",
			rep->token);
		if (token_cookie == NULL)
			goto fail;

		location = talloc_asprintf(ws, "/+CSCOE+/saml_ac_login.html%s",
					   secret);
	}

	if (location == NULL)
		goto fail;

	cstp_cork(ws);
	ret = cstp_printf(ws, "HTTP/1.%u 302 Found\r\n", http_ver);
	if (ret >= 0 && token_cookie != NULL)
		ret = cstp_printf(ws, "%s", token_cookie);
	if (ret >= 0)
		ret = cstp_printf(ws, "Location: %s\r\n", location);
	if (ret >= 0)
		ret = cstp_puts(ws, "Content-Length: 0\r\n\r\n");
	if (ret >= 0)
		ret = cstp_uncork(ws);

	talloc_free(location);
	talloc_free(token_cookie);
	sec_sso_finish_reply_msg__free_unpacked(rep, &pa);
	talloc_free(secret_param);
	return ret;

fail:
	talloc_free(location);
	talloc_free(token_cookie);
	if (rep != NULL)
		sec_sso_finish_reply_msg__free_unpacked(rep, &pa);
	talloc_free(secret_param);
	return failure;
}

#ifdef SUPPORT_OIDC_AUTH
/* The provider redirects the browser here with the code and the state. */
int get_oidc_callback_handler(worker_st *ws, unsigned int http_ver)
{
	char *code = oidc_query_param(ws, ws->req.url, "code");
	char *state = oidc_query_param(ws, ws->req.url, "state");
	int ret = -1;

	if (code == NULL || state == NULL)
		oclog(ws, LOG_INFO, "OIDC callback without code or state");
	else
		ret = sso_finish_handler(ws, http_ver, code, state);

	talloc_free(code);
	talloc_free(state);
	return ret;
}
#endif /* SUPPORT_OIDC_AUTH */

#ifdef SUPPORT_SAML_AUTH
/* Drop ASCII whitespace in place: a provider may wrap the base64. */
static void saml_strip_space(char *s)
{
	char *out = s;

	for (; *s != 0; s++) {
		if (*s != ' ' && *s != '\t' && *s != '\r' && *s != '\n')
			*out++ = *s;
	}
	*out = 0;
}

/*
 * The assertion consumer: the provider has the browser post the assertion
 * here, with the state as its RelayState. The assertion is passed on as it
 * came, less any line wrapping; sec-mod has ocserv-samld verify it. An
 * assertion ocserv-samld verified and refused scores like a wrong password.
 */
int post_saml_acs_handler(worker_st *ws, unsigned int http_ver)
{
	char *saml_response = NULL;
	char *state = NULL;
	int ret = -1;

	if (parse_reply(ws, ws->req.body, ws->req.body_length, "SAMLResponse",
			sizeof("SAMLResponse") - 1, NULL, 0,
			&saml_response) < 0 ||
	    parse_reply(ws, ws->req.body, ws->req.body_length, "RelayState",
			sizeof("RelayState") - 1, NULL, 0, &state) < 0 ||
	    saml_response[0] == 0 || state[0] == 0) {
		oclog(ws, LOG_INFO,
		      "SAML assertion without SAMLResponse or RelayState");
		goto cleanup;
	}

	saml_strip_space(saml_response);

	/* it must fit in one message to sec-mod */
	if (strlen(saml_response) > SAML_RESPONSE_MAX) {
		oclog(ws, LOG_INFO, "SAML assertion too large");
		goto cleanup;
	}

	ret = sso_finish_handler(ws, http_ver, saml_response, state);

cleanup:
	/*
	 * An assertion ocserv-samld verified and refused cost it the check,
	 * and is scored. Nothing else is: a RelayState naming no pending login
	 * is refused by sec-mod for an HMAC, and the Android browser replays
	 * the provider's post with a spent one after every login.
	 */
	if (ret == SSO_REFUSED)
		ws_add_score_to_ip(ws, WSRCONFIG(ws)->ban_points_wrong_password,
				   0, 0);
	talloc_free(saml_response);
	talloc_free(state);
	return ret;
}
#endif /* SUPPORT_SAML_AUTH */

#endif /* SUPPORT_SSO_BROWSER */
