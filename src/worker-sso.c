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
#include <fcntl.h>
#include <sys/stat.h>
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
	if (external_browser && ws->req.strap_dh_pubkey[0] != 0) {
		req.strap_dh_pubkey = ws->req.strap_dh_pubkey;
		/*
		 * Only the client says what it runs on; the browser which
		 * later reaches the final page does not, iPadOS's least.
		 */
		req.has_handoff = 1;
		if (ws->req.is_ios)
			req.handoff = SSO_HANDOFF_IOS;
		else if (ws->req.is_mobile)
			req.handoff = SSO_HANDOFF_ANDROID;
		else
			req.handoff = SSO_HANDOFF_LISTENER;
	}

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
 * The query naming the camouflage secret, "?<secret>", or "" without
 * camouflage: the browser presents it on every page of the login. NULL when
 * it cannot be allocated.
 */
char *sso_secret_query(worker_st *ws)
{
	if (!WSRCONFIG(ws)->camouflage ||
	    WSRCONFIG(ws)->camouflage_secret == NULL)
		return talloc_strdup(ws, "");

	return talloc_asprintf(ws, "?%s", WSRCONFIG(ws)->camouflage_secret);
}

/*
 * The client's target for the hand-off cookie "<kind>.<token>": the iOS or
 * Android URL scheme, or the desktop client's local listener. NULL when the
 * cookie names no hand-off. The cookie only holds what escape_url()
 * produces, so the result needs no further escaping.
 */
static char *sso_handoff_target(worker_st *ws, const char *cookie)
{
	const char *host = ws->our_ip_str;
	const char *token = cookie + 2;
	char *secret;
	char *final_url;
	char *escaped_final;
	char *target;

	if (ws->req.full_hostname[0] != 0)
		host = ws->req.full_hostname;
	if ((cookie[0] < '0') || (cookie[0] > '2') || (cookie[1] != '.') ||
	    (token[0] == 0))
		return NULL;

	switch (cookie[0] - '0') {
	case SSO_HANDOFF_IOS:
		return talloc_asprintf(
			ws, "anyconnectsso://externalsso?token=%s", token);
	case SSO_HANDOFF_ANDROID:
		return talloc_asprintf(ws, "anyconnect://externalsso?token=%s",
				       token);
	}

	secret = sso_secret_query(ws);
	if (secret == NULL)
		return NULL;
	final_url = talloc_asprintf(
		ws, "https://%s/+CSCOE+/saml_ac_login.html%s", host, secret);
	talloc_free(secret);
	if (final_url == NULL)
		return NULL;
	escaped_final = escape_url(ws, final_url, strlen(final_url), NULL);
	talloc_free(final_url);
	if (escaped_final == NULL)
		return NULL;
	target = talloc_asprintf(ws, "http://localhost:%d/api/sso/%s?return=%s",
				 SSO_EXTERNAL_BROWSER_PORT, token,
				 escaped_final);
	talloc_free(escaped_final);
	return target;
}

/*
 * The operator's page (sso-final-page or sso-logout-page), read whole so that
 * the length sent is that of what is sent. NULL when it cannot be read, or is
 * too large.
 */
static char *sso_read_page(worker_st *ws, const char *path, size_t *len)
{
	struct stat st;
	char *page = NULL;
	ssize_t n;
	size_t got = 0;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd == -1)
		return NULL;

	if (fstat(fd, &st) == -1 || !S_ISREG(st.st_mode) ||
	    st.st_size > SSO_PAGE_MAX)
		goto fail;

	page = talloc_size(ws, (size_t)st.st_size + 1);
	if (page == NULL)
		goto fail;

	while (got < (size_t)st.st_size) {
		n = read(fd, page + got, (size_t)st.st_size - got);
		if (n == -1 && errno == EINTR)
			continue;
		if (n <= 0)
			goto fail;
		got += n;
	}

	close(fd);
	*len = got;
	return page;

fail:
	close(fd);
	talloc_free(page);
	return NULL;
}

/*
 * The page the browser lands on once the login is done: the operator's own
 * when configured and readable, the built-in one otherwise, as the client
 * waits for it. For an external browser it also hands the token to the
 * client after a second, by a Refresh header, as the desktop client may not
 * be listening yet (an ASA waits a second too). The hand-off cookie is
 * cleared here, so the way back from the listener finds the plain page.
 */
int get_sso_final_handler(worker_st *ws, unsigned int http_ver)
{
	static const char builtin[] =
		"<!DOCTYPE html><html><head>"
		"<meta charset=\"utf-8\"><title>Signed in</title></head>"
		"<body><p>You are signed in. You can close this window.</p>"
		"</body></html>";
	const char *path = WSRCONFIG(ws)->sso_final_page;
	char *target = NULL;
	char *handoff_page = NULL;
	char *custom = NULL;
	const char *page = builtin;
	size_t custom_len;
	size_t len = sizeof(builtin) - 1;
	int ret;

	oclog(ws, LOG_HTTP_DEBUG, "SSO: the final page was reached");

	if (ws->req.sso_handoff[0] != 0)
		target = sso_handoff_target(ws, ws->req.sso_handoff);
	if (target != NULL) {
		oclog(ws, LOG_INFO,
		      "SSO: handing the token to the external browser's client");
		handoff_page = talloc_asprintf(
			ws,
			"<!DOCTYPE html><html><head>"
			"<meta charset=\"utf-8\"><title>Signed in</title></head>"
			"<body><p>You are signed in. Returning to the VPN client.</p>"
			"<p><a href=\"%s\">Continue</a></p>"
			"</body></html>",
			target);
		if (handoff_page == NULL) {
			talloc_free(target);
			return -1;
		}
		page = handoff_page;
		len = strlen(handoff_page);
	}

	if (path != NULL) {
		custom = sso_read_page(ws, path, &custom_len);
		if (custom != NULL) {
			page = custom;
			len = custom_len;
		} else {
			oclog(ws, LOG_ERR,
			      "cannot read sso-final-page '%s'; serving the built-in page",
			      path);
		}
	}

	cstp_cork(ws);
	ret = cstp_printf(ws, "HTTP/1.%u 200 OK\r\n", http_ver);
	if (ret >= 0)
		ret = cstp_puts(ws,
				"Content-Type: text/html; charset=utf-8\r\n");
	if ((ret >= 0) && (target != NULL)) {
		ret = cstp_puts(ws, "Cache-Control: no-store\r\n");
		if (ret >= 0)
			ret = cstp_printf(ws, "Refresh: %u; url=%s\r\n",
					  SSO_HANDOFF_DELAY, target);
		if (ret >= 0)
			ret = cstp_puts(
				ws,
				"Set-Cookie: acSsoHandoff=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict\r\n");
	}
	if (ret >= 0)
		ret = cstp_printf(ws, "Content-Length: %u\r\n\r\n",
				  (unsigned int)len);
	if (ret >= 0)
		ret = cstp_send(ws, page, len);
	if (ret >= 0)
		ret = cstp_uncork(ws);

	talloc_free(custom);
	talloc_free(handoff_page);
	talloc_free(target);
	return ret;
}

/*
 * Where the provider signs the session named by logout_hint out, or NULL.
 * refused tells a hint the provider's daemon refused from a sign-out the
 * server could not ask for.
 */
static char *sso_provider_logout_url(worker_st *ws, const char *logout_hint,
				     bool *refused)
{
	SecSsoLogoutMsg req = SEC_SSO_LOGOUT_MSG__INIT;
	SecSsoLogoutReplyMsg *rep = NULL;
	char *url = NULL;
	int ret, sd;

	PROTOBUF_ALLOCATOR(pa, ws);

	*refused = false;
	req.vhost = ws->vhost->name;
	req.logout_hint = (char *)logout_hint;

	/* any instance: nothing of the login is kept by sec-mod */
	sd = connect_to_secmod(ws);
	if (sd == -1) {
		oclog(ws, LOG_ERR, "failed connecting to sec mod");
		return NULL;
	}

	ret = send_msg_to_secmod(
		ws, sd, CMD_SEC_SSO_LOGOUT, &req,
		(pack_size_func)sec_sso_logout_msg__get_packed_size,
		(pack_func)sec_sso_logout_msg__pack);
	if (ret >= 0)
		ret = recv_msg(ws, sd, CMD_SEC_SSO_LOGOUT_REPLY, (void *)&rep,
			       (unpack_func)sec_sso_logout_reply_msg__unpack,
			       WSRCONFIG(ws)->auth_timeout);
	close(sd);

	if (ret < 0) {
		oclog(ws, LOG_ERR, "error asking sec-mod for the sign-out");
		return NULL;
	}

	if (rep->ok && rep->url != NULL)
		url = talloc_strdup(ws, rep->url);
	*refused = rep->has_refused && rep->refused;
	sec_sso_logout_reply_msg__free_unpacked(rep, &pa);
	return url;
}

/*
 * The client opens sso-v2-logout in the browser when the user disconnects.
 * If the login left a sign-out hint, the browser signs out at the provider
 * first, which sends it back here; otherwise the provider's session outlives
 * the VPN's.
 */
static int sso_logout(worker_st *ws, unsigned int http_ver, bool from_provider)
{
	char *location = NULL;
	bool refused = false;
	bool used = false;
	int ret;

	oclog(ws, LOG_HTTP_DEBUG, "SSO: the browser signs out");

	/*
	 * A request from the provider -- its answer, or its own sign-out of
	 * a session it ended elsewhere -- only ends here: sending its browser
	 * back with a request of ours would be no answer to it.
	 */
	if ((ws->req.sso_logout[0] != 0) && !from_provider) {
		used = true;
		location = sso_provider_logout_url(ws, ws->req.sso_logout,
						   &refused);
		/*
		 * A hint the provider's daemon refuses is one this server
		 * never gave: scored like a wrong password, as each costs
		 * sec-mod a call. One it could not ask about is not.
		 */
		if (refused)
			ws_add_score_to_ip(
				ws, WSRCONFIG(ws)->ban_points_wrong_password, 0,
				0);
		else if (location != NULL)
			oclog(ws, LOG_INFO,
			      "SSO: signing out at the identity provider");
	}
	if (location == NULL) {
		char *secret = sso_secret_query(ws);

		if (secret != NULL)
			location = talloc_asprintf(
				ws, "/+CSCOE+/saml_ac_logout.html%s", secret);
		talloc_free(secret);
	}
	if (location == NULL)
		return -1;

	cstp_cork(ws);
	ret = cstp_printf(ws, "HTTP/1.%u 302 Found\r\n", http_ver);
	if (ret >= 0)
		ret = cstp_printf(ws, "Location: %s\r\n", location);
	/*
	 * Used once, so the provider's way back finds the sign-out page; only
	 * cleared when used, or any site could cancel the sign-out.
	 */
	if ((ret >= 0) && used)
		ret = cstp_puts(
			ws,
			"Set-Cookie: acSsoLogout=; Max-Age=0; Path=/+CSCOE+/saml/sp/logout; Secure; HttpOnly; SameSite=Strict\r\n");
	if (ret >= 0)
		ret = cstp_puts(ws, "Content-Length: 0\r\n\r\n");
	if (ret >= 0)
		ret = cstp_uncork(ws);

	talloc_free(location);
	return ret;
}

/* Whether the query of url carries the parameter name. */
static bool url_has_param(const char *url, const char *name)
{
	const char *p = strchr(url, '?');
	size_t len = strlen(name);

	while (p != NULL) {
		p++;
		if ((strncmp(p, name, len) == 0) && (p[len] == '='))
			return true;
		p = strpbrk(p, "&?");
	}
	return false;
}

int get_sso_logout_handler(worker_st *ws, unsigned int http_ver)
{
	bool from_provider = false;

	if (url_has_param(ws->req.url, "SAMLRequest") ||
	    url_has_param(ws->req.url, "SAMLResponse"))
		from_provider = true;
	return sso_logout(ws, http_ver, from_provider);
}

/* The provider's answer by the HTTP-POST binding. */
int post_sso_logout_handler(worker_st *ws, unsigned int http_ver)
{
	return sso_logout(ws, http_ver, true);
}

/* sso-v2-logout-final: the page the sign-out ends on */
int get_sso_logout_final_handler(worker_st *ws, unsigned int http_ver)
{
	static const char builtin[] =
		"<!DOCTYPE html><html><head>"
		"<meta charset=\"utf-8\"><title>Signed out</title></head>"
		"<body><p>You are signed out of the VPN. You can close this window.</p>"
		"</body></html>";
	const char *path = WSRCONFIG(ws)->sso_logout_page;
	const char *page = builtin;
	char *custom = NULL;
	size_t len = sizeof(builtin) - 1;
	int ret;

	oclog(ws, LOG_HTTP_DEBUG, "SSO: the sign-out page was reached");

	if (path != NULL) {
		custom = sso_read_page(ws, path, &len);
		if (custom != NULL) {
			page = custom;
		} else {
			oclog(ws, LOG_ERR,
			      "cannot read sso-logout-page '%s'; serving the built-in page",
			      path);
			len = sizeof(builtin) - 1;
		}
	}

	cstp_cork(ws);
	ret = cstp_printf(ws, "HTTP/1.%u 200 OK\r\n", http_ver);
	if (ret >= 0)
		ret = cstp_puts(ws,
				"Content-Type: text/html; charset=utf-8\r\n");
	if (ret >= 0)
		ret = cstp_printf(ws, "Content-Length: %u\r\n\r\n",
				  (unsigned int)len);
	if (ret >= 0)
		ret = cstp_send(ws, page, len);
	if (ret >= 0)
		ret = cstp_uncork(ws);

	talloc_free(custom);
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
	char *logout_cookie = NULL;
	char *escaped_token = NULL;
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

	/* the browser presents the camouflage secret on the final page too */
	secret_param = sso_secret_query(ws);
	if (secret_param == NULL)
		goto fail;
	secret = secret_param;

	if (rep->sso_token != NULL) {
		/*
		 * The client is driving a browser of its own and takes the
		 * token from it, on the final page (get_sso_final_handler()). The
		 * value is encrypted to the key the client sent, so it is safe
		 * to put in a cookie.
		 */
		unsigned int handoff = SSO_HANDOFF_LISTENER;

		if (rep->has_handoff)
			handoff = rep->handoff;
		escaped_token = escape_url(ws, rep->sso_token,
					   strlen(rep->sso_token), NULL);
		if ((escaped_token == NULL) ||
		    (handoff > SSO_HANDOFF_ANDROID) ||
		    ((strlen(escaped_token) + 2) >= SSO_HANDOFF_COOKIE_SIZE))
			goto fail;
		token_cookie = talloc_asprintf(
			ws,
			"Set-Cookie: acSsoHandoff=%u.%s; Max-Age=%u; Path=/; Secure; HttpOnly; SameSite=Strict\r\n",
			handoff, escaped_token, SSO_HANDOFF_COOKIE_TIMEOUT);
	} else {
		/* the embedded browser picks the token out of this cookie */
		token_cookie = talloc_asprintf(
			ws,
			"Set-Cookie: acSamlv2Token=%s; Path=/; Secure; HttpOnly\r\n",
			rep->token);
	}
	if (token_cookie == NULL)
		goto fail;

	location = talloc_asprintf(ws, "/+CSCOE+/saml_ac_login.html%s", secret);
	if (location == NULL)
		goto fail;

	/*
	 * The browser keeps what signs its session out at the provider, for
	 * the sign-out the client opens in it when the user disconnects; it
	 * is sent there and nowhere else, and never at another site's behest,
	 * as it would sign the user out of the provider.
	 */
	if (rep->logout_hint != NULL && sso_logout_hint_ok(rep->logout_hint)) {
		logout_cookie = talloc_asprintf(
			ws,
			"Set-Cookie: acSsoLogout=%s; Max-Age=%u; Path=/+CSCOE+/saml/sp/logout; Secure; HttpOnly; SameSite=Strict\r\n",
			rep->logout_hint, SSO_LOGOUT_COOKIE_TIMEOUT);
		if (logout_cookie == NULL)
			goto fail;
	}

	cstp_cork(ws);
	if (rep->sso_token != NULL) {
		/*
		 * A refresh rather than a redirect: the navigation then
		 * starts from this origin, and the cookie goes with it.
		 */
		ret = cstp_printf(ws, "HTTP/1.%u 200 OK\r\n", http_ver);
		if (ret >= 0)
			ret = cstp_printf(ws, "Refresh: 0; url=%s\r\n",
					  location);
	} else {
		ret = cstp_printf(ws, "HTTP/1.%u 302 Found\r\n", http_ver);
		if (ret >= 0)
			ret = cstp_printf(ws, "Location: %s\r\n", location);
	}
	if (ret >= 0 && token_cookie != NULL)
		ret = cstp_printf(ws, "%s", token_cookie);
	if (ret >= 0 && logout_cookie != NULL)
		ret = cstp_printf(ws, "%s", logout_cookie);
	if (ret >= 0)
		ret = cstp_puts(ws, "Content-Length: 0\r\n\r\n");
	if (ret >= 0)
		ret = cstp_uncork(ws);

	talloc_free(escaped_token);
	talloc_free(location);
	talloc_free(token_cookie);
	talloc_free(logout_cookie);
	sec_sso_finish_reply_msg__free_unpacked(rep, &pa);
	talloc_free(secret_param);
	return ret;

fail:
	talloc_free(escaped_token);
	talloc_free(location);
	talloc_free(token_cookie);
	talloc_free(logout_cookie);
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
