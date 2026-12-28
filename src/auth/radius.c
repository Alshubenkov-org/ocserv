/*
 * Copyright (C) 2014-2016 Red Hat, Inc.
 * Copyright (C) 2016-2018 Nikos Mavrogiannopoulos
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

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "vpn.h"
#include <ctype.h>
#include <arpa/inet.h> /* inet_ntop */
#include "radius.h"
#include "auth/common.h"
#include "str.h"
#include "ccan/hash/hash.h"

#ifdef HAVE_RADIUS

#include "common-config.h"

#include <radcli/radcli.h>

#define MAX_CHALLENGES 16

static void radius_vhost_init(void **_vctx, void *pool, void *additional)
{
	radius_cfg_st *config = additional;
	struct radius_vhost_ctx *vctx;

	if (config == NULL)
		goto fail;

	vctx = talloc_zero(pool, struct radius_vhost_ctx);
	if (vctx == NULL)
		goto fail;

	/* The built-in dictionary supplies User-Password hiding even when
	 * the site dictionary omits the encryption flag. */
	vctx->rh = radius_context_new(vctx, config->config,
				      config->nas_identifier);
	if (vctx->rh == NULL)
		goto fail;

	if (config->group_separator) {
		strlcpy(vctx->group_separator, config->group_separator,
			sizeof(vctx->group_separator));
	} else {
		strlcpy(vctx->group_separator, ";",
			sizeof(vctx->group_separator));
	}

	*_vctx = vctx;

	return;
fail:
	fprintf(stderr, "radius initialization error\n");
	exit(EXIT_FAILURE);
}

static void radius_vhost_deinit(void *_vctx)
{
	struct radius_vhost_ctx *vctx = _vctx;

	if (vctx->rh != NULL)
		radius_async_deinit(vctx);
}

static int radius_auth_init(void **ctx, void *pool, void *_vctx,
			    const common_auth_init_st *info)
{
	struct radius_st *pctx;
	struct radius_vhost_ctx *vctx = _vctx;

	if (info->username == NULL || info->username[0] == 0) {
		oc_syslog(LOG_NOTICE, "radius-auth: no username present");
		return ERR_AUTH_FAIL;
	}

	pctx = talloc_zero(pool, struct radius_st);
	if (pctx == NULL)
		return ERR_AUTH_FAIL;

	if (info->ip)
		strlcpy(pctx->remote_ip, info->ip, sizeof(pctx->remote_ip));
	if (info->our_ip)
		strlcpy(pctx->our_ip, info->our_ip, sizeof(pctx->our_ip));

	pctx->pass_msg[0] = 0;
	pctx->vctx = vctx;
	pctx->passwd_counter = 0;

	/* Keep the local identity intact across challenge rounds. */
	strlcpy(pctx->username, info->username, sizeof(pctx->username));
	pctx->id = info->id;

	if (info->user_agent)
		strlcpy(pctx->user_agent, info->user_agent,
			sizeof(pctx->user_agent));

	if (info->sid)
		strlcpy(pctx->sid, info->sid, sizeof(pctx->sid));

	*ctx = pctx;

	return ERR_AUTH_CONTINUE;
}

static int radius_auth_group(void *ctx, const char *suggested, char *groupname,
			     int groupname_size)
{
	struct radius_st *pctx = ctx;
	const struct radius_attrs_st *accepted = pctx->accepted;
	unsigned int i;

	groupname[0] = 0;

	/* Before an Access-Accept there is no group membership to verify. */
	if (accepted == NULL)
		return (suggested == NULL) ? 0 : -1;

	if (suggested != NULL) {
		for (i = 0; i < accepted->groupnames_size; i++) {
			if (strcmp(suggested, accepted->groupnames[i]) == 0) {
				strlcpy(groupname, accepted->groupnames[i],
					groupname_size);
				return 0;
			}
		}

		oc_syslog(
			LOG_NOTICE,
			"radius-auth: user '%s' requested group '%s' but is not a member",
			pctx->username, suggested);
		return -1;
	}

	if ((accepted->groupnames_size > 0) && (groupname[0] == 0)) {
		strlcpy(groupname, accepted->groupnames[0], groupname_size);
	}

	return 0;
}

static int radius_auth_user(void *ctx, char *username, int username_size)
{
	/* do not update username */
	return -1;
}

static void append_route(struct radius_attrs_st *pctx, const char *route,
			 unsigned int len)
{
	unsigned int i;
	const char *p;

	/* accept route/mask */
	p = strchr(route, '/');
	if (p == 0)
		return;

	p = strchr(p, ' ');
	if (p != NULL) {
		len = p - route;
	}

	if (pctx->routes_size == 0) {
		pctx->routes = talloc_size(pctx, sizeof(char *));
	} else {
		pctx->routes = talloc_realloc_size(pctx, pctx->routes,
						   (pctx->routes_size + 1) *
							   sizeof(char *));
	}

	if (pctx->routes != NULL) {
		i = pctx->routes_size;
		pctx->routes[i] = talloc_strndup(pctx, route, len);
		if (pctx->routes[i] != NULL)
			pctx->routes_size++;
	}
}

/* Keep Class values provisional. A later Service-Type can still reject
 * the entire reply, so defer all group diagnostics until validation. */
static void parse_groupnames(struct radius_attrs_st *cfg, const char *full,
			     const char *sep, bool *truncated)
{
	char *groups;

	/* All Class attributes share one limit, including plain group names. */
	if (cfg->groupnames_size >= MAX_GROUPS) {
		*truncated = true;
		return;
	}

	/* Only the OU= form uses the configured group separator. */
	if (strncmp(full, "OU=", 3) != 0) {
		groups = talloc_strdup(cfg, full);
		if (groups != NULL)
			cfg->groupnames[cfg->groupnames_size++] = groups;
		return;
	}

	/* The split names borrow storage owned by the provisional settings. */
	groups = talloc_strdup(cfg, full + 3);
	while (groups != NULL) {
		if (cfg->groupnames_size >= MAX_GROUPS) {
			*truncated = true;
			break;
		}
		cfg->groupnames[cfg->groupnames_size++] = strsep(&groups, sep);
	}
}

/* Apply only well-typed values so a malformed duplicate never erases
 * a timer or rate limit already decoded from this reply. */
static void radius_integer(const radcli_avp *avp, uint32_t *output)
{
	uint32_t value;

	if ((radcli_attr_def_type(radcli_avp_def(avp)) ==
	     RADCLI_TYPE_INTEGER) &&
	    (radcli_avp_get_uint32(avp, &value) == 0))
		*output = value;
}

/* Reserved Framed-IP-Address values request NAS-side assignment. The
 * same bit patterns are valid for other attributes, including masks. */
static void radius_ip4(const radcli_avp *avp, char output[MAX_IP_STR],
		       bool framed)
{
	uint32_t value;

	if ((radcli_attr_def_type(radcli_avp_def(avp)) != RADCLI_TYPE_IPADDR) ||
	    (radcli_avp_get_uint32(avp, &value) < 0))
		return;
	if (framed && ((value == UINT32_MAX) || (value == (UINT32_MAX - 1))))
		return;
	value = htonl(value);
	inet_ntop(AF_INET, &value, output, MAX_IP_STR);
}

/* Resolve definitions once in the dictionary that decoded the reply.
 * Process attributes in wire order, keeping repeated routes and groups
 * and the last usable value for each scalar. */
static int apply_accept_attrs(struct radius_st *pctx,
			      const radcli_avp_list *attrs)
{
	radcli_ctx *rh = pctx->vctx->rh;
	const radcli_attr_def *service =
		radcli_dict_lookup_num(rh, PW_SERVICE_TYPE, 0);
	const radcli_attr_def *class_attr =
		radcli_dict_lookup_num(rh, PW_CLASS, 0);
	const radcli_attr_def *ip4 =
		radcli_dict_lookup_num(rh, PW_FRAMED_IP_ADDRESS, 0);
	const radcli_attr_def *ip4_mask =
		radcli_dict_lookup_num(rh, PW_FRAMED_IP_NETMASK, 0);
	const radcli_attr_def *dns1 = radcli_dict_lookup_num(rh, 28, 311);
	const radcli_attr_def *dns2 = radcli_dict_lookup_num(rh, 29, 311);
	const radcli_attr_def *ip6_addr =
		radcli_dict_lookup_num(rh, PW_FRAMED_IPV6_ADDRESS, 0);
	const radcli_attr_def *delegated =
		radcli_dict_lookup_num(rh, PW_DELEGATED_IPV6_PREFIX, 0);
	const radcli_attr_def *ip6_prefix =
		radcli_dict_lookup_num(rh, PW_FRAMED_IPV6_PREFIX, 0);
	const radcli_attr_def *dns6 =
		radcli_dict_lookup_num(rh, PW_DNS_SERVER_IPV6_ADDRESS, 0);
	const radcli_attr_def *route4 =
		radcli_dict_lookup_num(rh, PW_FRAMED_ROUTE, 0);
	const radcli_attr_def *route6 =
		radcli_dict_lookup_num(rh, PW_FRAMED_IPV6_ROUTE, 0);
	const radcli_attr_def *interim =
		radcli_dict_lookup_num(rh, PW_ACCT_INTERIM_INTERVAL, 0);
	const radcli_attr_def *timeout =
		radcli_dict_lookup_num(rh, PW_SESSION_TIMEOUT, 0);
	const radcli_attr_def *rx = radcli_dict_lookup_num(rh, 1, 10055);
	const radcli_attr_def *tx = radcli_dict_lookup_num(rh, 2, 10055);
	radcli_avp_iter it = radcli_avp_list_iter(attrs);
	const radcli_avp *avp;
	const char *text;
	unsigned int prefix;
	uint32_t value;
	struct in6_addr ip6;
	char address[MAX_IP_STR], route[MAX_IP_STR + 8];
	bool groups_truncated = false;
	struct radius_attrs_st *cfg = talloc_zero(pctx, struct radius_attrs_st);

	/* Groups and routes belong to the provisional settings until every
	 * Service-Type in the reply has been checked. */
	if (cfg == NULL) {
		oc_syslog(LOG_ERR,
			  "radius-auth: cannot allocate session settings");
		return ERR_AUTH_FAIL;
	}
	while ((avp = radcli_avp_iter_next(&it)) != NULL) {
		const radcli_attr_def *def = radcli_avp_def(avp);
		if (def == NULL)
			continue;
		if (def == service) {
			/* A conflicting service invalidates even earlier attributes. */
			if ((radcli_avp_get_uint32(avp, &value) == 0) &&
			    (value != PW_FRAMED)) {
				oc_syslog(
					LOG_NOTICE,
					"radius-auth: unsupported Service-Type %u for user '%s'",
					value, pctx->username);
				talloc_free(cfg);
				return ERR_AUTH_CONTINUE;
			}
		} else if (def == class_attr) {
			/* Each Class can name one group or a list of groups. */
			text = radcli_avp_get_cstr(avp);
			if (text != NULL)
				parse_groupnames(cfg, text,
						 pctx->vctx->group_separator,
						 &groups_truncated);
		} else if (def == ip4) {
			/* Only the host address has special assignment sentinels. */
			radius_ip4(avp, cfg->ipv4, true);
		} else if (def == ip4_mask) {
			radius_ip4(avp, cfg->ipv4_mask, false);
		} else if (def == dns1) {
			radius_ip4(avp, cfg->ipv4_dns1, false);
		} else if (def == dns2) {
			radius_ip4(avp, cfg->ipv4_dns2, false);
		} else if (def == ip6_addr) {
			/* A host address supplies the legacy /64 network default. */
			if ((radcli_avp_get_ip6(avp, &ip6, &prefix) == 0) &&
			    inet_ntop(AF_INET6, &ip6, cfg->ipv6,
				      sizeof(cfg->ipv6))) {
				strlcpy(cfg->ipv6_net, cfg->ipv6,
					sizeof(cfg->ipv6_net));
				cfg->ipv6_subnet_prefix = 64;
			}
		} else if (def == delegated) {
			/* radcli validates and expands the wire-encoded prefix. */
			if ((radcli_avp_get_ip6(avp, &ip6, &prefix) == 0) &&
			    inet_ntop(AF_INET6, &ip6, cfg->ipv6,
				      sizeof(cfg->ipv6)))
				cfg->ipv6_subnet_prefix = prefix;
		} else if (def == ip6_prefix) {
			/* Framed prefixes become routes, not delegated addresses. */
			if ((radcli_avp_get_ip6(avp, &ip6, &prefix) == 0) &&
			    inet_ntop(AF_INET6, &ip6, address,
				      sizeof(address))) {
				snprintf(route, sizeof(route), "%s/%u", address,
					 prefix);
				append_route(cfg, route, strlen(route));
			}
		} else if (def == dns6) {
			/* Keep two resolvers and report every additional address. */
			if (radcli_avp_get_ip6(avp, &ip6, &prefix) < 0)
				continue;
			if (!cfg->ipv6_dns1[0])
				inet_ntop(AF_INET6, &ip6, cfg->ipv6_dns1,
					  MAX_IP_STR);
			else if (!cfg->ipv6_dns2[0])
				inet_ntop(AF_INET6, &ip6, cfg->ipv6_dns2,
					  MAX_IP_STR);
			else if (inet_ntop(AF_INET6, &ip6, address,
					   sizeof(address)))
				oc_syslog(
					LOG_NOTICE,
					"radius-auth: cannot handle more than 2 DNS servers, ignoring additional DNS server from RADIUS: %s",
					address);
		} else if ((def == route4) || (def == route6)) {
			/* Text routes use the shared CIDR validation and ownership. */
			text = radcli_avp_get_cstr(avp);
			if (text)
				append_route(cfg, text, strlen(text));
		} else if (def == interim) {
			/* Timers and bandwidth limits use the last valid integer. */
			radius_integer(avp, &cfg->interim_interval_secs);
		} else if (def == timeout) {
			radius_integer(avp, &cfg->session_timeout_secs);
		} else if (def == rx) {
			radius_integer(avp, &cfg->rx_per_sec);
		} else if (def == tx) {
			radius_integer(avp, &cfg->tx_per_sec);
		}
	}

	/* Publish and report only groups from a fully validated reply.
	 * Report the shared limit once, without printing discarded names. */
	pctx->accepted = cfg;
	if (groups_truncated)
		oc_syslog(LOG_WARNING,
			  "radius-auth: ignoring groups beyond the limit of %d",
			  MAX_GROUPS);
	for (unsigned int i = 0; i < cfg->groupnames_size; i++)
		oc_syslog(LOG_DEBUG, "radius-auth: found group %s",
			  cfg->groupnames[i]);
	return 0;
}

/* Keep the transport outcome separate from the native RADIUS reply code.
 * Log failures before the retry decision, without copying reply text to
 * the log. A successful Access-Accept needs no prompt lookup. */
static int radius_auth_result(struct radius_st *pctx, int status,
			      radcli_code code, const radcli_avp_list *attrs)
{
	radcli_ctx *rh = pctx->vctx->rh;

	pctx->pass_msg[0] = 0;
	if (status != RADCLI_OK) {
		/* No reply code or attributes are valid on transport failure. */
		const char *reason = "error";
		if (status == RADCLI_TIMEOUT)
			reason = "timeout";
		oc_syslog(LOG_NOTICE,
			  "radius-auth: no reply for user '%s' (%s)",
			  pctx->username, reason);
		return ERR_AUTH_UNAVAILABLE;
	} else if (code == RADCLI_CODE_ACCESS_ACCEPT) {
		/* An unsupported service follows the normal rejection policy. */
		int ret = apply_accept_attrs(pctx, attrs);
		if (ret != ERR_AUTH_CONTINUE)
			return ret;
	} else if (code == RADCLI_CODE_ACCESS_REJECT) {
		oc_syslog(LOG_NOTICE,
			  "radius-auth: Access-Reject for user '%s'",
			  pctx->username);
	} else if (code != RADCLI_CODE_ACCESS_CHALLENGE) {
		oc_syslog(LOG_NOTICE,
			  "radius-auth: unexpected reply %d for user '%s'",
			  code, pctx->username);
		return ERR_AUTH_UNAVAILABLE;
	}

	/* Only prompts and unsuccessful replies can reach the client here.
	 * The helper returns the full length even when the buffer is short. */
	if ((status == RADCLI_OK) && (attrs != NULL)) {
		int len = radcli_avp_concat_str_by_num(
			pctx->pass_msg, sizeof(pctx->pass_msg), attrs, rh,
			PW_REPLY_MESSAGE, 0, "\n");
		if (len >= (int)sizeof(pctx->pass_msg))
			oc_syslog(
				LOG_WARNING,
				"radius-auth: Reply-Message truncated for user '%s'",
				pctx->username);
	}
	if ((status == RADCLI_OK) && (code == RADCLI_CODE_ACCESS_CHALLENGE)) {
		const void *state;
		size_t size;
		/* State is opaque, may contain NULs, and must outlive this reply. */
		if (radcli_avp_get_bytes_by_num(attrs, rh, PW_STATE, 0, &state,
						&size) == 0 &&
		    size > 0) {
			pctx->state = talloc_memdup(pctx, state, size);
			pctx->state_len = pctx->state ? size : 0;
			pctx->id++;
		}
		if (!pctx->pass_msg[0] || !pctx->state ||
		    pctx->passwd_counter >= MAX_CHALLENGES) {
			/* The next round requires both a prompt and opaque State. */
			oc_syslog(
				LOG_NOTICE,
				"radius-auth: invalid or excessive challenge for user '%s'",
				pctx->username);
			strlcpy(pctx->pass_msg, pass_msg_failed,
				sizeof(pctx->pass_msg));
			return ERR_AUTH_FAIL;
		}
		return ERR_AUTH_CONTINUE;
	}

	/* Allow a bounded retry only for the initial password. */
	if (pctx->pass_msg[0] == 0)
		strlcpy(pctx->pass_msg, pass_msg_failed,
			sizeof(pctx->pass_msg));
	if ((pctx->retries++ < (MAX_PASSWORD_TRIES - 1)) &&
	    (pctx->passwd_counter == 0))
		return ERR_AUTH_CONTINUE;
	return ERR_AUTH_FAIL;
}

/* The transport hands over a detached reply list. Finish parsing before
 * calling sec-mod, since completing the operation can destroy pctx. */
static void radius_auth_complete(void *data, int status, radcli_code code,
				 radcli_avp_list *pairs)
{
	struct radius_st *pctx = data;
	const auth_async_st *operation = pctx->operation;
	int result;

	pctx->request = NULL;
	pctx->operation = NULL;
	result = radius_auth_result(pctx, status, code, pairs);
	radcli_avp_list_free(pairs);
	operation->complete(operation->data, result);
}

static void radius_auth_cancel(void *ctx)
{
	struct radius_st *pctx = ctx;

	radius_async_cancel(pctx->request);
	pctx->request = NULL;
	pctx->operation = NULL;
}

/* Build one Access-Request. Attribute errors remain sticky in radcli, so
 * a missing dictionary attribute or allocation failure cannot send a
 * partially constructed credential packet. State is consumed only on submit. */
static int radius_auth_pass_async(void *ctx, const char *pass,
				  unsigned int pass_len,
				  const auth_async_st *operation)
{
	struct radius_st *pctx = ctx;
	radcli_ctx *rh = pctx->vctx->rh;
	radcli_avp_list *send = radcli_avp_list_new();
	int ret = ERR_AUTH_UNAVAILABLE;
	if (send == NULL) {
		/* No request exists to deliver a later completion error. */
		oc_syslog(LOG_ERR,
			  "radius-auth: cannot allocate Access-Request");
		return ret;
	}
	/* Let radcli apply default_realm to each outgoing User-Name. */
	radcli_avp_add_username(send, rh, pctx->username, NULL);
	radcli_avp_add_bytes_by_num(send, rh, PW_USER_PASSWORD, 0, pass,
				    pass_len);
	radius_add_nas(pctx->vctx, send, pctx->our_ip);
	radcli_avp_add_str_by_num(send, rh, PW_CALLING_STATION_ID, 0,
				  pctx->remote_ip);
	/* Authentication and accounting share one logical session identifier. */
	if (pctx->sid[0])
		radcli_avp_add_str_by_num(send, rh, PW_ACCT_SESSION_ID, 0,
					  pctx->sid);
	if (pctx->user_agent[0])
		radcli_avp_add_str_by_num(send, rh, PW_CONNECT_INFO, 0,
					  pctx->user_agent);
	radcli_avp_add_uint32_by_num(send, rh, PW_SERVICE_TYPE, 0,
				     PW_AUTHENTICATE_ONLY);
	radcli_avp_add_uint32_by_num(send, rh, PW_NAS_PORT_TYPE, 0, PW_ASYNC);
	if (pctx->state)
		radcli_avp_add_bytes_by_num(send, rh, PW_STATE, 0, pctx->state,
					    pctx->state_len);
	if (radcli_avp_list_error(send)) {
		/* Refuse incomplete credentials before handing them to radcli. */
		oc_syslog(
			LOG_ERR,
			"radius-auth: cannot build Access-Request for user '%s'",
			pctx->username);
		goto cleanup;
	}
	/* All transports return pending; only completion may advance auth. */
	pctx->pass_msg[0] = 0;
	pctx->operation = operation;
	ret = radius_async_submit(pctx->vctx, pctx, operation->loop,
				  RADCLI_CODE_ACCESS_REQUEST, false, send,
				  radius_auth_complete, pctx, &pctx->request);
	if (ret != ERR_AUTH_PENDING) {
		/* Submission failed synchronously, so no callback will log it. */
		oc_syslog(
			LOG_NOTICE,
			"radius-auth: cannot submit Access-Request for user '%s'",
			pctx->username);
		pctx->operation = NULL;
	} else {
		talloc_free(pctx->state);
		pctx->state = NULL;
		pctx->state_len = 0;
	}
cleanup:
	radcli_avp_list_free(send);
	return ret;
}

static int radius_auth_msg(void *ctx, void *pool, passwd_msg_st *pst)
{
	struct radius_st *pctx = ctx;
	size_t prompt_hash = 0;

	if (pctx->pass_msg[0] != 0)
		pst->msg_str = talloc_strdup(pool, pctx->pass_msg);

	if (pctx->state != NULL) {
		/* differentiate password prompts, if the hash of the prompt
		 * is different.
		 */
		prompt_hash =
			hash_any(pctx->pass_msg, strlen(pctx->pass_msg), 0);
		if (pctx->prev_prompt_hash != prompt_hash)
			pctx->passwd_counter++;
		pctx->prev_prompt_hash = prompt_hash;
		pst->counter = pctx->passwd_counter;
	}

	/* use default prompt */
	return 0;
}

static void radius_auth_deinit(void *ctx)
{
	struct radius_st *pctx = ctx;

	radius_auth_cancel(ctx);

	talloc_free(pctx);
}

const struct auth_mod_st radius_auth_funcs = {
	.type = AUTH_TYPE_RADIUS | AUTH_TYPE_USERNAME_PASS,
	.allows_retries = 1,
	.vhost_init = radius_vhost_init,
	.vhost_deinit = radius_vhost_deinit,
	.auth_init = radius_auth_init,
	.auth_deinit = radius_auth_deinit,
	.auth_msg = radius_auth_msg,
	.auth_pass_async = radius_auth_pass_async,
	.auth_cancel = radius_auth_cancel,
	.auth_user = radius_auth_user,
	.auth_group = radius_auth_group,
	.group_list = NULL
};

#endif
