/*
 * Copyright (C) 2014-2016 Red Hat, Inc.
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
#include <stdint.h>
#include <unistd.h>
#include "vpn.h"
#include <ctype.h>
#include <arpa/inet.h> /* inet_ntop */
#include "acct/radius.h"
#include "auth/common.h"

#include "log.h"

#ifdef HAVE_RADIUS

#include <radcli/radcli.h>

#include "sec-mod-acct.h"
#include "radius-async.h"
#include "common-config.h"

static void acct_radius_vhost_init(void **_vctx, void *pool, void *additional)
{
	radius_cfg_st *config = additional;
	struct radius_vhost_ctx *vctx;

	if (config == NULL)
		goto fail;

	vctx = talloc_zero(pool, struct radius_vhost_ctx);
	if (vctx == NULL)
		goto fail;

	/* Keep the accounting server list and NAS settings independent of authentication. */
	vctx->rh = radius_context_new(vctx, config->config,
				      config->nas_identifier);
	if (vctx->rh == NULL) {
		goto fail;
	}

	*_vctx = vctx;

	return;
fail:
	fprintf(stderr, "radius initialization error\n");
	exit(EXIT_FAILURE);
}

static void acct_radius_vhost_deinit(void *_vctx)
{
	struct radius_vhost_ctx *vctx = _vctx;

	if (vctx->rh != NULL)
		radcli_ctx_free(vctx->rh);
}

/* The built-in dictionary pairs each octet counter with its Gigawords
 * attribute. radcli emits both words even when the high word is zero. */
static void append_stats(radcli_ctx *rh, radcli_avp_list *send, stats_st *stats,
			 time_t uptime)
{
	if (uptime)
		radcli_avp_add_uint32_by_num(send, rh, PW_ACCT_SESSION_TIME, 0,
					     (uint32_t)MIN(uptime, UINT32_MAX));
	radcli_avp_add_gigawords64_by_num(rh, send, PW_ACCT_INPUT_OCTETS, 0,
					  stats->bytes_in);
	radcli_avp_add_gigawords64_by_num(rh, send, PW_ACCT_OUTPUT_OCTETS, 0,
					  stats->bytes_out);
}

/* All accounting events carry the same logical identity and endpoint
 * attributes, irrespective of the transport selected in radcli. */
static void append_acct_standard(struct radius_vhost_ctx *vctx,
				 radcli_avp_list *send,
				 const common_acct_info_st *ai)
{
	radcli_ctx *rh = vctx->rh;
	struct in_addr ip4;
	struct in6_addr ip6;
	radius_add_nas(vctx, send, ai->our_ip);
	radcli_avp_add_str_by_num(send, rh, PW_USER_NAME, 0, ai->username);
	radcli_avp_add_uint32_by_num(send, rh, PW_SERVICE_TYPE, 0, PW_FRAMED);
	radcli_avp_add_uint32_by_num(send, rh, PW_FRAMED_PROTOCOL, 0, PW_PPP);
	if (inet_pton(AF_INET, ai->ipv4, &ip4) == 1)
		radcli_avp_add_ip4_by_num(send, rh, PW_FRAMED_IP_ADDRESS, 0,
					  ip4);
	if (inet_pton(AF_INET6, ai->ipv6, &ip6) == 1)
		radcli_avp_add_ip6_by_num(send, rh, PW_FRAMED_IPV6_ADDRESS, 0,
					  &ip6, 0);
	radcli_avp_add_str_by_num(send, rh, PW_CALLING_STATION_ID, 0,
				  ai->remote_ip);
	radcli_avp_add_str_by_num(send, rh, PW_ACCT_SESSION_ID, 0, ai->safe_id);
	radcli_avp_add_uint32_by_num(send, rh, PW_ACCT_AUTHENTIC, 0, PW_RADIUS);
}

/* Keep the accounting hooks synchronous during the radcli2 migration. */
static int acct_send(struct radius_vhost_ctx *vctx,
		     const common_acct_info_st *info, stats_st *stats,
		     uint32_t status, unsigned int reason, bool shutdown)
{
	radcli_code reply_code;
	radcli_avp_list *send = radcli_avp_list_new();
	uint32_t cause;
	int ret = -1;

	if (send == NULL)
		goto cleanup;
	radcli_avp_add_uint32_by_num(send, vctx->rh, PW_ACCT_STATUS_TYPE, 0,
				     status);
	radcli_avp_add_uint32_by_num(send, vctx->rh, PW_ACCT_DELAY_TIME, 0, 0);
	append_acct_standard(vctx, send, info);
	if (status == PW_STATUS_START && info->user_agent[0])
		radcli_avp_add_str_by_num(send, vctx->rh, PW_CONNECT_INFO, 0,
					  info->user_agent);
	if (stats != NULL)
		append_stats(vctx->rh, send, stats, info->uptime);
	if (status == PW_STATUS_STOP) {
		switch (reason) {
		case REASON_USER_DISCONNECT:
			cause = PW_USER_REQUEST;
			break;
		case REASON_SERVER_DISCONNECT:
			cause = PW_ADMIN_RESET;
			break;
		case REASON_IDLE_TIMEOUT:
			cause = PW_ACCT_IDLE_TIMEOUT;
			break;
		case REASON_SESSION_TIMEOUT:
			cause = PW_ACCT_SESSION_TIMEOUT;
			break;
		case REASON_DPD_TIMEOUT:
			cause = PW_LOST_CARRIER;
			break;
		case REASON_ERROR:
			cause = PW_USER_ERROR;
			break;
		default:
			cause = PW_LOST_SERVICE;
			break;
		}
		radcli_avp_add_uint32_by_num(send, vctx->rh,
					     PW_ACCT_TERMINATE_CAUSE, 0, cause);
	}
	/* Never emit a partial accounting event after an attribute error. */
	if (radcli_avp_list_error(send))
		goto cleanup;
	/* A shutdown Stop goes to the first peer exactly once. Waiting for
	 * failover here would delay every other session's shutdown. */
	if (shutdown) {
		radcli_request *stop = radcli_request_new(
			vctx->rh, RADCLI_CODE_ACCOUNTING_REQUEST, send);
		if (stop == NULL)
			goto cleanup;
		ret = radcli_request_perform(stop, RADCLI_REQUEST_SENDONLY);
		radcli_request_free(stop);
	} else {
		/* Let radcli advance Acct-Delay-Time across server attempts.
		 * Only an Accounting-Response acknowledges the exchange. */
		ret = radcli_aaa(vctx->rh, RADCLI_CODE_ACCOUNTING_REQUEST, send,
				 &reply_code, NULL);
		if (ret == RADCLI_OK &&
		    reply_code != RADCLI_CODE_ACCOUNTING_RESPONSE)
			ret = RADCLI_ERROR;
	}
cleanup:
	radcli_avp_list_free(send);
	if (ret != RADCLI_OK)
		oc_syslog(LOG_ERR,
			  "radius-acct: accounting request failed (%d)", ret);
	return ret;
}

/* Interim updates carry cumulative counters for this session. */
static void radius_acct_session_stats(void *_vctx, unsigned int auth_method,
				      const common_acct_info_st *ai,
				      stats_st *stats)
{
	(void)acct_send(_vctx, ai, stats, PW_STATUS_ALIVE, 0, false);
}

/* Keep session admission dependent on an acknowledged Start. */
static int radius_acct_open_session(void *_vctx, unsigned int auth_method,
				    const common_acct_info_st *ai,
				    const void *sid, unsigned int sid_size)
{
	if (sid_size != SID_SIZE) {
		oc_syslog(LOG_DEBUG, "radius-auth: incorrect sid size");
		return -1;
	}
	return acct_send(_vctx, ai, NULL, PW_STATUS_START, 0, false);
}

/* Send the last snapshot before the caller releases the session. */
static void radius_acct_close_session(void *_vctx, unsigned int auth_method,
				      const common_acct_info_st *ai,
				      stats_st *stats,
				      unsigned int discon_reason,
				      bool server_shutdown)
{
	(void)acct_send(_vctx, ai, stats, PW_STATUS_STOP, discon_reason,
			server_shutdown);
}

const struct acct_mod_st radius_acct_funcs = {
	.type = ACCT_TYPE_RADIUS,
	.auth_types = ALL_AUTH_TYPES,
	.vhost_init = acct_radius_vhost_init,
	.vhost_deinit = acct_radius_vhost_deinit,
	.open_session = radius_acct_open_session,
	.close_session = radius_acct_close_session,
	.session_stats = radius_acct_session_stats
};

#endif
