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
		radius_async_deinit(vctx);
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

typedef struct radius_acct_vhost_st {
	struct radius_vhost_ctx *transport;
	struct list_head sessions;
	bool shutting_down;
} radius_acct_vhost_st;

typedef struct radius_acct_session_st {
	struct list_node node;
	radius_acct_vhost_st *vhost;
	struct ev_loop *loop;
	radius_request_st *request;
	common_acct_info_st info;
	void (*complete)(void *, int);
	void *data;
	unsigned int status;
	bool closing;
	/* Only a regular Stop needs a deadline that can move at shutdown. */
	ev_timer stop_timer;
} radius_acct_session_st;

/* A session owns its outstanding exchange. Use talloc's void-pointer
 * callback signature, including when its implementation is instrumented. */
static int acct_session_destroy(void *data)
{
	radius_acct_session_st *session = data;
	ev_timer_stop(session->loop, &session->stop_timer);
	radius_async_cancel(session->request);
	list_del(&session->node);
	return 0;
}

static void acct_complete(void *data, int result, radcli_code code,
			  radcli_avp_list *pairs)
{
	radius_acct_session_st *session = data;
	void (*complete)(void *, int) = session->complete;
	void *complete_data = session->data;
	int outcome = 0;

	session->request = NULL;
	session->complete = NULL;
	session->data = NULL;
	radcli_avp_list_free(pairs);
	/* Only an Accounting-Response acknowledges this request. */
	if ((result != RADCLI_OK) ||
	    (code != RADCLI_CODE_ACCOUNTING_RESPONSE)) {
		outcome = ERR_AUTH_UNAVAILABLE;
		oc_syslog(
			LOG_NOTICE,
			"radius-acct: type %u failed for session %s: status %d, code %d",
			session->status, session->info.safe_id, result, code);
	}
	if (session->closing) {
		talloc_free(session);
		return;
	}
	/* Completion may close and free this session. Do not touch it again. */
	if (complete != NULL)
		complete(complete_data, outcome);
}

static int acct_send(radius_acct_session_st *session,
		     const common_acct_info_st *info, stats_st *stats,
		     uint32_t status, unsigned int reason)
{
	struct radius_vhost_ctx *vctx = session->vhost->transport;
	radcli_avp_list *send = radcli_avp_list_new();
	uint32_t cause;
	int ret = ERR_AUTH_UNAVAILABLE;

	/* The final snapshot must survive the client entry and its reloadable
	 * configuration. radcli copies encoded attributes into the request. */
	session->info = *info;
	session->status = status;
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
	ret = radius_async_submit(vctx, session, session->loop,
				  RADCLI_CODE_ACCOUNTING_REQUEST,
				  status == PW_STATUS_STOP, send, acct_complete,
				  session, &session->request);
cleanup:
	radcli_avp_list_free(send);
	if (ret != ERR_AUTH_PENDING)
		oc_syslog(
			LOG_ERR,
			"radius-acct: cannot send type %u for session %s (no slot or transport error): %d",
			status, info->safe_id, ret);
	return ret;
}

static void acct_async_vhost_init(void **ctx, void *pool, void *additional)
{
	radius_acct_vhost_st *vhost = talloc_zero(pool, radius_acct_vhost_st);
	if (vhost == NULL)
		exit(EXIT_FAILURE);
	acct_radius_vhost_init((void **)&vhost->transport, vhost, additional);
	list_head_init(&vhost->sessions);
	*ctx = vhost;
}

static void acct_async_vhost_deinit(void *ctx)
{
	radius_acct_vhost_st *vhost = ctx;
	radius_acct_session_st *session;
	while ((session = list_top(&vhost->sessions, radius_acct_session_st,
				   node)))
		talloc_free(session);
	acct_radius_vhost_deinit(vhost->transport);
}

static int acct_async_open(void *ctx, struct ev_loop *loop,
			   const common_acct_info_st *info, const void *sid,
			   unsigned int sid_size, void (*complete)(void *, int),
			   void *data, void **out)
{
	radius_acct_vhost_st *vhost = ctx;
	radius_acct_session_st *session;
	int ret;
	/* Once shutdown begins, no new admission may consume final Stop slots. */
	if (vhost->shutting_down)
		return ERR_AUTH_UNAVAILABLE;
	if (sid_size != SID_SIZE || sid == NULL)
		return ERR_AUTH_UNAVAILABLE;
	session = talloc_zero(vhost, radius_acct_session_st);
	if (session == NULL)
		return ERR_AUTH_UNAVAILABLE;
	session->vhost = vhost;
	session->loop = loop;
	session->info = *info;
	list_add_tail(&vhost->sessions, &session->node);
	talloc_set_destructor((void *)session, acct_session_destroy);
	/* Keep Start pending on all transports until the server accepts it. */
	session->complete = complete;
	session->data = data;
	ret = acct_send(session, info, NULL, PW_STATUS_START, 0);

	if (ret != 0 && ret != ERR_AUTH_PENDING) {
		talloc_free(session);
		return ret;
	}
	*out = session;
	return ret;
}

static void acct_async_stats(void *ctx, const common_acct_info_st *info,
			     stats_st *stats)
{
	radius_acct_session_st *session = ctx;
	/* Shutdown and pending admission cannot start another Interim, even
	 * while the caller still owns its accounting session handle. */
	if (session == NULL || session->vhost->shutting_down ||
	    session->closing || session->complete != NULL)
		return;
	/* Do not queue periodic snapshots behind a slow response. The next
	 * report still contains cumulative counters for the same session. */
	if (session->request != NULL) {
		oc_syslog(LOG_DEBUG,
			  "radius-acct: skipping busy Interim for session %s",
			  info->safe_id);
		return;
	}
	acct_send(session, info, stats, PW_STATUS_ALIVE, 0);
}

/* Release the unanswered one-shot Stop and its Identifier. Its snapshot
 * belongs to this session even after the client DB entry is gone. */
static void stop_timeout(EV_P_ ev_timer *timer, int revents)
{
	radius_acct_session_st *session = timer->data;
	oc_syslog(LOG_NOTICE, "radius-acct: Stop timed out for session %s",
		  session->info.safe_id);
	talloc_free(session);
}

static void acct_async_close(void *ctx, const common_acct_info_st *info,
			     stats_st *stats, unsigned int reason,
			     bool shutdown)
{
	radius_acct_session_st *session = ctx;
	int ret;
	if (session == NULL)
		return;
	/* A final Stop supersedes the old exchange. In particular a cancelled
	 * Start can no longer call back into an entry that is being deleted. */
	session->complete = NULL;
	session->data = NULL;
	radius_async_cancel(session->request);
	session->request = NULL;
	session->closing = true;
	ret = acct_send(session, info, stats, PW_STATUS_STOP, reason);
	if (ret != ERR_AUTH_PENDING) {
		talloc_free(session);
	} else if (!session->vhost->shutting_down) {
		/* Enforce one configured response interval for a regular close.
		 * Shutdown may move this timer without replacing the wire request. */
		long seconds;

		/* Preserve the one-second minimum if the option is unavailable. */
		if (radcli_ctx_get_opt_int(session->vhost->transport->rh,
					   RADCLI_OPT_RADIUS_TIMEOUT,
					   &seconds) < 0 ||
		    seconds < 1)
			seconds = 1;
		ev_now_update(session->loop);
		ev_timer_init(&session->stop_timer, stop_timeout, seconds, 0.);
		session->stop_timer.data = session;
		ev_timer_start(session->loop, &session->stop_timer);
	}
}

static void acct_async_shutdown(void *ctx, ev_tstamp deadline)
{
	radius_acct_vhost_st *vhost = ctx;
	radius_acct_session_st *session, *next;
	/* The first shutdown sets the deadline for existing Stops and those
	 * created during client teardown. A second call cannot extend it. */
	if (vhost->shutting_down)
		return;
	vhost->shutting_down = true;
	vhost->transport->shutdown_deadline = deadline;
	list_for_each_safe_off(&vhost->sessions, session, next,
			       offsetof(radius_acct_session_st, node))
	{
		if (session->closing) {
			/* A previous close may still be waiting for a connection.
			 * Keep that attempt (and its Identifier) even if it already
			 * reached the peer. Only its local deadline changes. */
			ev_now_update(session->loop);
			ev_timer_stop(session->loop, &session->stop_timer);
			ev_timer_set(&session->stop_timer,
				     MAX(0., deadline - ev_now(session->loop)),
				     0.);
			ev_timer_start(session->loop, &session->stop_timer);
			continue;
		}
		/* Starts and Interims release their slots before DB teardown. */
		radius_async_cancel(session->request);
		session->request = NULL;
	}
}

/* Pending Starts/Interims were cancelled before final Stops were submitted.
 * Idle session handles do not keep the shutdown window open. */
static bool acct_async_shutdown_pending(void *ctx)
{
	radius_acct_vhost_st *vhost = ctx;
	return vhost->transport->inflight != 0;
}

const struct acct_mod_st radius_acct_funcs = {
	.type = ACCT_TYPE_RADIUS,
	.auth_types = ALL_AUTH_TYPES,
	.vhost_init = acct_async_vhost_init,
	.vhost_deinit = acct_async_vhost_deinit,
	.open_session_async = acct_async_open,
	.close_session_async = acct_async_close,
	.session_stats_async = acct_async_stats,
	.shutdown = acct_async_shutdown,
	.shutdown_pending = acct_async_shutdown_pending
};

#endif
