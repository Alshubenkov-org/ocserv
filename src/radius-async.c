/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "log.h"
#include "radius-async.h"
#include <arpa/inet.h>
#include <unistd.h>

#ifdef HAVE_RADIUS

struct radius_request_st {
	struct list_node node;
	struct radius_vhost_ctx *vctx;
	radcli_request *request;
	radius_complete_st complete;
	void *data;
};

static int radius_watch(struct radius_vhost_ctx *vctx);

/* Load site extensions over the built-in dictionary. A conflict must
 * fail initialization rather than drop the standard attribute metadata. */
radcli_ctx *radius_context_new(struct radius_vhost_ctx *vctx,
			       const char *config, const char *identifier)
{
	radcli_ctx *ctx = radcli_ctx_read_config(config, 0);

	if (ctx == NULL)
		return NULL;

	/* Keep radcli's identifier intact. When only ocserv provides one,
	 * retain its historical length limit and let the context own a copy. */
	if (identifier != NULL && identifier[0] != 0 &&
	    radcli_ctx_get_opt_str(ctx, RADCLI_OPT_NAS_IDENTIFIER) == NULL) {
		char name[64];

		strlcpy(name, identifier, sizeof(name));
		if (radcli_ctx_set_opt_str(ctx, RADCLI_OPT_NAS_IDENTIFIER,
					   name) < 0) {
			radcli_ctx_free(ctx);
			return NULL;
		}
	}

	/* A proxy session may have no local address. Cache the hostname
	 * once so even a shutdown Stop can identify an unconfigured NAS
	 * without consulting DNS or the route to the RADIUS server. */
	if ((radcli_ctx_get_opt_str(ctx, RADCLI_OPT_NAS_IP) == NULL) &&
	    (radcli_ctx_get_opt_str(ctx, RADCLI_OPT_NAS_IDENTIFIER) == NULL)) {
		/* Reject a truncated name. Direct sessions can still use their
		 * local address if the host has no usable name. */
		if ((gethostname(vctx->nas_hostname,
				 sizeof(vctx->nas_hostname)) != 0) ||
		    (memchr(vctx->nas_hostname, 0,
			    sizeof(vctx->nas_hostname)) == NULL) ||
		    (vctx->nas_hostname[0] == 0)) {
			vctx->nas_hostname[0] = 0;
			oc_syslog(LOG_WARNING,
				  "radius: no hostname for NAS-Identifier, "
				  "configure nas-ip or nas-identifier");
		}
	}
	return ctx;
}

/* radcli applies its defaults only when the request has no NAS attributes. */
void radius_add_nas(struct radius_vhost_ctx *vctx, radcli_avp_list *attrs,
		    const char *address)
{
	radcli_ctx *ctx = vctx->rh;
	const char *identifier;
	struct in_addr ip4;
	struct in6_addr ip6;

	/* Leave an explicit nas-ip and any accompanying identifier to radcli. */
	if (radcli_ctx_get_opt_str(ctx, RADCLI_OPT_NAS_IP) != NULL)
		return;

	/* Preserve the local VPN endpoint for direct connections. IPv6
	 * uses a complete address, hence the zero prefix argument. */
	identifier = radcli_ctx_get_opt_str(ctx, RADCLI_OPT_NAS_IDENTIFIER);
	if ((address != NULL) && (inet_pton(AF_INET, address, &ip4) == 1))
		radcli_avp_add_ip4_by_num(attrs, ctx, PW_NAS_IP_ADDRESS, 0,
					  ip4);
	else if ((address != NULL) && (inet_pton(AF_INET6, address, &ip6) == 1))
		radcli_avp_add_ip6_by_num(attrs, ctx, PW_NAS_IPV6_ADDRESS, 0,
					  &ip6, 0);
	else {
		/* With no endpoint, let radcli supply its identifier. Only
		 * an entirely unconfigured backend needs the hostname. */
		if ((identifier == NULL) && (vctx->nas_hostname[0] != 0))
			radcli_avp_add_str_by_num(attrs, ctx, PW_NAS_IDENTIFIER,
						  0, vctx->nas_hostname);
		return;
	}

	/* A caller-supplied address suppresses the configured identifier
	 * in radcli, so add it to the same request exactly once. */
	if (identifier != NULL)
		radcli_avp_add_str_by_num(attrs, ctx, PW_NAS_IDENTIFIER, 0,
					  identifier);
}

/* Copy public AVPs before destroying their request. The backend completion
 * may free its session or cancel other operations, so no borrowed reply
 * storage or iterator into the pending list may survive the callback. */
static radcli_avp_list *copy_reply(const radcli_avp_list *source)
{
	radcli_avp_list *copy = radcli_avp_list_new();
	radcli_avp_iter it = radcli_avp_list_iter(source);
	const radcli_avp *a;
	if (copy == NULL)
		return NULL;
	while ((a = radcli_avp_iter_next(&it)) != NULL) {
		const void *data;
		size_t size;
		if (radcli_avp_get_bytes(a, &data, &size) < 0 ||
		    radcli_avp_add_bytes(copy, radcli_avp_def(a), data, size) <
			    0) {
			radcli_avp_list_free(copy);
			return NULL;
		}
	}
	return copy;
}

/* Detach transport state once. The caller's opaque handle can outlive the
 * context and is still owned by its original talloc pool until cancelled. */
static int request_destroy(void *data)
{
	radius_request_st *r = data;
	struct radius_vhost_ctx *vctx = r->vctx;

	/* Context teardown may already have released the library request. */
	if (vctx == NULL)
		return 0;
	list_del(&r->node);
	vctx->inflight--;
	radcli_request_free(r->request);
	r->request = NULL;
	r->vctx = NULL;
	radius_watch(vctx);
	return 0;
}

/* Stop every watcher before releasing the context-owned transport. Detach
 * requests without callbacks; their owners may still hold opaque handles
 * and must be able to cancel/free those handles after context teardown. */
void radius_async_deinit(struct radius_vhost_ctx *vctx)
{
	radius_request_st *request;
	vctx->closing = true;
	if (vctx->loop != NULL) {
		for (unsigned int i = 0; i < RADCLI_CTX_MAX_POLLFDS; i++)
			ev_io_stop(vctx->loop, &vctx->io[i]);
		ev_timer_stop(vctx->loop, &vctx->timer);
		while ((request = list_top(&vctx->pending, radius_request_st,
					   node)))
			request_destroy(request);
	}
	radcli_ctx_free(vctx->rh);
	vctx->rh = NULL;
}

void radius_async_cancel(radius_request_st *request)
{
	/* radcli_request_free removes the registry slot. No dispatch callback
	 * can subsequently deliver a result for this operation. */
	talloc_free(request);
}

static void radius_dispatch(struct radius_vhost_ctx *vctx)
{
	radius_request_st *r;

	/* Dispatch drives the shared transport. Its error does not establish
	 * the outcome of any request: collect terminal results individually
	 * and leave pending requests registered with their original deadlines. */
	if (radcli_ctx_dispatch(vctx->rh) < 0)
		oc_syslog(LOG_ERR, "radius: radcli_ctx_dispatch failed");

restart:
	list_for_each_off(&vctx->pending, r, offsetof(radius_request_st, node))
	{
		int result = radcli_request_done(r->request);
		radcli_avp_list *pairs = NULL;
		radius_complete_st complete = r->complete;
		void *data = r->data;
		radcli_code code = 0;

		if (result == RADCLI_AGAIN)
			continue;

		/* Preserve the native reply code for the receiving backend.
		 * A failed copy is a local error, never a successful reply. */
		if (result == RADCLI_OK) {
			pairs = copy_reply(radcli_request_attrs(r->request));
			if (pairs != NULL)
				code = radcli_request_code(r->request);
			else
				result = RADCLI_ERROR;
		}
		/* Release the Identifier before completing into sec-mod. The
		 * callback owns the copied AVP list and may free its session. */
		talloc_free(r);
		complete(data, result, code, pairs);
		/* Completion may cancel any other pending operation, including
		 * the next node. Re-scan the live list instead of retaining an
		 * iterator across a callback into the backend. */
		goto restart;
	}
	radius_watch(vctx);
}

static void radius_io(EV_P_ ev_io *w, int revents)
{
	radius_dispatch(w->data);
}

static void radius_timer(EV_P_ ev_timer *w, int revents)
{
	radius_dispatch(w->data);
}

static int radius_watch(struct radius_vhost_ctx *vctx)
{
	struct pollfd fds[RADCLI_CTX_MAX_POLLFDS];
	size_t count, i;
	int timeout;

	for (i = 0; i < RADCLI_CTX_MAX_POLLFDS; i++)
		ev_io_stop(vctx->loop, &vctx->io[i]);
	ev_timer_stop(vctx->loop, &vctx->timer);
	/* A session can still own a partial cancelled record or an idle
	 * watchdog. Only radcli can decide which descriptors/timers remain. */
	if (vctx->closing)
		return 0;
	if (radcli_ctx_get_poll(vctx->rh, fds, ARRAY_SIZE(fds), &count,
				&timeout) < 0)
		return -1;
	for (i = 0; i < count; i++) {
		int events = (fds[i].events & POLLIN ? EV_READ : 0) |
			     (fds[i].events & POLLOUT ? EV_WRITE : 0);

		/* A connecting session may temporarily expose no I/O interest. */
		if (!events || fds[i].fd < 0)
			continue;
		ev_io_set(&vctx->io[i], fds[i].fd, events);
		ev_io_start(vctx->loop, &vctx->io[i]);
	}
	if (timeout >= 0) {
		ev_timer_set(&vctx->timer, timeout / 1000., 0.);
		ev_timer_start(vctx->loop, &vctx->timer);
	}
	return 0;
}

int radius_async_submit(struct radius_vhost_ctx *vctx, void *pool,
			struct ev_loop *loop, radcli_code code, bool stop,
			radcli_avp_list *send, radius_complete_st complete,
			void *data, radius_request_st **request)
{
	radius_request_st *r;
	unsigned int i;

	/* The wire Identifier is eight bits. Do not allocate a waiting queue
	 * or attempt submission after all slots in this context are occupied. */
	if (vctx->closing || vctx->inflight >= 256)
		return ERR_AUTH_UNAVAILABLE;
	if (vctx->loop == NULL) {
		vctx->loop = loop;
		list_head_init(&vctx->pending);
		for (i = 0; i < RADCLI_CTX_MAX_POLLFDS; i++) {
			ev_io_init(&vctx->io[i], radius_io, -1, EV_READ);
			vctx->io[i].data = vctx;
		}
		ev_timer_init(&vctx->timer, radius_timer, 0., 0.);
		vctx->timer.data = vctx;
	}
	r = talloc_zero(pool, radius_request_st);
	if (r == NULL)
		return ERR_AUTH_UNAVAILABLE;
	r->request = radcli_request_new(vctx->rh, code, send);
	if (r->request == NULL)
		goto fail;
	/* Keep final Stops within the caller's single shutdown window. radcli
	 * takes milliseconds here, whereas radius_timeout remains in seconds.
	 * Refuse an expired/sub-millisecond budget instead of restoring defaults. */
	if (vctx->shutdown_deadline > 0) {
		ev_now_update(loop);
		double remaining =
			(vctx->shutdown_deadline - ev_now(loop)) * 1000.;
		if (remaining < 1. ||
		    radcli_request_set_timeout(
			    r->request, (int)MIN(remaining, INT_MAX), 0) < 0)
			goto fail;
	} else if (stop) {
		/* The accounting owner enforces the ordinary response timeout.
		 * Give it room to transfer this very same one-shot request to
		 * the shutdown deadline: radcli cannot retime a live request. */
		if (radcli_request_set_timeout(r->request, INT_MAX, 0) < 0)
			goto fail;
	}
	if (radcli_request_perform(
		    r->request, RADCLI_REQUEST_SENDONLY_NONBLOCK) != RADCLI_OK)
		goto fail;
	r->vctx = vctx;
	r->complete = complete;
	r->data = data;
	list_add_tail(&vctx->pending, &r->node);
	vctx->inflight++;
	talloc_set_destructor((void *)r, request_destroy);
	if (radius_watch(vctx) < 0) {
		talloc_free(r);
		return ERR_AUTH_UNAVAILABLE;
	}
	*request = r;
	return ERR_AUTH_PENDING;
fail:
	if (r->request != NULL)
		radcli_request_free(r->request);
	talloc_free(r);
	return ERR_AUTH_UNAVAILABLE;
}

#endif /* HAVE_RADIUS */
