/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OC_RADIUS_ASYNC_H
#define OC_RADIUS_ASYNC_H
#include "common/common.h"
#include <ev.h>
#ifdef HAVE_RADIUS
#include <radcli/radcli.h>
#include <radcli/radcli2.h>
typedef struct radius_request_st radius_request_st;

struct radius_vhost_ctx {
	rc_handle *rh;
	struct ev_loop *loop;
	ev_io io[RADCLI_CTX_MAX_POLLFDS];
	ev_timer timer;
	struct list_head pending;
	unsigned int inflight;
	bool closing;
	/* Nonzero only during shutdown; all final requests share this deadline. */
	ev_tstamp shutdown_deadline;
	/* Keep the last-resort identifier separate from configured defaults
	 * so sessions with a local address never inherit the hostname. */
	char nas_hostname[254]; /* 253 RADIUS value octets plus the NUL */
	char group_separator[2]; /* separator used in OU= Class attributes */
};

/* Report the radcli transport status separately from the reply code.
 * A failed exchange has code zero and no attributes. */
typedef void (*radius_complete_st)(void *data, int status, radcli_code code,
				   radcli_avp_list *pairs);

/* Completion owns the copied reply list. Cancellation never completes.
 * Deinit detaches outstanding handles from the context; their owners must
 * still cancel them or free their pools. The context must remain alive
 * throughout completion callbacks and the dispatch that invokes them. */
int radius_async_submit(struct radius_vhost_ctx *vctx, void *pool,
			struct ev_loop *loop, radcli_code code, bool stop,
			radcli_avp_list *send, radius_complete_st complete,
			void *data, radius_request_st **request);
void radius_async_deinit(struct radius_vhost_ctx *vctx);
void radius_async_cancel(radius_request_st *request);

radcli_ctx *radius_context_new(struct radius_vhost_ctx *vctx,
			       const char *config, const char *identifier);
/* Complete the NAS identity independently for each RADIUS backend. */
void radius_add_nas(struct radius_vhost_ctx *vctx, radcli_avp_list *attrs,
		    const char *address);
#endif /* HAVE_RADIUS */
#endif /* OC_RADIUS_ASYNC_H */
