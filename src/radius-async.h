/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef OC_RADIUS_ASYNC_H
#define OC_RADIUS_ASYNC_H
#include "common/common.h"
#ifdef HAVE_RADIUS
#include <radcli/radcli.h>
#include <radcli/radcli2.h>

struct radius_vhost_ctx {
	rc_handle *rh;
	/* Keep the last-resort identifier separate from configured defaults
	 * so sessions with a local address never inherit the hostname. */
	char nas_hostname[254]; /* 253 RADIUS value octets plus the NUL */
	char group_separator[2]; /* separator used in OU= Class attributes */
};

radcli_ctx *radius_context_new(struct radius_vhost_ctx *vctx,
			       const char *config, const char *identifier);
/* Complete the NAS identity independently for each RADIUS backend. */
void radius_add_nas(struct radius_vhost_ctx *vctx, radcli_avp_list *attrs,
		    const char *address);
#endif /* HAVE_RADIUS */
#endif /* OC_RADIUS_ASYNC_H */
