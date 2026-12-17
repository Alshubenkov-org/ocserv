/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "log.h"
#include "radius-async.h"
#include <arpa/inet.h>
#include <unistd.h>

#ifdef HAVE_RADIUS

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

#endif
