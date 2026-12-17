/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "config.h"
#include "vpn.h"
#include "auth/radius.h"
#include "radius-async.h"
#include "common-config.h"
#include <stdio.h>

int main(int argc, char **argv)
{
	void *pool = talloc_new(NULL), *auth = NULL;
	radius_cfg_st config = { 0 };
	int result = 1;

	/* A login alone would also pass if ocserv ignored the external file.
	 * Verify that the initialized backend retains the site's definition. */
	if (argc == 3 && strcmp(argv[1], "--dictionary") == 0) {
		config.config = argv[2];
		radius_auth_funcs.vhost_init(&auth, pool, &config);
		struct radius_vhost_ctx *backend = auth;
		const radcli_attr_def *site =
			radcli_dict_lookup(backend->rh, "Local-Example");
		result = !(site &&
			   site == radcli_dict_lookup_num(backend->rh, 245, 0));
		if (result)
			fprintf(stderr,
				"FAIL: site dictionary addition missing\n");
		goto cleanup;
	}
	fprintf(stderr,
		"FAIL: expected --dictionary and a radcli configuration\n");
cleanup:
	if (auth)
		radius_auth_funcs.vhost_deinit(auth);
	talloc_free(pool);
	return result;
}
