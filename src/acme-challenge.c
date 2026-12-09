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

/* The side of the tls-alpn-01 challenge (RFC 8737) that workers answer. The
 * ACME helper of the main process, in acme.c, leaves the certificate to
 * present in acme-state-dir while a validation is in progress.
 */

#include <config.h>

#include <stdbool.h>
#include <string.h>
#include <strings.h>

#include <gnutls/abstract.h>
#include <gnutls/gnutls.h>

#include "acme.h"
#include "log.h"
#include "main.h"
#include "tlslib.h"
#include "vhost.h"
#include "vpn.h"
#include "worker.h"

#define ACME_TLS_ALPN "acme-tls/1"

char *acme_challenge_file(void *pool, const char *state_dir, const char *domain)
{
	return talloc_asprintf(pool, "%s/%s.tls-alpn-01.pem", state_dir,
			       domain);
}

/* Loads the certificate the ACME helper left for a tls-alpn-01 validation
 * that is in progress, if any. Run by a worker while it is still privileged;
 * a failure only means that the validation will not be answered.
 */
void acme_challenge_load(struct vhost_cfg_st *vhost)
{
	struct static_cfg_st *sc = &vhost->static_config;
	gnutls_certificate_credentials_t cred = NULL;
	gnutls_pcert_st *pcert = NULL;
	unsigned int pcert_size = 0, i, j;
	gnutls_privkey_t key;
	gnutls_datum_t data = { NULL, 0 };
	char *file;
	int ret = GNUTLS_E_FILE_ERROR;

	if (sc->acme_url == NULL)
		return;

	for (i = 0; i < sc->acme_domain_size; i++) {
		file = acme_challenge_file(vhost->pool, sc->acme_state_dir,
					   sc->acme_domain[i]);
		if (file == NULL)
			return;
		ret = gnutls_load_file(file, &data);
		talloc_free(file);
		if (ret >= 0)
			break;
	}
	if (ret < 0)
		return;

	ret = tls_import_cert_chain(vhost->pool, &data, &pcert, &pcert_size);
	gnutls_free(data.data);
	if (ret < 0)
		goto fail;

	ret = gnutls_certificate_allocate_credentials(&cred);
	if (ret < 0)
		goto fail;

	ret = tls_secmod_privkey_init(vhost->pool, vhost->name, 0,
				      pcert[0].pubkey,
				      secmod_socket_file_name(sc), &key);
	if (ret < 0)
		goto fail;

	ret = gnutls_certificate_set_key(cred, NULL, 0, pcert, pcert_size, key);
	if (ret < 0) {
		gnutls_privkey_deinit(key);
		goto fail;
	}

	vhost->creds.acme_xcred = cred;
	vhost->creds.acme_domain = sc->acme_domain[i];
	return;

fail:
	oc_syslog(LOG_ERR,
		  "error loading the ACME challenge certificate of %s: %s",
		  sc->acme_domain[i], gnutls_strerror(ret));
	if (cred != NULL)
		gnutls_certificate_free_credentials(cred);
	for (j = 0; pcert != NULL && j < pcert_size; j++)
		gnutls_pcert_deinit(&pcert[j]);
	talloc_free(pcert);
}

bool acme_challenge_served(gnutls_session_t session)
{
	gnutls_datum_t proto;

	if (gnutls_alpn_get_selected_protocol(session, &proto) < 0)
		return false;

	if (proto.size != (sizeof(ACME_TLS_ALPN) - 1) ||
	    memcmp(proto.data, ACME_TLS_ALPN, proto.size) != 0)
		return false;

	return true;
}

/* RFC 8737: a connection that negotiated acme-tls/1 is answered with the
 * challenge certificate of the name it asked for, and with nothing else.
 */
static int acme_post_client_hello(gnutls_session_t session)
{
	struct worker_st *ws = gnutls_session_get_ptr(session);
	char name[MAX_VHOST_NAME_LEN + 1];
	size_t name_size = sizeof(name);
	vhost_cfg_st *vhost = NULL;
	unsigned int type;
	int ret;

	if (!acme_challenge_served(session))
		return 0;

	ret = gnutls_server_name_get(session, name, &name_size, &type, 0);
	if (ret < 0 || type != GNUTLS_NAME_DNS)
		return GNUTLS_E_UNRECOGNIZED_NAME;

	/* an acme-requested-domain need not be the name of the vhost that
	 * requests it, so the vhost selected by the name is of no use here */
	list_for_each(ws->vconfig, vhost, list)
	{
		if (vhost->creds.acme_xcred == NULL ||
		    strcasecmp(name, vhost->creds.acme_domain) != 0)
			continue;

		gnutls_certificate_server_set_request(session,
						      GNUTLS_CERT_IGNORE);
		return gnutls_credentials_set(session, GNUTLS_CRD_CERTIFICATE,
					      vhost->creds.acme_xcred);
	}

	return GNUTLS_E_UNRECOGNIZED_NAME;
}

void acme_challenge_arm(struct worker_st *ws, gnutls_session_t session)
{
	static const gnutls_datum_t proto = { (void *)ACME_TLS_ALPN,
					      sizeof(ACME_TLS_ALPN) - 1 };
	vhost_cfg_st *vhost = NULL;

	list_for_each(ws->vconfig, vhost, list)
	{
		if (vhost->creds.acme_xcred == NULL)
			continue;

		gnutls_alpn_set_protocols(session, &proto, 1, 0);
		gnutls_handshake_set_post_client_hello_function(
			session, acme_post_client_hello);
		return;
	}
}
