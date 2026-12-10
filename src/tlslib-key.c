/*
 * Copyright (C) 2013-2026 Nikos Mavrogiannopoulos
 * Copyright (C) 2015-2016 Red Hat, Inc.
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

/* The private key of the server as the processes other than sec-mod have
 * it: a GnuTLS key whose operations are sent to sec-mod, which holds the
 * key itself. Used by the workers for their handshakes, and by the ACME
 * helper.
 */

#include "config.h"

#include <gnutls/gnutls.h>
#include <gnutls/abstract.h>
#include <errno.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include "common/common.h"
#include "defs.h"
#include "ipc.pb-c.h"
#include "log.h"
#include "tlslib.h"

struct key_cb_data {
	unsigned int pk;
	unsigned int bits;
	unsigned int idx; /* the index of the key */
	struct sockaddr_un sa;
	unsigned int sa_len;
	const char *vhost;
};

static int key_cb_common_func(gnutls_privkey_t key, void *userdata,
			      const gnutls_datum_t *raw_data,
			      gnutls_datum_t *output, unsigned int sigalgo,
			      unsigned int type)
{
	struct key_cb_data *cdata = userdata;
	int sd = -1, ret, e;
	SecOpMsg msg = SEC_OP_MSG__INIT;
	SecOpMsg *reply = NULL;

	PROTOBUF_ALLOCATOR(pa, userdata);

	output->data = NULL;

	sd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sd == -1) {
		e = errno;
		oc_syslog(LOG_ERR, "error opening socket: %s", strerror(e));
		return GNUTLS_E_INTERNAL_ERROR;
	}

	/* This can be called early during server load when sec-mod is not
	 * yet available. Thus it is only a debug message. */
	ret = connect(sd, (struct sockaddr *)&cdata->sa, cdata->sa_len);
	if (ret == -1) {
		e = errno;
		oc_syslog(LOG_DEBUG,
			  "error connecting to sec-mod socket '%s': %s",
			  cdata->sa.sun_path, strerror(e));
		goto error;
	}

	msg.has_key_idx = 1;
	msg.key_idx = cdata->idx;
	msg.sig = sigalgo;
	msg.data.data = raw_data->data;
	msg.data.len = raw_data->size;
	msg.vhost = (char *)cdata->vhost;

	ret = send_msg(userdata, sd, type, &msg,
		       (pack_size_func)sec_op_msg__get_packed_size,
		       (pack_func)sec_op_msg__pack);
	if (ret < 0) {
		goto error;
	}

	ret = recv_msg(userdata, sd, type, (void *)&reply,
		       (unpack_func)sec_op_msg__unpack, DEFAULT_SOCKET_TIMEOUT);
	if (ret < 0) {
		e = errno;
		oc_syslog(LOG_ERR, "error receiving sec-mod reply: %s",
			  strerror(e));
		goto error;
	}
	close(sd);
	sd = -1;

	output->size = reply->data.len;
	output->data = gnutls_malloc(reply->data.len);
	if (output->data == NULL) {
		oc_syslog(LOG_ERR, "error allocating memory");
		goto error;
	}

	memcpy(output->data, reply->data.data, reply->data.len);

	sec_op_msg__free_unpacked(reply, &pa);
	return 0;

error:
	if (sd != -1)
		close(sd);
	gnutls_free(output->data);
	if (reply != NULL)
		sec_op_msg__free_unpacked(reply, &pa);
	return GNUTLS_E_INTERNAL_ERROR;
}

#if GNUTLS_VERSION_NUMBER >= 0x030600
static int key_cb_info_func(gnutls_privkey_t key, unsigned int flags,
			    void *userdata)
{
	struct key_cb_data *p = userdata;

	if (flags & GNUTLS_PRIVKEY_INFO_PK_ALGO) {
		return p->pk;
#if GNUTLS_VERSION_NUMBER >= 0x030603
	} else if (flags & GNUTLS_PRIVKEY_INFO_PK_ALGO_BITS) {
		return p->bits;
#endif
	} else if (flags & GNUTLS_PRIVKEY_INFO_HAVE_SIGN_ALGO) {
		unsigned int sig = GNUTLS_FLAGS_TO_SIGN_ALGO(flags);

		if (gnutls_sign_supports_pk_algorithm(sig, p->pk))
			return 1;

		return 0;
	}

	return -1;
}

static int key_cb_sign_data_func(gnutls_privkey_t key,
				 gnutls_sign_algorithm_t sig, void *userdata,
				 unsigned int flags, const gnutls_datum_t *data,
				 gnutls_datum_t *signature)
{
	return key_cb_common_func(key, userdata, data, signature, sig,
				  CMD_SEC_SIGN_DATA);
}

static int key_cb_sign_hash_func(gnutls_privkey_t key,
				 gnutls_sign_algorithm_t sig, void *userdata,
				 unsigned int flags, const gnutls_datum_t *data,
				 gnutls_datum_t *signature)
{
	if (sig == GNUTLS_SIGN_RSA_RAW)
		return key_cb_common_func(key, userdata, data, signature, 0,
					  CMD_SEC_SIGN);

	return key_cb_common_func(key, userdata, data, signature, sig,
				  CMD_SEC_SIGN_HASH);
}

#else
static int key_cb_sign_func(gnutls_privkey_t key, void *userdata,
			    const gnutls_datum_t *raw_data,
			    gnutls_datum_t *signature)
{
	return key_cb_common_func(key, userdata, raw_data, signature, 0,
				  CMD_SEC_SIGN);
}
#endif

static int key_cb_decrypt_func(gnutls_privkey_t key, void *userdata,
			       const gnutls_datum_t *ciphertext,
			       gnutls_datum_t *plaintext)
{
	return key_cb_common_func(key, userdata, ciphertext, plaintext, 0,
				  CMD_SEC_DECRYPT);
}

static void key_cb_deinit_func(gnutls_privkey_t key, void *userdata)
{
	talloc_free(userdata);
}

int tls_secmod_privkey_init(void *pool, const char *vhostname, unsigned int idx,
			    gnutls_pubkey_t pubkey, const char *socket_file,
			    gnutls_privkey_t *key)
{
	struct key_cb_data *cdata;
	int ret;

	ret = gnutls_privkey_init(key);
	if (ret < 0)
		return ret;

	cdata = talloc_zero(pool, struct key_cb_data);
	if (cdata == NULL) {
		gnutls_privkey_deinit(*key);
		return GNUTLS_E_MEMORY_ERROR;
	}

	cdata->idx = idx;
	cdata->vhost = vhostname;

	cdata->sa.sun_family = AF_UNIX;
	strlcpy(cdata->sa.sun_path, socket_file, sizeof(cdata->sa.sun_path));
	cdata->sa_len = SUN_LEN(&cdata->sa);

#if GNUTLS_VERSION_NUMBER >= 0x030600
	cdata->pk = gnutls_pubkey_get_pk_algorithm(pubkey, &cdata->bits);
	ret = gnutls_privkey_import_ext4(*key, cdata, key_cb_sign_data_func,
					 key_cb_sign_hash_func,
					 key_cb_decrypt_func,
					 key_cb_deinit_func, key_cb_info_func,
					 GNUTLS_PRIVKEY_IMPORT_AUTO_RELEASE);
#else
	ret = gnutls_privkey_import_ext2(
		*key, gnutls_pubkey_get_pk_algorithm(pubkey, NULL), cdata,
		key_cb_sign_func, key_cb_decrypt_func, key_cb_deinit_func,
		GNUTLS_PRIVKEY_IMPORT_AUTO_RELEASE);
#endif /* GNUTLS_VERSION_NUMBER >= 0x030600 */
	if (ret < 0) {
		talloc_free(cdata);
		gnutls_privkey_deinit(*key);
	}

	return ret;
}
