/*
 * Copyright (C) 2020 Microsoft Corporation
 * Copyright (C) 2026 ocserv contributors
 *
 * Author: Alan Jowett
 *
 * This file is part of ocserv.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>
 */

#include "config.h"

#ifdef SUPPORT_SSO_BROWSER

#include <string.h>
#include <gnutls/gnutls.h>
#include <gnutls/crypto.h>
#include <gnutls/abstract.h>
#include <ccan/hash/hash.h>
#include <ccan/htable/htable.h>
#include <ccan/str/hex/hex.h>
#include <base64-helper.h>
#include "auth/sso.h"
#include "log.h"

/*
 * Cisco's external browser hands the token back to the client through a
 * local redirect, encrypted to the key agreement key the client sent. The
 * pieces are carried in a tag-length-value blob.
 */
#define HPKE_TAG_PUBKEY (1)
#define HPKE_TAG_AEAD_TAG (2)
#define HPKE_TAG_CIPHERTEXT (3)
#define HPKE_TAG_IV (4)
#define HPKE_IV_SIZE (12)
#define HPKE_AEAD_TAG_SIZE (12)
#define HPKE_KEY_SIZE (32)

/*
 * A table of logins: a hash for lookups, and a list in order of creation.
 * All entries of a table live for the same time, so the list is also in
 * order of expiry and expired entries are found at its head, without
 * scanning the rest.
 */
typedef struct sso_table_st {
	struct htable htable;
	struct list_head list;
	size_t (*rehash)(const void *, void *);
	unsigned int size;
} sso_table_st;

/* how many pending logins an address has */
typedef struct sso_ip_st {
	char ip[MAX_IP_STR];
	unsigned int count;
} sso_ip_st;

struct sso_store_st {
	sso_params_st p;
	void *pool;
	sso_table_st *pending;
	sso_table_st *claims;
	struct htable ips;
};

/* the size of a value: index, random part and tag */
static unsigned int sso_value_size(const sso_store_st *store)
{
	return SEC_MOD_INSTANCE_INDEX_SIZE + store->p.random_size +
	       store->p.tag_size;
}

static size_t sso_state_rehash(const void *_e, void *unused)
{
	const sso_login_st *e = _e;

	return hash_string(e->state);
}

/* The first argument is the entry from the hash, the second the key. */
static bool sso_state_cmp(const void *_c1, void *_c2)
{
	const sso_login_st *c1 = _c1;
	const sso_login_st *c2 = _c2;

	return strcmp(c1->state, c2->state) == 0;
}

static size_t sso_claim_rehash(const void *_e, void *unused)
{
	const sso_login_st *e = _e;

	return hash_string(e->token);
}

static bool sso_claim_cmp(const void *_c1, void *_c2)
{
	const sso_login_st *c1 = _c1;
	const sso_login_st *c2 = _c2;

	return strcmp(c1->token, c2->token) == 0;
}

static size_t sso_ip_rehash(const void *_e, void *unused)
{
	const sso_ip_st *e = _e;

	return hash_string(e->ip);
}

static bool sso_ip_cmp(const void *_c1, void *_c2)
{
	const sso_ip_st *c1 = _c1;
	const sso_ip_st *c2 = _c2;

	return strcmp(c1->ip, c2->ip) == 0;
}

static sso_table_st *sso_table_new(sso_store_st *store,
				   size_t (*rehash)(const void *, void *))
{
	sso_table_st *t = talloc_zero(store, sso_table_st);

	if (t == NULL) {
		oc_syslog(LOG_ERR, "%s: cannot allocate the login store",
			  store->p.log_prefix);
		exit(EXIT_FAILURE);
	}

	htable_init(&t->htable, rehash, NULL);
	list_head_init(&t->list);
	t->rehash = rehash;
	return t;
}

static bool sso_table_add(sso_table_st *t, sso_login_st *e)
{
	if (!htable_add(&t->htable, t->rehash(e, NULL), e))
		return false;

	list_add_tail(&t->list, &e->list);
	t->size++;
	return true;
}

static void sso_table_del(sso_table_st *t, sso_login_st *e)
{
	htable_del(&t->htable, t->rehash(e, NULL), e);
	list_del(&e->list);
	t->size--;
}

static void sso_table_free(sso_table_st *t)
{
	sso_login_st *e, *next;

	if (t == NULL)
		return;

	list_for_each_safe(&t->list, e, next, list)
	{
		talloc_free(e);
	}

	htable_clear(&t->htable);
	talloc_free(t);
}

/* The entry counting the pending logins of an address, if any. */
static sso_ip_st *sso_ip_find(sso_store_st *store, const char *ip)
{
	sso_ip_st key;

	strlcpy(key.ip, ip, sizeof(key.ip));

	return htable_get(&store->ips, sso_ip_rehash(&key, NULL), sso_ip_cmp,
			  &key);
}

sso_store_st *sso_store_new(void *pool, const sso_params_st *params)
{
	sso_store_st *store;

	if (params->random_size == 0 || params->random_size > SSO_RANDOM_MAX ||
	    params->tag_size == 0 || params->tag_size > HMAC_DIGEST_SIZE) {
		oc_syslog(LOG_ERR, "%s: invalid login value size",
			  params->log_prefix);
		exit(EXIT_FAILURE);
	}

	store = talloc_zero(pool, sso_store_st);
	if (store == NULL) {
		oc_syslog(LOG_ERR, "%s: cannot allocate the login store",
			  params->log_prefix);
		exit(EXIT_FAILURE);
	}

	store->p = *params;
	store->pool = pool;
	store->pending = sso_table_new(store, sso_state_rehash);
	store->claims = sso_table_new(store, sso_claim_rehash);
	htable_init(&store->ips, sso_ip_rehash, NULL);
	return store;
}

void sso_store_free(sso_store_st *store)
{
	sso_ip_st *t;
	struct htable_iter iter;

	if (store == NULL)
		return;

	sso_table_free(store->pending);
	sso_table_free(store->claims);

	t = htable_first(&store->ips, &iter);
	while (t != NULL) {
		talloc_free(t);
		t = htable_next(&store->ips, &iter);
	}
	htable_clear(&store->ips);
	talloc_free(store);
}

/*
 * Add a pending login, within the limits. The per-address count is kept
 * alongside.
 */
static bool sso_pending_add(sso_store_st *store, sso_login_st *e)
{
	sso_ip_st *ip;

	if (store->pending->size >= (unsigned int)store->p.max_pending) {
		oc_syslog(
			LOG_NOTICE,
			"%s: too many pending authorization requests; refusing one from %s",
			store->p.log_prefix, e->remote_ip);
		return false;
	}

	ip = sso_ip_find(store, e->remote_ip);
	if (ip != NULL &&
	    ip->count >= (unsigned int)store->p.max_pending_per_ip) {
		oc_syslog(LOG_NOTICE,
			  "%s: too many pending authorization requests from %s",
			  store->p.log_prefix, e->remote_ip);
		return false;
	}

	if (ip == NULL) {
		ip = talloc_zero(store, sso_ip_st);
		if (ip == NULL)
			return false;
		strlcpy(ip->ip, e->remote_ip, sizeof(ip->ip));
		if (!htable_add(&store->ips, sso_ip_rehash(ip, NULL), ip)) {
			talloc_free(ip);
			return false;
		}
	}

	if (!sso_table_add(store->pending, e)) {
		if (ip->count == 0) {
			htable_del(&store->ips, sso_ip_rehash(ip, NULL), ip);
			talloc_free(ip);
		}
		return false;
	}

	ip->count++;
	return true;
}

static void sso_pending_del(sso_store_st *store, sso_login_st *e)
{
	sso_ip_st *ip;

	sso_table_del(store->pending, e);

	ip = sso_ip_find(store, e->remote_ip);
	if (ip != NULL && --ip->count == 0) {
		htable_del(&store->ips, sso_ip_rehash(ip, NULL), ip);
		talloc_free(ip);
	}
}

/*
 * Drop logins which were not taken in time. Only the expired entries at the
 * head of each list are visited.
 */
static void sso_expire(sso_store_st *store)
{
	sso_login_st *e;
	time_t now = time(NULL);

	while ((e = list_top(&store->pending->list, sso_login_st, list)) !=
		       NULL &&
	       e->expires <= now) {
		sso_pending_del(store, e);
		talloc_free(e);
	}

	while ((e = list_top(&store->claims->list, sso_login_st, list)) !=
		       NULL &&
	       e->expires <= now) {
		sso_table_del(store->claims, e);
		talloc_free(e);
	}
}

/* The tag over the index and the random value at the start of a value. */
static void sso_value_tag(const sso_store_st *store, const sso_key_data_st *kd,
			  const char *label, const uint8_t *id,
			  uint8_t tag[HMAC_DIGEST_SIZE])
{
	hmac_component_st comp[2];

	comp[0].data = (void *)label;
	comp[0].length = strlen(label);
	comp[1].data = (void *)id;
	comp[1].length = SEC_MOD_INSTANCE_INDEX_SIZE + store->p.random_size;

	generate_hmac(sizeof(kd->key), kd->key, ARRAY_SIZE(comp), comp, tag);
}

/*
 * Fill 'out' with the index of the sec-mod instance, the random part and
 * the tag over both, hex encoded.
 */
static int sso_value_new(const sso_store_st *store, const sso_key_data_st *kd,
			 const char *label, char out[SSO_VALUE_MAX])
{
	uint8_t id[SEC_MOD_INSTANCE_INDEX_SIZE + SSO_RANDOM_MAX +
		   HMAC_DIGEST_SIZE];
	uint8_t tag[HMAC_DIGEST_SIZE];
	gnutls_datum_t d = { id, sso_value_size(store) };
	size_t len = SSO_VALUE_MAX;

	sec_mod_instance_index_put(id, kd->sec_mod_instance_index);
	if (gnutls_rnd(GNUTLS_RND_RANDOM, id + SEC_MOD_INSTANCE_INDEX_SIZE,
		       store->p.random_size) < 0)
		return -1;

	sso_value_tag(store, kd, label, id, tag);
	memcpy(id + SEC_MOD_INSTANCE_INDEX_SIZE + store->p.random_size, tag,
	       store->p.tag_size);

	if (gnutls_hex_encode(&d, out, &len) < 0)
		return -1;

	return 0;
}

/*
 * Check that 'str' is a value which this instance issued for this kind of
 * value. Nothing is acted on, or looked up, for one which is not.
 */
static bool sso_value_check(const sso_store_st *store,
			    const sso_key_data_st *kd, const char *label,
			    const char *str)
{
	uint8_t id[SEC_MOD_INSTANCE_INDEX_SIZE + SSO_RANDOM_MAX +
		   HMAC_DIGEST_SIZE];
	uint8_t tag[HMAC_DIGEST_SIZE];
	unsigned int size = sso_value_size(store);

	if (kd == NULL || str == NULL || strlen(str) != (size * 2))
		return false;

	if (!hex_decode(str, size * 2, id, size))
		return false;

	/* authenticate first: the index is not used before the tag is valid */
	sso_value_tag(store, kd, label, id, tag);
	if (gnutls_memcmp(tag,
			  id + SEC_MOD_INSTANCE_INDEX_SIZE +
				  store->p.random_size,
			  store->p.tag_size) != 0)
		return false;

	/* a value of another instance is authentic, but not held here */
	if (sec_mod_instance_index_get(id) != kd->sec_mod_instance_index)
		return false;

	return true;
}

static char *sso_encrypt_for_client(const sso_store_st *store, void *pool,
				    const char *pubkey_b64, const char *value);

/*
 * The address comes from a worker, which is not trusted, and is logged and
 * passed on by the methods: anything but a bare numeric address is kept as
 * "unknown".
 */
static void sso_set_ip(sso_login_st *e, const char *ip)
{
	size_t i;

	for (i = 0; ip != NULL && ip[i] != 0; i++) {
		if (!((ip[i] >= '0' && ip[i] <= '9') ||
		      (ip[i] >= 'a' && ip[i] <= 'f') ||
		      (ip[i] >= 'A' && ip[i] <= 'F') || ip[i] == '.' ||
		      ip[i] == ':'))
			break;
	}

	if (ip != NULL && i > 0 && ip[i] == 0 && i < sizeof(e->remote_ip))
		strlcpy(e->remote_ip, ip, sizeof(e->remote_ip));
	else
		strlcpy(e->remote_ip, "unknown", sizeof(e->remote_ip));
}

sso_login_st *sso_login_start(sso_store_st *store, const sso_key_data_st *kd,
			      const char *remote_ip,
			      const char *strap_dh_pubkey, unsigned int handoff)
{
	sso_login_st *e;

	sso_expire(store);

	e = talloc_zero(store, sso_login_st);
	if (e == NULL)
		return NULL;

	if (sso_value_new(store, kd, store->p.state_label, e->state) < 0 ||
	    e->state[0] == 0)
		goto fail;

	if (strap_dh_pubkey != NULL && strap_dh_pubkey[0] != 0) {
		e->strap_dh_pubkey = talloc_strdup(e, strap_dh_pubkey);
		if (e->strap_dh_pubkey == NULL)
			goto fail;
		e->handoff = handoff;
	}

	e->expires = time(NULL) + store->p.login_timeout;
	sso_set_ip(e, remote_ip);

	if (!sso_pending_add(store, e))
		goto fail;

	return e;

fail:
	talloc_free(e);
	return NULL;
}

void sso_login_abort(sso_store_st *store, sso_login_st *login)
{
	sso_pending_del(store, login);
	talloc_free(login);
}

sso_login_st *sso_login_take(sso_store_st *store, const sso_key_data_st *kd,
			     const char *state)
{
	sso_login_st key;
	sso_login_st *e;

	if (!sso_value_check(store, kd, store->p.state_label, state)) {
		oc_syslog(
			LOG_NOTICE,
			"%s: the presented state was not issued by this instance",
			store->p.log_prefix);
		return NULL;
	}

	sso_expire(store);

	strlcpy(key.state, state, sizeof(key.state));
	e = htable_get(&store->pending->htable, sso_state_rehash(&key, NULL),
		       sso_state_cmp, &key);
	if (e == NULL) {
		oc_syslog(
			LOG_NOTICE,
			"%s: no pending authorization request for the presented state",
			store->p.log_prefix);
		return NULL;
	}

	sso_pending_del(store, e);
	return e;
}

int sso_login_complete(sso_store_st *store, const sso_key_data_st *kd,
		       sso_login_st *login, void *pool, char **token,
		       char **sso_token, unsigned int *handoff)
{
	*token = NULL;
	*sso_token = NULL;
	*handoff = login->handoff;

	if (sso_value_new(store, kd, store->p.token_label, login->token) < 0)
		goto fail;

	if (login->strap_dh_pubkey == NULL) {
		/* the embedded browser picks it out of a cookie */
		*token = talloc_strdup(pool, login->token);
	} else {
		/*
		 * A client which asked for an external browser cannot pick
		 * the value out of a cookie, so it is encrypted to the key
		 * it sent and handed back through a redirect to its local
		 * listener.
		 */
		*sso_token = sso_encrypt_for_client(
			store, pool, login->strap_dh_pubkey, login->token);
	}

	if (*token == NULL && *sso_token == NULL) {
		oc_syslog(LOG_ERR, "%s: cannot hand the token over",
			  store->p.log_prefix);
		goto fail;
	}

	/* nothing of the pending login is of use any more */
	talloc_free(login->priv);
	login->priv = NULL;

	login->expires = time(NULL) + store->p.claim_timeout;
	if (!sso_table_add(store->claims, login))
		goto fail;

	oc_syslog(LOG_INFO, "%s: browser login completed for '%s'",
		  store->p.log_prefix, login->username);
	return 0;

fail:
	talloc_free(*token);
	*token = NULL;
	talloc_free(*sso_token);
	*sso_token = NULL;
	talloc_free(login);
	return -1;
}

sso_login_st *sso_claim_take(sso_store_st *store, const sso_key_data_st *kd,
			     const char *token)
{
	sso_login_st key;
	sso_login_st *e;

	if (!sso_value_check(store, kd, store->p.token_label, token)) {
		oc_syslog(
			LOG_NOTICE,
			"%s: the presented token was not issued by this instance",
			store->p.log_prefix);
		return NULL;
	}

	sso_expire(store);

	strlcpy(key.token, token, sizeof(key.token));
	e = htable_get(&store->claims->htable, sso_claim_rehash(&key, NULL),
		       sso_claim_cmp, &key);
	if (e == NULL) {
		oc_syslog(LOG_NOTICE,
			  "%s: no completed login for the presented token",
			  store->p.log_prefix);
		return NULL;
	}

	sso_table_del(store->claims, e);
	return e;
}

static void hpke_put_be16(uint8_t *p, uint16_t v)
{
	p[0] = v >> 8;
	p[1] = v & 0xff;
}

/*
 * Encrypt a value to the client's key agreement key, in the form the
 * external browser expects: an ephemeral ECDH exchange over secp256r1, a
 * key derived with HKDF-SHA256, and AES-256-GCM. Returns the blob in
 * base64, or NULL on failure.
 */
static char *sso_encrypt_for_client(const sso_store_st *store, void *pool,
				    const char *pubkey_b64, const char *value)
{
	gnutls_pubkey_t peer = NULL;
	gnutls_privkey_t ours = NULL;
	gnutls_pubkey_t ours_pub = NULL;
	gnutls_datum_t peer_der = { NULL, 0 };
	gnutls_datum_t our_der = { NULL, 0 };
	gnutls_datum_t secret = { NULL, 0 };
	gnutls_cipher_hd_t cipher = NULL;
	uint8_t prk[HPKE_KEY_SIZE];
	uint8_t key[HPKE_KEY_SIZE];
	uint8_t iv[HPKE_IV_SIZE];
	uint8_t aead_tag[HPKE_AEAD_TAG_SIZE];
	gnutls_datum_t secret_d, prk_d, info_d, key_d, iv_d;
	uint8_t *ct = NULL;
	size_t ct_len = strlen(value);
	uint8_t *blob = NULL;
	size_t blob_len, pos;
	char *b64 = NULL;
	size_t b64_len;

	peer_der.data = talloc_size(pool, strlen(pubkey_b64));
	if (peer_der.data == NULL)
		goto cleanup;

	{
		size_t len = strlen(pubkey_b64);

		if (oc_base64_decode((uint8_t *)pubkey_b64, len, peer_der.data,
				     &len) == 0) {
			oc_syslog(LOG_NOTICE,
				  "%s: cannot decode the client key",
				  store->p.log_prefix);
			goto cleanup;
		}
		peer_der.size = len;
	}

	if (gnutls_pubkey_init(&peer) < 0)
		goto cleanup;

	if (gnutls_pubkey_import(peer, &peer_der, GNUTLS_X509_FMT_DER) < 0) {
		oc_syslog(LOG_NOTICE, "%s: cannot import the client key",
			  store->p.log_prefix);
		goto cleanup;
	}

	if (gnutls_privkey_init(&ours) < 0)
		goto cleanup;

	if (gnutls_privkey_generate(
		    ours, GNUTLS_PK_EC,
		    GNUTLS_CURVE_TO_BITS(GNUTLS_ECC_CURVE_SECP256R1), 0) < 0) {
		oc_syslog(LOG_ERR, "%s: cannot generate an ephemeral key",
			  store->p.log_prefix);
		goto cleanup;
	}

	if (gnutls_privkey_derive_secret(ours, peer, NULL, &secret, 0) < 0) {
		oc_syslog(LOG_ERR, "%s: key agreement failed",
			  store->p.log_prefix);
		goto cleanup;
	}

	if (secret.size != HPKE_KEY_SIZE)
		goto cleanup;

	secret_d.data = secret.data;
	secret_d.size = secret.size;
	prk_d.data = prk;
	prk_d.size = sizeof(prk);

	if (gnutls_hkdf_extract(GNUTLS_MAC_SHA256, &secret_d, NULL, prk) < 0)
		goto cleanup;

	info_d.data = (unsigned char *)"AC_ECIES";
	info_d.size = sizeof("AC_ECIES") - 1;

	if (gnutls_hkdf_expand(GNUTLS_MAC_SHA256, &prk_d, &info_d, key,
			       sizeof(key)) < 0)
		goto cleanup;

	if (gnutls_rnd(GNUTLS_RND_NONCE, iv, sizeof(iv)) < 0)
		goto cleanup;

	ct = talloc_size(pool, ct_len);
	if (ct == NULL)
		goto cleanup;
	memcpy(ct, value, ct_len);

	key_d.data = key;
	key_d.size = sizeof(key);
	iv_d.data = iv;
	iv_d.size = sizeof(iv);

	if (gnutls_cipher_init(&cipher, GNUTLS_CIPHER_AES_256_GCM, &key_d,
			       &iv_d) < 0)
		goto cleanup;

	if (gnutls_cipher_encrypt(cipher, ct, ct_len) < 0)
		goto cleanup;

	if (gnutls_cipher_tag(cipher, aead_tag, sizeof(aead_tag)) < 0)
		goto cleanup;

	if (gnutls_pubkey_init(&ours_pub) < 0)
		goto cleanup;

	if (gnutls_pubkey_import_privkey(ours_pub, ours, 0, 0) < 0)
		goto cleanup;

	if (gnutls_pubkey_export2(ours_pub, GNUTLS_X509_FMT_DER, &our_der) < 0)
		goto cleanup;

	/* the marker, then four tag-length-value records */
	blob_len = 2 + (4 + our_der.size) + (4 + sizeof(aead_tag)) +
		   (4 + ct_len) + (4 + sizeof(iv));

	blob = talloc_size(pool, blob_len);
	if (blob == NULL)
		goto cleanup;

	pos = 0;
	hpke_put_be16(blob + pos, 0x0001);
	pos += 2;

	hpke_put_be16(blob + pos, HPKE_TAG_PUBKEY);
	hpke_put_be16(blob + pos + 2, our_der.size);
	memcpy(blob + pos + 4, our_der.data, our_der.size);
	pos += 4 + our_der.size;

	hpke_put_be16(blob + pos, HPKE_TAG_AEAD_TAG);
	hpke_put_be16(blob + pos + 2, sizeof(aead_tag));
	memcpy(blob + pos + 4, aead_tag, sizeof(aead_tag));
	pos += 4 + sizeof(aead_tag);

	hpke_put_be16(blob + pos, HPKE_TAG_CIPHERTEXT);
	hpke_put_be16(blob + pos + 2, ct_len);
	memcpy(blob + pos + 4, ct, ct_len);
	pos += 4 + ct_len;

	hpke_put_be16(blob + pos, HPKE_TAG_IV);
	hpke_put_be16(blob + pos + 2, sizeof(iv));
	memcpy(blob + pos + 4, iv, sizeof(iv));

	b64_len = BASE64_ENCODE_RAW_LENGTH(blob_len) + 1;
	b64 = talloc_size(pool, b64_len);
	if (b64 == NULL)
		goto cleanup;

	oc_base64_encode((char *)blob, blob_len, b64, b64_len);

cleanup:
	if (cipher)
		gnutls_cipher_deinit(cipher);
	if (ours_pub)
		gnutls_pubkey_deinit(ours_pub);
	if (ours)
		gnutls_privkey_deinit(ours);
	if (peer)
		gnutls_pubkey_deinit(peer);
	gnutls_free(secret.data);
	gnutls_free(our_der.data);
	talloc_free(ct);
	talloc_free(blob);
	talloc_free(peer_der.data);

	return b64;
}

#endif /* SUPPORT_SSO_BROWSER */
