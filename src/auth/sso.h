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
#ifndef OC_AUTH_SSO_H
#define OC_AUTH_SSO_H

#include <stdbool.h>
#include <stdint.h>
#include <time.h>
#include <ccan/list/list.h>
#include "vpn.h"
#include "sec-mod.h"
#include "common/hmac.h"

/*
 * The browser login of the authentication methods which offer one (OIDC
 * with mode=browser): the requests waiting for the browser to come
 * back, and the completed logins waiting for the client to claim them.
 *
 * A login is created when the client is handed the login URL. It is named
 * by its state, which travels through the browser and the identity provider,
 * and waits in the pending table until the provider's answer takes it. Once
 * the method has established the identity, the login moves to the claim
 * table under a fresh token, handed only to the browser which completed it,
 * which the client presents once to open its session.
 *
 * The state and the token are the index of the sec-mod instance which holds
 * the login, a random value and a tag, hex encoded. The browser and the
 * client may reach the server from different addresses, and so be served by
 * workers talking to different instances, which use the index to reach the
 * right one. The value comes back through a worker, which is not trusted, so
 * the tag authenticates it with a key only main and the sec-mod instances
 * have (REQ-GEN-SEC-003): it is the HMAC of the label of the kind of value,
 * the index and the random value, truncated to the method's tag size. The
 * label keeps a state from being presented as a token.
 */

/* The defaults of a method which does not set its own. */
#define SSO_DEFAULT_LOGIN_TIMEOUT (600)
/*
 * Every login URL handed out creates a pending login, before anything is
 * known about the client, so their number is bounded: overall, and per
 * address so that one client cannot take them all. The per-address limit
 * allows for many users behind one NAT address.
 */
#define SSO_DEFAULT_MAX_PENDING (1024)
#define SSO_DEFAULT_MAX_PENDING_PER_IP (32)
/* How long a completed login waits for the client to claim it. The client
 * does so as soon as the browser leg is over, so it can be short. */
#define SSO_CLAIM_TIMEOUT (60)

/* the largest random part and tag a method may choose */
#define SSO_RANDOM_MAX (32)
#define SSO_VALUE_MAX                                                        \
	((SEC_MOD_INSTANCE_INDEX_SIZE + SSO_RANDOM_MAX + HMAC_DIGEST_SIZE) * \
		 2 +                                                         \
	 1)

typedef struct sso_params_st {
	/* prefixes the log messages, e.g. "ocserv-oidc" */
	const char *log_prefix;
	/* the labels of the two kinds of value */
	const char *state_label;
	const char *token_label;
	/* bytes of randomness and of tag in a value; at most SSO_RANDOM_MAX
	 * and HMAC_DIGEST_SIZE */
	unsigned int random_size;
	unsigned int tag_size;
	/* seconds a pending login waits for the provider's answer, and a
	 * completed one for the client */
	int login_timeout;
	int claim_timeout;
	/* pending logins overall and per client address */
	int max_pending;
	int max_pending_per_ip;
} sso_params_st;

typedef struct sso_login_st {
	/* position in its table's list, which is in order of expiry */
	struct list_node list;
	/* the client which asked for the login URL, a bare numeric address or
	 * "unknown"; pending logins are counted per address */
	char remote_ip[MAX_IP_STR];
	char state[SSO_VALUE_MAX];
	char token[SSO_VALUE_MAX];
	time_t expires;
	char username[MAX_USERNAME_SIZE];
	char **groups;
	unsigned int groups_size;
	/* the client's key agreement key, when it asked for an external
	 * browser; the token is encrypted to it */
	char *strap_dh_pubkey;
	/* what the method keeps with a pending login, allocated under it */
	void *priv;
} sso_login_st;

typedef struct sso_store_st sso_store_st;

/* Exits on allocation failure, as it is only called at start up. */
sso_store_st *sso_store_new(void *pool, const sso_params_st *params);
void sso_store_free(sso_store_st *store);

/*
 * Create a pending login for the client at remote_ip, within the limits.
 * The entry stays owned by the store; NULL on failure.
 */
sso_login_st *sso_login_start(sso_store_st *store, const sso_key_data_st *kd,
			      const char *remote_ip,
			      const char *strap_dh_pubkey);

/* Drop a pending login whose start could not be completed. */
void sso_login_abort(sso_store_st *store, sso_login_st *login);

/*
 * Take the pending login named by state out of the store, whatever the
 * outcome of the login, so that a state serves one answer at most. The
 * caller owns the entry. NULL when the state was not issued by this
 * instance or names no pending login.
 */
sso_login_st *sso_login_take(sso_store_st *store, const sso_key_data_st *kd,
			     const char *state);

/*
 * Remember the identity the method has recorded in login under a fresh
 * token, and hand the token out in the one form the browser needs: in the
 * clear for an embedded browser, or only encrypted to the client's key for
 * an external one. Takes ownership of login, which is freed on failure.
 */
int sso_login_complete(sso_store_st *store, const sso_key_data_st *kd,
		       sso_login_st *login, void *pool, char **token,
		       char **sso_token);

/*
 * Take the completed login named by token. The caller owns the entry. A
 * token is never accepted twice.
 */
sso_login_st *sso_claim_take(sso_store_st *store, const sso_key_data_st *kd,
			     const char *token);

#endif /* OC_AUTH_SSO_H */
