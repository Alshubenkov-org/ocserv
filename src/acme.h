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
#ifndef ACME_H
#define ACME_H

#include <config.h>
#include <ev.h>
#include <gnutls/gnutls.h>
#include <stdbool.h>

/* the helper, ocserv-acme, ends itself after this many seconds */
#define ACME_HELPER_TIMEOUT 600
/* the largest certificate chain, in PEM, that is installed */
#define ACME_MAX_CHAIN (60 * 1024)
/* the acmeIdentifier extension of a tls-alpn-01 certificate (RFC 8737) */
#define ACME_OID_IDENTIFIER "1.3.6.1.5.5.7.1.31"

struct main_server_st;
struct vhost_cfg_st;
struct worker_st;

#ifdef SUPPORT_ACME
/* Registers the vhosts that set acme-url and schedules their first check */
void acme_init(struct main_server_st *s, struct ev_loop *loop);

/* Starts the ACME helper for a registered vhost whose certificate is due,
 * unless one is running */
void acme_check(struct main_server_st *s);

/* helper: confines the process to the system calls it needs, where the
 * server was built with seccomp. Returns zero when it is confined */
int acme_disable_system_calls(void);

/* The file, allocated on pool, that holds the certificate answering the
 * tls-alpn-01 validation of domain while that validation is in progress */
char *acme_challenge_file(void *pool, const char *state_dir,
			  const char *domain);

/* worker: loads the challenge certificate of the vhost, if one is pending */
void acme_challenge_load(struct vhost_cfg_st *vhost);

/* worker: lets the handshake of session answer a pending challenge */
void acme_challenge_arm(struct worker_st *ws, gnutls_session_t session);

/* worker: whether the handshake of session answered a challenge */
bool acme_challenge_served(gnutls_session_t session);
#else
static inline void acme_init(struct main_server_st *s, struct ev_loop *loop)
{
}

static inline void acme_check(struct main_server_st *s)
{
}

static inline void acme_challenge_load(struct vhost_cfg_st *vhost)
{
}

static inline void acme_challenge_arm(struct worker_st *ws,
				      gnutls_session_t session)
{
}

static inline bool acme_challenge_served(gnutls_session_t session)
{
	return false;
}
#endif /* SUPPORT_ACME */

#endif /* ACME_H */
