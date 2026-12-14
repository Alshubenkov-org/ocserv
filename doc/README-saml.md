# Using ocserv with SAML authentication

ocserv can authenticate users against a SAML 2.0 identity provider through the browser login of the Cisco AnyConnect "sso-v2" protocol, the same login the OpenID Connect `mode=browser` offers (see [README-oidc.md](README-oidc.md)).

```
auth = "saml[socket=/run/ocserv-samld/ocserv-samld.sock,user=ocserv-samld]"
```

SAML support needs GnuTLS 3.8.2 or later, for the external browser described in README-oidc.md, and the AnyConnect compatibility (`-Danyconnect-compat`, on by default), and is enabled at build time with `-Dsaml-auth=enabled`.

## ocserv-samld

ocserv parses no SAML. Everything SAML is done by **ocserv-samld**, a separate unprivileged daemon reached over a unix socket: it builds the `AuthnRequest` the browser carries to the identity provider, and verifies the assertion that comes back — the XML signature against the provider's configured certificate, the status, the audience, the recipient and destination, the validity window, that it answers the request it was issued for, and that it has not been presented before. ocserv only carries the two across and keeps the login in the security module between them. This keeps an XML parser and signature verification out of ocserv entirely, out of the internet-facing worker in particular.

ocserv-samld is maintained at https://github.com/alxrxs/ocserv-samld, where its configuration and its wire protocol (`PROTOCOL.md`) are documented. Run it under a user of its own, with its socket reachable by root alone (mode `0600`, owned by that user): only the ocserv process that authenticates, which runs as root, talks to it. Never give the group ocserv's workers run as (`run-as-group`) access to it — they face the network and are assumed compromisable, and one that could reach the socket could ask for verdicts and spend the replay protection of every assertion it carries. ocserv needs nothing else of the daemon.

## The login

1. A client asks to log in. The security module creates a pending login, named by a state that authenticates the sec-mod instance holding it, and asks ocserv-samld (`op: start`) for the URL of the identity provider's login, with the state as its RelayState. ocserv-samld returns the URL, carrying an unsigned `AuthnRequest` in the HTTP-Redirect binding, and the ID of that request, which the security module keeps with the login.
2. The client opens the URL in a browser and the user logs in at the provider.
3. The provider posts the assertion and the RelayState to `https://<server>/+CSCOE+/saml/sp/acs`, the HTTP-POST binding. The worker passes both to the security module, which takes the pending login named by the RelayState — so that a login is completed at most once — and asks ocserv-samld (`op: validate`) to verify the assertion as the answer to the request kept with the login.
4. On success the security module stores the user name, and the group ocserv-samld found in the assertion, under a fresh token, which only the browser that completed the login receives: in a cookie for an embedded browser, or encrypted to the client's key for an external one. In the latter case the final page sends the browser on after a second, to the client's URL scheme on iOS and Android or to its local listener on a desktop. The mobile clients use the external browser when they send their key, as README-oidc.md describes. The client presents the token once to open its session.

A `SAMLResponse` is passed on without any line wrapping the provider added. An assertion ocserv-samld verifies and refuses scores `ban-points-wrong-password` against the client's address, as each one costs it a verification. Nothing else is scored: a post whose RelayState names no pending login costs the security module only an HMAC, and Chrome on Android posts the provider's answer a second time after a login, with the RelayState already spent.

Whatever ocserv-samld answers, only a reply which is exactly one of its documented shapes, with `ok: true`, completes a login. An unreachable daemon, a timeout, or a reply ocserv does not recognise refuses it. The user name and the group are held to letters, digits and `. _ - @`, with no leading `.` or `-` and no `..`, as they select `config-per-user` and `config-per-group` files.

Every client is offered this login, as SAML has no other: the Cisco iOS client does not announce `single-sign-on-v2`, yet runs the login it is handed.

## Signing out

When the user disconnects, the Cisco clients open the sign-out the login form names, `/+CSCOE+/saml/sp/logout`, in a browser. When ocserv-samld is configured with the provider's SingleLogoutService (`idp_slo_url`), the session at the provider ends too, as a Cisco headend with a sign-out URL does:

1. With the assertion, ocserv-samld returns a logout hint: what a `LogoutRequest` names, the NameID and the session index. The worker gives it to the browser in a cookie sent only to the sign-out, for a day, and never at another site's behest (`SameSite=Strict`), as it signs the user out of the provider.
2. When the browser opens the sign-out, the worker hands the hint to the security module, which asks ocserv-samld (`op: logout`) for the URL of the provider's sign-out, carrying an unsigned `LogoutRequest` in the HTTP-Redirect binding, and the browser is sent there; the cookie is cleared.
3. The provider ends the session and sends the browser back to the sign-out with its `LogoutResponse`, which ends on the page saying the user is signed out. The provider must be told that URL as the service provider's single logout service for the HTTP-Redirect binding, which the `LogoutRequest` uses; with camouflage, with the secret as its first query parameter, as for the assertion consumer. A post to the sign-out is accepted as well.

A request from the provider -- its answer, or a sign-out of its own -- only ever ends on that page, as ocserv answers no `LogoutRequest`. A provider should therefore not send its other services' sign-outs through ocserv: in Keycloak, the client has "Front channel logout" off, and no "Logout Service POST Binding URL", without which Keycloak makes no server-side sign-out call to ocserv either; "Force POST binding" is off, so that its answer follows the request's binding, while the assertion still comes by the binding the `AuthnRequest` names.

The hint comes back from the browser and is not trusted: ocserv holds it to the base64url alphabet, and ocserv-samld refuses anything it could not have given. The `LogoutRequest` built from it is unsigned, so it is one anybody holding the hint could send the provider, and a provider which ends a session by its `SessionIndex` alone (Keycloak does, for a browser without its cookies) makes the hint a capability to sign the user out while the session lasts. It is kept where only the user's browser has it: `HttpOnly` and sent only to the sign-out, and it is logged only with the request headers at the `sensitive` debug level, as cookies are. `SameSite=Strict` is per site, not per origin, so a page of another origin of the same site can still open the sign-out in the user's browser and sign them out of the provider.

Without `idp_slo_url` the sign-out ends on that page directly, and the session at the provider outlives the VPN's, so the next login may complete without a prompt. ocserv-samld's `force_authn` has the provider authenticate the user on every login instead, whatever session it holds.

## Configuration

| Suboption | Default | Meaning |
|-----------|---------|---------|
| `socket` | `/run/ocserv-samld/ocserv-samld.sock` | The socket of ocserv-samld; an absolute path |
| `user` | none | The account ocserv-samld runs as. Each connection is checked against it, and one to a daemon running as anyone else is refused. Without it, ocserv refuses a socket in a directory others can write to |
| `timeout` | 5 | Seconds to wait for ocserv-samld, 1 to 60. The security module serves every login from one process, so this bounds how long a stalled daemon can hold it |
| `login-timeout` | 600 | Seconds a login may take at the provider, at most 86400 |
| `max-pending` | 1024 | Pending logins overall, at most 1000000 |
| `max-pending-per-ip` | 32 | Pending logins per client address, at most 1000000 |

Only one OpenID Connect or SAML method can be configured on a virtual host, whether in 'auth' or in 'enable-auth', and a virtual host without an 'auth' of its own does not inherit a SAML method from the default one: the assertion consumer URL ocserv-samld's requests name leads back to a single host, so each virtual host offering SAML needs an ocserv-samld of its own.

## Configuring the identity provider

Register ocserv as a service provider with:

- the assertion consumer service `https://<server>/+CSCOE+/saml/sp/acs`, with the HTTP-POST binding;
- the entity ID configured in ocserv-samld (`sp_entity_id`);
- signed assertions. The `AuthnRequest` is not signed, which the HTTP-Redirect binding allows; what the login rests on is the signed assertion and its binding to the request. Providers which require signed requests by default must have that turned off for ocserv (in Keycloak, the client's "Client signature required").

To place users in a group, have the provider send their groups in an attribute and configure ocserv-samld to return the one it allows (`group_from`, `groups`). The session is placed in that group, and a client asking for another one is refused.

## Camouflage

SAML works with 'camouflage' enabled. The assertion consumer is then only answered with the secret as the first query parameter of its URL, so the `acs_url` configured in ocserv-samld, and registered with the provider, must carry it: `https://<server>/+CSCOE+/saml/sp/acs?<secret>`. The browser is sent on to the final page with the secret as well.

## Message size

An assertion travels from the worker to the security module in one message. A provider including a directory account's group membership produces assertions well above 16 KiB, so with SAML enabled ocserv raises `MAX_MSG_SIZE`, its bound on every internal message, to 128 KiB, and accepts a `SAMLResponse` up to `SAML_RESPONSE_MAX` (`MAX_MSG_SIZE` less 2 KiB).

## Availability

The security module is single threaded, and each login costs it two calls to ocserv-samld, each bounded by `timeout`, as each OpenID Connect login costs it a request to the provider's token endpoint. The pending-login limits bound how many logins can be under way, not how fast they are attempted; a failed assertion post scores against the client's address, which bounds how fast one client can make the module verify assertions. Keep ocserv-samld on the same host and `timeout` short: a daemon which accepts connections but stalls delays every authentication, including other users' reconnections, until it times out.
