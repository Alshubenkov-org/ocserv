Using RADIUS with ocserv
========================

RADIUS support requires radcli 2.0.4 or later.
In `ocserv.conf`, the `config=` argument of `auth = "radius[...]"` or
`acct = "radius[...]"` points to a radcli configuration file, typically
`/etc/radcli/radiusclient.conf`. Set the server addresses (`authserver` and
`acctserver`), credentials, `radius_timeout` (seconds) and `radius_retries`
in that file. Select the transport with `serv-type` (`udp`, `tcp`, `tls`
or `dtls`). With radcli 2.0.4,
asynchronous requests use only the first entry in the selected server list.

Set `nas-ip` and `nas-identifier` independently in each radcli configuration.
A radcli identifier takes precedence over ocserv's `nas-identifier=`.
Without `nas-ip`, a direct connection reports the local IPv4 or IPv6
address of the accepted VPN connection alongside any configured identifier.

With `listen-proxy-proto = true` (for example, behind HAProxy), ocserv
has no session-local address. Without `nas-ip`, it sends only the configured
identifier or, if none is set, the system hostname as `NAS-Identifier`.
Choose a unique identifier if several hosts share a hostname.

When upgrading from legacy radcli, set `nas-ip` in both the authentication
and accounting configurations if your policies or accounting database
require an address behind a proxy. The RADIUS bind address and route to
the server no longer determine the NAS address.

radcli provides a built-in dictionary. Omit the `dictionary` line if you
only need standard attributes. To add site or vendor attributes, point
`dictionary` at a file containing the extensions. For example,

```
dictionary      /etc/radcli/dictionary.local
servers         /etc/radcli/servers
```

For UDP and TCP, radcli reads the shared secret from `servers` when sending
a request if the server entry does not specify one. Keep this file readable while
ocserv is running. If it is missing, sec-mod still starts but requests
that need the file fail locally until it is restored.

Since version 1.0.0, ocserv omits `NAS-Port`. Older versions used the worker
PID, which changed on reconnect. If your FreeRADIUS `acct_unique` section
uses `NAS-Port`, remove it from the attributes used to identify a session.

Ocserv configuration
====================

For authentication the following line should be enabled.
```
auth = "radius[config=/etc/radcli/radiusclient.conf,groupconfig=true]"
```

Check the ocserv manpage for the meaning of the various options
such as groupconfig.

To enable accounting, use
```
acct = "radius[config=/etc/radcli/radiusclient.conf]"
```

and modify the following option to the time (in
seconds), that accounting information should be reported.
```
stats-report-time = 360
```

That value will be overridden by Acct-Interim-Interval if sent
by the server.

## Capacity and accounting delivery

Each virtual host in each sec-mod process has separate limits of 256
outstanding requests for RADIUS authentication and 256 for accounting. A
login fails immediately if all authentication slots are busy. With IP
banning enabled, a failed login adds `ban-points-wrong-password` even
when RADIUS times out, the transport fails or all slots are busy. RADIUS
retransmissions do not add extra points. Established VPN sessions and users
entering a second factor between challenges leave those slots available.

When RADIUS accounting is enabled, a new session needs an acknowledged
Accounting Start before admission. Each sec-mod can wait for up to 256
session opens across all virtual hosts combined. At that limit a new
Start fails admission even if its virtual host has free RADIUS slots.
If all accounting slots for the virtual host are busy, Start also
fails admission, and ocserv drops and logs any Interim-Update or Stop it
cannot submit. Interim reports carry cumulative counters. A dropped Stop
has no later report to replace it, and ocserv does not queue it for delivery.
Each Stop is attempted once, including on ordinary client disconnect.
During normal operation ocserv waits one configured RADIUS timeout for its reply.

On shutdown each sec-mod process gives all its open sessions a shared
three-second window for final Stops, including connection setup or recovery.
It sends no Interim-Updates or RADIUS retries during that window. A Stop
can be lost if the server is unreachable, the deadline expires or no slot
is available.

## Session lifetime

With persistent cookies disabled, an explicit user disconnect ends the
accounting session when the last connection closes. A network disconnect
can leave a session available for reconnection until
`cookie-timeout` expires. On shutdown, sec-mod preserves the recorded
termination cause for a retained session. A successful reconnect clears the
previous cause. If there is no current cause, shutdown reports `Lost-Service`.

The `Acct-Session-Time` reported is the wall-clock lifetime of the logical
session: the time from the initial authentication to the last activity of
the session. A single logical session spans all reconnections performed
under the same cookie (e.g. roaming, DTLS rekey, or a brief link loss), so
an idle gap between such reconnections is included in `Acct-Session-Time`.
The value is bounded by `session-timeout` (the session is torn down once it
is reached), and any idle gap that can be folded in is bounded by
`cookie-timeout`, after which a fresh authentication starts a new accounting
session. If a disconnected session remains retained until server shutdown, its
final Stop keeps the duration captured at disconnect and does not include the
subsequent cookie-retention interval.


Dictionary
==========

### Migrating an existing dictionary

Check the radcli configuration used by each `auth` and `acct` entry before
upgrading. Both backends load the built-in dictionary first. If radcli
rejects an external definition, ocserv fails to start. It no longer retries
with just the external dictionary.

Remove copies of standard `ATTRIBUTE` and `VALUE` entries from the external
file. Keep any local attributes and vendor definitions you need. See
[`tests/data/radiusclient/dictionary`](../tests/data/radiusclient/dictionary)
for an example that adds Microsoft DNS servers and Roaring Penguin rate
limits. If you have no extensions left, remove the `dictionary` line from
the radcli configuration.

For example, older files may call attribute 5 `NAS-Port-Id`. radcli uses
`NAS-Port` for 5 and `NAS-Port-Id` for 87. Other conflicts include declaring
`Login-LAT-Port` as an integer instead of text and naming accounting
status 3 `Alive` instead of `Interim-Update`. For compatible legacy
types, such as `string` for `User-Name`, radcli keeps the built-in type.

### Attribute reference

The following list describes attributes used by ocserv. Standard entries
are already built in and need no local definition.

```
#	Standard attributes
ATTRIBUTE	User-Name		1	text
ATTRIBUTE	User-Password		2	string encrypt=User-Password
ATTRIBUTE	Framed-Protocol		7	enum
ATTRIBUTE	NAS-Identifier		32	text
ATTRIBUTE	Acct-Input-Octets	42	integer
ATTRIBUTE	Acct-Output-Octets	43	integer
ATTRIBUTE	Acct-Session-Id		44	text
ATTRIBUTE	Acct-Input-Gigawords	52	integer
ATTRIBUTE	Acct-Output-Gigawords	53	integer
ATTRIBUTE	Acct-Interim-Interval	85	integer
ATTRIBUTE	Connect-Info		77	text


###########################
#	IPv4 attributes   #
###########################

# sets local IPv4 address in link:
ATTRIBUTE	NAS-IP-Address		4	ipaddr
# sets remote IPv4 address in link:
ATTRIBUTE	Framed-IP-Address	8	ipaddr
ATTRIBUTE	Framed-IP-Netmask	9	ipaddr

# sets routes (quite a kludge as it requires to have
# a CIDR string)
ATTRIBUTE	Framed-Route		22	text

# There are two ways to set a group, either in the
# format "OU=group1;group2" or by a single group name
# in the attribute. It is possible to specify multiple
# groups in separate class attributes.
# The separator used in the OU= format defaults to ';' and can
# be changed via the group-separator option (accepted values:
# 'semicolon', 'comma'). For example, to use comma-separated
# groups as sent by Freeradius:
#   auth = "radius[config=...,group-separator=comma]"
# Note that this works only when groupconfig is set to
# true, and if the groups sent by the server are made known
# to ocserv, via the select-group config variable.
ATTRIBUTE	Class			25	string

# sets DNS servers
VENDOR Microsoft 311

BEGIN-VENDOR Microsoft

ATTRIBUTE	MS-Primary-DNS-Server 	28 	ipaddr
ATTRIBUTE 	MS-Secondary-DNS-Server 29 	ipaddr

END-VENDOR Microsoft


############################
#	IPv6 attributes    #
############################

# sets local IPv6 address in link:
ATTRIBUTE	NAS-IPv6-Address	95	ipv6addr

# sets remote IPv6 subnet in link:
ATTRIBUTE	Delegated-IPv6-Prefix	123	ipv6prefix

# sets remote IPv6 address in link:
ATTRIBUTE	Framed-IPv6-Address	168	ipv6addr

# sets DNS servers
ATTRIBUTE	DNS-Server-IPv6-Address	169	ipv6addr

# Sets IPv6 routes
ATTRIBUTE	Framed-IPv6-Prefix	97	ipv6prefix
ATTRIBUTE	Framed-IPv6-Route	99	text


############################
#	Traffic shaping    #
############################

VENDOR Roaring-Penguin 10055

BEGIN-VENDOR Roaring-Penguin

# tx speed limit in kb/s
ATTRIBUTE	RP-Upstream-Speed-Limit		1	integer
# rx speed limit in kb/s
ATTRIBUTE	RP-Downstream-Speed-Limit	2	integer

END-VENDOR Roaring-Penguin

```
