# Intro

To enforce isolation between clients and with the authenticating process,
ocserv consists of 3 components; the main process, the security module and
the worker processes. The following sections describe the purpose and tasks
assigned to each component, and the last section describes the communication
protocol between them. Virtual hosts that use ACME add a fourth
component, the `ocserv-acme` program and the client it runs.

For normative, testable requirements derived from this design and from the
current implementation, see [`doc/requirements/`](requirements/README.md).
This document explains *how* ocserv works; `doc/requirements/` states *what
must hold*.


# VPN overview

```mermaid
flowchart LR
    user[user]

    subgraph root["root privileges"]
        subgraph ms_box["main server"]
            ms((main))
            ms_tun[TUN device & IP allocation]
            ms_priv[Execute up/down scripts]
            ms_tls[Notifies sec-mod of user session start/stop]
        end
        subgraph sm_box["security module"]
            sm((sec-mod))
            sm_auth[PAM / password auth]
            sm_key[Private key operations]
            sm_stats["Session statistics (e.g., Radius)"]
        end
    end

    subgraph wp_box["worker (isolated · one per client)"]
        wp((worker))
        wp_auth[HTTPS username/password auth]
        wp_cert[HTTPS certificate auth]
        wp_cookie[HTTPS cookie auth]
        wp_tls[TLS / DTLS tunneling]
    end

    ms <-- "session start/stop" --> sm
    wp -- "HTTPS cookie auth + TUN req" --> ms
    ms <-- "TUN/UDP socket, set MTU,<br>TLS resumption data" --> wp
    wp <-- "privkey sign/decrypt,<br>session stats" --> sm
    sm <-- "user auth,<br>HTTPS cookie" --> wp
    wp <--> user
```

## The main process

The main component consists of the process which is tasked to:

 * Listen for incoming TCP connections and fork/exec a new worker process
   to handle it. - See main.c

 * State is passed between main process and worker via an environment
   variable.

 * Listen for incoming UDP "connections" and forward the packet stream
   to the appropriate worker process. - See main.c

 * Create and forward to workers with an authenticated user a dedicated
   tun device. - See AUTH_COOKIE_REQ message handling.

 * Keep track of all connected users. - See the proc_st list in main.h

 * Execute any privileged operations that cannot be handled by worker
    processes (e.g., change the MTU in a tun device) - See main-misc.c

 * Execute any operations that require state for the worker processes,
    e.g., store TLS session data for resumption - See main-misc.c


## The security module process

The security module component consists of a process which keeps all
sensitive data (e.g., private keys, PAM state), that should not be leaked to
a worker process. It is separate from main to ensure that no such data are
leaked during a fork(). It handles:

 * TLS authentication (i.e., private key decryption and signing). That is
   it operates as a 'software security module' for the worker processes to
   use the private key used for TLS without accessing it. - See
   SM_CMD_SIGN/DECRYPT message handling in sec-mod.c.

 * Username/password authentication. That is a worker process needs to
   communicate with the security module the client username/password and
   get a cookie (ticket) to be considered as logged in by the main process.
   The username/password authentication includes GSSAPI authentication.
   For this exchange see the SM_CMD_AUTH_* message handling.

 * Partial certificate authentication. A user certificate received by the
   worker process, is verified by it, and on its SM_CMD_AUTH_INIT message
   it indicates the verification status. The security module approves,
   and performs any other authentication method necessary.

 * Gatekeeper for accounting information keeping and reporting. That is
   currently closely related to radius accounting. The security module
   receives periodically accounting data from the workers and forwards the
   data to the radius accounting server. See the SM_CMD_CLI_STATS message
   handling.

 * Gatekeeper for new user sessions. The security module assigns a session
   ID (SID) to all connecting users. When the main process receives a request
   to resume a session with a SID from a worker process, it will notify the
   security module which keeps the authentication state. The security module
   will return any additional user configuration settings (received via radius
   or per-user config file) - See SM_CMD_AUTH_SESSION_OPEN and SM_CMD_AUTH_SESSION_CLOSE
   message handling.

Currently it seems we require quite an amount of communication between the
main process and the security module. That may affect scaling. If that
occurs it may be possible to exec() the worker process, to ensure there
is no shared memory with main, and transfer some of the sec-mod tasks
directly to main (e.g., accounting information, and remove SESSION_OPEN
and SESSION_CLOSE messages).


## The worker processes

The worker processes perform the TLS handshake, and HTTP exchange for
authentication. After that they simply act as bridge between the tun
device and the client. The tasks handled are:

 * TLS authentication. Perform the TLS key exchange, and when needed verify
   the client certificate.

 * Bridge user authentication with the security module.

 * Forward the cookie received by the security module to main to obtain a
   tun device.

 * Establish a DTLS channel. When a client initiates a UDP session with
   main, that session is connected and forwarded to the worker. The worker
   establishes a DTLS channel over that.

 * Bridge the tun device with the TLS and DTLS channels.


## The ACME helper (ocserv-acme)

A virtual host that sets `acme-url` has its certificate obtained and
renewed from an ACME certificate authority (RFC 8555). Such a vhost sets
no `server-cert`: its certificate is kept in `acme-state-dir`.

The name is validated with the tls-alpn-01 challenge (RFC 8737). In it the
certificate authority itself opens a TLS connection to port 443 of the
name it is asked to certify, offers the ALPN protocol `acme-tls/1`, and
expects in the handshake a self-signed certificate that carries a value
derived from a token it has handed out. That port is the server's own,
where connections are handled by the workers, so it is a worker that
presents that certificate. No other port and no web server is involved,
and the server keeps serving its clients meanwhile.

Everything else that is specific to ACME is in two programs outside main:

 * `ocserv-acme`, the acme installer. Main starts it once (fork and exec)
   when the server starts, and only if some vhost sets `acme-url`, and
   passes it the ACME settings of all such vhosts in one message
   (`ACME_STARTUP`). It runs for as long as the server does and sleeps most
   of that time. It keeps the privileges of main, never opens a network
   connection and is not linked with the HTTP and JSON libraries. It:

   * creates `acme-state-dir` when it is missing, and reads or creates the
     ACME account key in it;

   * asks the security module for the public key of the `server-key` of
     each of its vhosts;

   * looks at the certificate stored for each of its vhosts when it
     starts and every 15 minutes after that, and requests a certificate
     for a vhost when none is stored yet, or the stored one is for
     another key, lacks a name of `acme-requested-domain`, or is in the
     last third of its lifetime;

   * runs the acme client (below) to request a certificate, one request
     at a time, and serves the only two things the acme client can ask
     for: to put in place or remove a tls-alpn-01 challenge certificate,
     and to install the issued certificate chain;

   * ends an acme client that exceeds its time limit, removes any
     challenge certificate once the acme client has ended, and after a
     failure waits before the next request for that vhost (one hour,
     doubled up to a day);

   * tells main when it has installed a certificate (`ACME_INSTALLED`).

 * `ocserv-acme-client`, the acme client. The acme installer runs it (fork
   and exec) for one request of one vhost, and it is the only process
   that talks to the certificate authority. Before it does, it changes to
   `run-as-user` and `run-as-group`, gives up the ability to create
   processes and to be traced and, with `isolate-workers`, confines its
   system calls as a worker does. It is given the account key and the
   public key of the vhost, never `server-key`: the
   signatures on the certificate request and on the challenge certificate
   are made by the security module over its signing socket, the way a
   worker's TLS handshake is signed. A `server-key` kept in a PKCS #11
   token is therefore used where it is.

The acme installer treats the acme client as untrusted, since the acme
client parses the answers of a remote server. A challenge certificate is
stored only if it is a single certificate for a name of
`acme-requested-domain`, has the public key of the vhost and carries the
acmeIdentifier extension. An issued chain is installed only if it loads
the way the server loads a certificate chain, has that same public key
and names every `acme-requested-domain`. It is written to a temporary
file in `acme-state-dir` and moved into place. The files are owned by the
user ocserv was started as, so neither the acme client nor a worker,
which share `run-as-user`, can alter them.

The administrator provides the `server-key` of such a vhost as for any
other, as a file or as a PKCS #11 URL, and nothing else: there is no
certificate to create before the first start. `acme-url` together with
`server-cert`, or with more than one `server-key`, is refused when the
configuration is checked.

As such a vhost has no certificate to take the public key from, the
security module derives it from the `server-key` it has loaded. That is
possible for a key in a file. For a key in a PKCS #11 token it is
possible when the key is RSA, or when the token also holds the public key
object or a certificate of that key. Where it is not possible, which
includes a key in a TPM, the vhost cannot use ACME: the security module
says so and ends, as it does for a `server-key` it cannot load, and the
server does not start.

Until its first certificate is issued the vhost has none. The server
starts nevertheless: main and the workers load such a vhost without a
certificate, and a TLS handshake for it fails, except the one of the
validation, which is answered with the challenge certificate. Other
vhosts are not affected. No placeholder certificate is made meanwhile, as
a client could only be asked to accept a certificate it cannot verify.

The other processes do the following for ACME:

 * Main starts the acme installer as described and starts it again should
   it end. When the acme installer reports a new certificate, main
   reloads its configuration, as on SIGHUP, so that new workers use it.
   Main neither reads what the certificate authority returns nor writes
   any file for it, and keeps no timer or state per vhost.

 * The security module signs for the acme client as it does for a worker,
   and tells the acme installer the public key of a vhost's `server-key`.

 * A worker loads the challenge certificate the acme installer has
   stored, if there is one, together with the server's certificates when
   it starts. Only then it offers `acme-tls/1`; a handshake that selects
   it is answered with the challenge certificate and closed. This is the
   whole part of the worker: it does not contact the certificate
   authority, and such a connection carries no HTTP request.

   A challenge certificate is stored only for the seconds a validation
   takes. At any other time a worker does not use ALPN at all and its
   handshake is the one of a server without ACME, also when a client
   offers `acme-tls/1`. During a validation a client that does not offer
   `acme-tls/1` sees no difference either, and one that does gets what RFC
   8737 prescribes for any server. ACME thus adds no way to tell an ocserv
   server from another TLS server.

```mermaid
sequenceDiagram
    participant m as main
    participant i as acme installer
    participant c as acme client
    participant sm as sec-mod
    participant ca as ACME server
    participant w as worker

    m->>i: fork + exec at startup, ACME_STARTUP
    i->>sm: ask for the public key of server-key
    sm->>i: public key
    Note over i: sleeps until a certificate is due
    i->>c: fork + exec (settings of the vhost, account key)
    Note over c: drop privileges, confine
    c->>ca: account, order, authorization
    ca->>c: token for the name
    c->>sm: sign the challenge certificate
    sm->>c: signature
    c->>i: ACME_CHALLENGE (certificate)
    Note over i: verify, store in acme-state-dir
    c->>ca: challenge is ready
    ca->>w: TLS connection to port 443, ALPN acme-tls/1
    w->>sm: sign the handshake
    sm->>w: signature
    w->>ca: challenge certificate
    ca->>c: the name is validated
    c->>i: ACME_CHALLENGE (remove)
    c->>sm: sign the certificate request
    sm->>c: signature
    c->>ca: finalize, download
    ca->>c: certificate chain
    c->>i: ACME_CERT (chain)
    Note over i: verify, store in acme-state-dir
    i->>m: ACME_INSTALLED
    Note over m: reload the configuration
```


## IPC Communication

* Authentication

```mermaid
sequenceDiagram
    participant m as main
    participant sm as sec-mod
    participant w as worker

    Note over w: auth state: PS_AUTH_INACTIVE
    w->>sm: SEC_AUTH_INIT
    sm->>w: SEC_AUTH_REP
    w->>sm: SEC_AUTH_CONT
    Note over sm,w: (authentication rounds...)
    sm->>w: SEC_AUTH_REP

    w->>m: AUTH_COOKIE_REQ
    m->>sm: SECM_SESSION_OPEN
    sm->>m: SECM_SESSION_REPLY
    Note right of sm: contains additional config for client
    m->>w: AUTH_COOKIE_REP
    Note right of m: forwards additional config for client
    Note over w: auth state: PS_AUTH_COMPLETED
    w->>m: SESSION_INFO

    w->>sm: SEC_CLI_STATS
    Note over w: (disconnect)
    m->>sm: SECM_SESSION_CLOSE
    sm->>m: SECM_CLI_STATS
```


* Auth in main process (cookie auth only)

```mermaid
sequenceDiagram
    participant m as main
    participant w as worker

    w->>m: AUTH_COOKIE_REQ
    m->>w: AUTH_REP(OK/FAILED) + user config
```


## IPC Communication for SID assignment

This is the same diagram as above but shows how the session ID (SID)
is assigned and used throughout the server.

```mermaid
sequenceDiagram
    participant m as main
    participant sm as sec-mod
    participant w as worker

    w->>sm: SEC_AUTH_INIT
    sm->>w: SEC_AUTH_REP (new SID)
    w->>sm: SEC_AUTH_CONT (SID)
    Note over sm,w: (authentication rounds...)
    sm->>w: SEC_AUTH_REP

    Note over m,w: client/worker may disconnect and reconnect,<br>using SID cookie to resume the authenticated session

    w->>m: AUTH_COOKIE_REQ (SID)
    m->>sm: SECM_SESSION_OPEN (SID)
    sm->>m: SECM_SESSION_REPLY
    Note right of sm: contains additional config for client
    m->>w: AUTH_COOKIE_REP
    Note right of m: forwards additional config for client
    w->>m: SESSION_INFO

    w->>sm: SEC_CLI_STATS (SID)
    Note over w: (disconnect)
    m->>sm: SECM_SESSION_CLOSE (SID)
    sm->>m: SECM_CLI_STATS (SID)
```

## IPC Communication for session termination

When an administrator issues a terminate command via occtl, the main process
disconnects the active worker (if any) and forwards the request to sec-mod
to invalidate the session cookie, preventing automatic reconnection.

For `terminate session`, occtl first fetches the full cookie list from the
server to resolve a potentially shortened session ID prefix to the full
safe_id. If the prefix is ambiguous (matches multiple sessions), occtl
refuses the operation and lists the matching sessions. Scripts should use
the full session ID from `occtl --json show sessions valid` ("Full session"
field) to avoid ambiguity.

```mermaid
sequenceDiagram
    participant ctl as occtl
    participant m as main
    participant sm as sec-mod

    alt terminate session
        ctl->>m: CTL_CMD_LIST_COOKIES
        m->>ctl: cookie list (resolve short SID to full safe_id)
    end
    ctl->>m: CTL_CMD_TERMINATE_USER / ID / SESSION
    Note over m: disconnect worker process(es)
    alt terminate user
        m->>sm: SECM_TERMINATE_USER_SESSIONS (username)
        sm->>m: SECM_TERMINATE_SESSION_REPLY
    else terminate id / session
        m->>sm: SECM_TERMINATE_SESSION (safe_id)
        sm->>m: SECM_TERMINATE_SESSION_REPLY
    end
    m->>ctl: CTL_CMD_TERMINATE_*_REP
```

## Cookies

Cookies are valid for the value configured in `cookie-timeout` option, after
a client disconnects due to timeout. Their purpose is to allow mobile clients to
roam between networks without significant disruption in the VPN service.

## When compile with --enable-latency-stats

The ocserv server gathers statistical data about the latency incurred while processing received DTLS packets. Due to the volume of data being collected, processing is performed in batches. Batch size is a tradeoff of memory usage and statistical accuracy. All values are stored in microseconds (10^-6 seconds).

* Latency samples are first batched by the ocserv-worker, which gathers LATENCY_SAMPLE_SIZE (1024) of latency data.

* After LATENCY_SAMPLE_SIZE samples have been gathered, median, mean and STDEV (RMS of delta from median) are computed for that sample set. Totals are maintained for mean and STDEV as well as count of sample sets processed.

* After more than LATENCY_WORKER_AGGREGATION_TIME (60) seconds have passed (or when the worker process ends) the totals for mean, STDEV and sample count are sent to the main process.

* The ocserv-main process accumulates a running total of mean, STDEV and sample count from all the worker processes for the current sampling interval. Every LATENCY_AGGREGATION_TIME (60s) the current running total is stored as the latency data for the previous interval.

* The main_server_st stats.current_latency_stats stores weighted mean of the latency the server experienced for the last LATENCY_AGGREGATION_TIME interval. Values are stored as total and sample count, permitting the consumer of the stats to better compute confidence interval and mean value for latency and variation of latency.

* Latency information is emitted to the log and can also be queried via occtl. Mean latency for an interval can be computed as latency_median_total/latency_sample_count and mean STDEV can be computed as latency_rms_total/latency_sample_count.

* Latency information can be used as a metric to measure how the ocserv is performing and to measure effective server load.

## Load Balancer integration

Ocserv can be deployed behind a layer 3 load balancer to support high availability and scale.

### Example load balancer configuration using keepalived.
This is not intended as an exhaustive guide to configuring keepalived, but rather as a high level overview.

* One or more hosts (directors) running keepalived, with a virtual IP assigned to them, optionally using VRRP to manage VIP failover (not shown here).

* Three or more instances of ocserv running on hosts (real-server). Virtual IP assigned to the loopback interface with an ARP filter to prevent them from advertising.

* Define a iptables rule to tag incoming traffic to be load balanced:
```
iptables -A PREROUTING -t mangle -d $VIP/32 -j MARK --set-mark 1
```

* Define a keepalived configuration file. Replace IP addresses with the IP of the actual server instances. VRRP configuration not shown here.
```
virtual_server fwmark 1 {
    delay_loop 5
    lb_algo rr
    lb_kind DR
    persistence_timeout 300
    real_server 10.0.0.1 443 {
        TCP_CHECK {
            connect_port 443
            connect_timeout 5
        }
    }
    real_server 10.0.0.2 443 {
        TCP_CHECK {
            connect_port 443
            connect_timeout 5
        }
    }
    real_server 10.0.0.3 443 {
        TCP_CHECK {
            connect_port 443
            connect_timeout 5
        }
    }
}
```

* Set ocserv option "server-drain-ms = 10000" (2 times the health check interval) to permit graceful shutdown of ocserv instances. This setting adds a delay between the time when the server stops accepting new connections (which causes the load balancer to view it as unhealthy) and when existing clients are disconnected. This prevents clients from attempting to reconnect to a server that is shutting down or has recently shutdown.

* Notes on sizing the HA cluster. Best practices for high availability are to maintain a minimum of two spare nodes as this permits for one node to be undergoing maintenance and for an unplanned failure on a second node. Each node should be sized to account for a rapid reconnect of all clients, which will cause a spike of CPU utilization due to TLS key exchange. The rate-limit-ms can be used to flatten the spike at the expense of some clients retrying their connections.
