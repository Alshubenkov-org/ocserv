# ocserv traffic accounting for FreeBSD 15.1 amd64

Local package **1.6.2.a20261226_1** adds an administrator dashboard at `https://<vpn-host>/stats.html` on the existing HTTPS listener. The public homepage and provisioned VPN URLs continue to work. The upstream binary version is 1.6.2, based on commit `113d1e1fdb8ea61d8dcd7c64db50f89d7069d002`. This unsigned release includes the package, matching source and SHA-256 checksums.

## Upgrade from 1.6.2.a20261226

Run as root from this release directory. Schedule the service restart for a maintenance window. Keep the previous package and a copy of the active configuration, password files and TLS material.

```sh
sha256sum -c SHA256SUMS
umask 077
backup=$(mktemp -d /root/ocserv-backup.XXXXXXXX)
cp -Rp /usr/local/etc/ocserv "$backup/"
pkg install sqlite3
service ocserv stop
pkg add -f ./ocserv-camouflage-1.6.2.a20261226_1.pkg
pkg check -d -s ocserv-camouflage
```

The package supplies a new `ocserv.conf.sample`. Your active `ocserv.conf`, administrator file and database are site-owned files. An existing installation keeps its configured report interval until you change it. Follow the enablement steps below before starting the service.

## Fresh installation

Install the native package and its runtime dependencies. The stock FreeBSD `ocserv` port owns the same executable paths. If moving from that port, first back up the site, stop the service and remove the stock package during the maintenance window.

```sh
sha256sum -c SHA256SUMS
pkg install gnutls libev liblz4 libtasn1 nettle protobuf-c readline talloc sqlite3
pkg add ./ocserv-camouflage-1.6.2.a20261226_1.pkg
pkg check -d -s ocserv-camouflage
```

The sample uses the FreeBSD Ports worker account `_ocserv` (UID/GID 903). If the account is absent, check that these IDs are free and create it.

```sh
pw groupshow _ocserv >/dev/null 2>&1 || pw groupadd _ocserv -g 903
pw usershow _ocserv >/dev/null 2>&1 || pw useradd _ocserv -u 903 -g _ocserv -d /nonexistent -s /usr/sbin/nologin
```

Install the certificate chain and its root-owned 0600 private key at the paths in the sample. Create a fresh configuration once, choose an unused VPN subnet for `ipv4-network`, configure routes and DNS, and create the first VPN account. The following exclusive redirection preserves an existing configuration.

```sh
cd /usr/local/etc/ocserv
(
    set -eC
    umask 077
    { cat ocserv.conf.sample; printf '\ncamouflage_secret = %s\n' "$(openssl rand -hex 32)"; } > ocserv.conf
)
(umask 077; /usr/local/bin/ocpasswd -c /usr/local/etc/ocserv/ocpasswd USERNAME)
```

Allow the configured TCP and UDP port through the site firewall. For access beyond the VPN host, configure forwarding and return routing or NAT. Distribute the VPN URL containing the camouflage secret through your normal provisioning channel. The public homepage is editable at `/usr/local/etc/ocserv/index.html`.

## Enable accounting and administrator access

Create a private state directory and provision the dashboard login as root. The command prompts twice for the password and atomically installs a root-owned 0600 file containing the username and a salted SHA-512 crypt hash. Repeating the command rotates the single dashboard login. Use credentials dedicated to this role.

```sh
install -d -o root -g wheel -m 0700 /var/db/ocserv
/usr/local/sbin/ocserv-stats-passwd /usr/local/etc/ocserv/stats.admin administrator
```

Set these global paths in the default section of `/usr/local/etc/ocserv/ocserv.conf` and set the report interval there. The release sample already sets the interval to 30 seconds.

```ini
stats-database = /var/db/ocserv/stats.sqlite
stats-admin-file = /usr/local/etc/ocserv/stats.admin
stats-report-time = 30
```

With only `stats-database` configured, the server records traffic privately. Setting only `stats-admin-file` enables the dashboard and uses `/var/db/ocserv/stats.sqlite`. Both paths take effect on restart. Each independent server needs its own local database. SQLite creates the database with mode 0600. The worker needs access to its existing sec-mod socket only.

```sh
service ocserv oneconfigtest
sysrc ocserv_enable=YES
service ocserv start
service ocserv status
```

Visit `https://<vpn-host>/stats.html` and enter the dashboard credentials. This administrator can see every virtual host. The server limits a peer to eight failed login attempts per 30-second window and caps total failures across peers. A browser without credentials receives a Basic challenge. GET and HEAD send `Cache-Control: no-store`.

## Read the counters

The dashboard refreshes every 30 seconds. **This month** is the default. **Today** and **This month** follow UTC. Each page contains up to 25 host/username pairs. Active upload and download are cumulative for the currently connected devices. Period totals already include reported traffic from those devices.

Upload is the worker's client-to-server counter. Download is the worker's server-to-client counter. Values follow the existing worker reports, including their treatment of compression. TLS and DTLS feed the same connection checkpoint. A reconnect receives a fresh ID. Sec-mod attributes each accepted increase to the UTC day of the report. SQLite commits the checkpoint and daily totals atomically.

Accounting starts when enabled. Earlier traffic cannot be reconstructed. A crash can lose bytes since the last durable checkpoint. On restart, previous connections become inactive and history survives. If storage fails, the VPN keeps serving traffic. The dashboard identifies incomplete data and displays the last successful update when known. Sec-mod retries failed writes. During a prolonged outage, it bounds the backlog of final reports for connections that never reached disk. Reaching the limit is logged and leaves a warning for the rest of the run.

## Back up and restore

Use SQLite's online backup for a consistent live copy. Protect the backup directory as you would the original credentials. Back up certificates or keys located outside the site configuration directory separately.

```sh
umask 077
backup=$(mktemp -d /root/ocserv-backup.XXXXXXXX)
sqlite3 /var/db/ocserv/stats.sqlite ".backup '$backup/stats.sqlite'"
sqlite3 "$backup/stats.sqlite" 'PRAGMA integrity_check'
cp -Rp /usr/local/etc/ocserv "$backup/"
```

Expect `ok` from the integrity check. To restore, stop ocserv and save the current state directory, including any SQLite companion files. Restore the backup database into a fresh root-owned 0700 directory as `stats.sqlite` with mode 0600. Restore the matching configuration and administrator file, validate with `service ocserv oneconfigtest`, then start the service.

## Roll back to 1.6.2.a20261226

Back up the current database and site files. Run the package commands below from this release directory. Stop the service and remove the two `stats-database` and `stats-admin-file` settings from a copy of the active configuration, or restore your saved previous configuration. The previous package can use the existing VPN password file, TLS files and homepage. Keep the accounting database and administrator file for a later upgrade.

```sh
service ocserv stop
pkg delete -y ocserv-camouflage
pkg add ../1.6.2.a20261226/ocserv-camouflage-1.6.2.a20261226.pkg
service ocserv oneconfigtest
service ocserv start
```

## Verification

The package was exercised on FreeBSD 15.1-RELEASE amd64 in an isolated package root. Checks covered install, upgrade, rollback, package integrity, rc.d start/status/stop, retained credentials and recorded totals. HTTPS tests covered anonymous and VPN-only 401 responses, administrator GET and bodyless HEAD, both homepage URLs, unknown paths, OpenConnect authentication, rate limiting, credential redaction, pagination, HTML escaping and UTC period selection.

Two simultaneous OpenConnect clients used the same VPN username over TLS and negotiated DTLS. Three UDP exchanges carried 357 upload bytes and 717 download bytes. After a cookie reconnect and two more exchanges, worker reports and the dashboard agreed on 595 upload and 1,195 download bytes, with zero active connections. A second tunnel continued transferring known packets during an exclusive SQLite lock. The dashboard showed the reporting error and last update, and the final totals recovered. The 20 selected native regression tests passed, including duplicate and stale reports, UTC midnight and transaction rollback. Abruptly terminating the isolated server with a live tunnel and restarting through rc.d cleared its active indicator and retained the recorded totals.

The full upstream Linux VM suite requires virtme-ng, which was unavailable on this FreeBSD host. The source archive includes native build instructions in `packaging/freebsd/BUILD.md`. Public DNS, firewall and certificate-chain validation depend on the target deployment.
