# ocserv for FreeBSD 15.1 amd64

Local release **1.6.2.a20261226** of the OpenConnect VPN server with an editable public homepage. The package uses the `FreeBSD:15:amd64` ABI and was built and tested on FreeBSD 15.1-RELEASE. Its upstream base is commit `113d1e1fdb8ea61d8dcd7c64db50f89d7069d002`. The binaries report upstream version 1.6.2. The release includes the package, its corresponding source and SHA-256 checksums. The package is unsigned.

## Release validation

On FreeBSD 15.1 amd64, the package installed and uninstalled in an isolated
package root. The edited homepage survived removal. Checks covered package
dependencies and file integrity, rc.d start/status/stop, occtl status, GET
and HEAD responses, default 404 and realm 401 responses, and OpenConnect
authentication. ICMP echo traffic traversed both a TCP/TLS tunnel and a
negotiated UDP/DTLS tunnel on loopback. All 19 selected native regression
tests passed. The full upstream Linux VM suite was unavailable on this host.
Site firewall, DNS, external routing and public certificate validation require
a deployment check.

## Install on the target host

Run the following as root from this release directory. If the stock `ocserv` package is present, schedule a maintenance window, back up its configuration, password database, TLS material and original package, then stop and remove the stock package before installing this one. Both packages own the same executables.

```sh
sha256sum -c SHA256SUMS
pkg install gnutls libev liblz4 libtasn1 nettle protobuf-c readline talloc
pkg add ./ocserv-camouflage-1.6.2.a20261226.pkg
pkg check -d -s ocserv-camouflage
```

## Configure a new deployment

Create an unprivileged worker account if the host does not already have the FreeBSD ports account `_ocserv`. The following fresh-install example uses the UID and GID assigned by FreeBSD Ports. Resolve any existing assignment of 903 before running these commands.

```sh
pw groupshow _ocserv >/dev/null 2>&1 || pw groupadd _ocserv -g 903
pw usershow _ocserv >/dev/null 2>&1 || pw useradd _ocserv -u 903 -g _ocserv -d /nonexistent -s /usr/sbin/nologin -c "ocserv worker"
```

Place the server certificate chain at `/usr/local/etc/ocserv/fullchain.pem` and its private key at `/usr/local/etc/ocserv/privkey.pem`. Use a certificate valid for the deployed hostname. Keep the key root-owned with mode 0600. Create the initial configuration and a unique camouflage secret once using the following block. The exclusive file creation preserves an existing configuration.

```sh
cd /usr/local/etc/ocserv
(
    set -eC
    umask 077
    secret=$(openssl rand -hex 32)
    { cat ocserv.conf.sample; printf '\ncamouflage_secret = %s\n' "$secret"; } > ocserv.conf
)
```

Edit `ocserv.conf` and set `ipv4-network` to an unused client subnet. Set the routes and DNS servers clients should use. Configure the FreeBSD firewall for the chosen TCP and UDP port (443 by default). For access beyond the VPN host, enable IP forwarding and provide a return route to the client pool or site-managed NAT. Linux firewall-helper options such as `restrict-user-to-routes` require a separate FreeBSD firewall policy and are outside this build's supported configuration.

Create the first account interactively, validate the configuration and bring the service up.

```sh
umask 077
/usr/local/bin/ocpasswd -c /usr/local/etc/ocserv/ocpasswd USERNAME
service ocserv oneconfigtest
sysrc ocserv_enable=YES
service ocserv start
service ocserv status
/usr/local/bin/occtl -s /var/run/ocserv/occtl.sock show status
```

Edit `/usr/local/etc/ocserv/index.html` to change the homepage. Omit `camouflage_realm` to serve the page to browsers. Give VPN users the HTTPS server URL with the configured secret as its query string through your normal secure provisioning channel. They still authenticate with their own accounts.

## Verify and roll back

Check `/` and `/index.html` on your deployed hostname with a browser or `curl --head`. Both respond with HTTP 200. An unknown path should return 404. From a separate client, connect using the provisioned URL and verify access to a permitted internal destination and the intended DNS servers.

For rollback, stop the service with `service ocserv stop`, save the site configuration and credentials, and remove this build with `pkg delete ocserv-camouflage`. Reinstall your previous package and its matching configuration if replacing an existing deployment. For permanent removal, clear the rc setting with `sysrc -x ocserv_enable`.

The matching source archive contains build instructions in `packaging/freebsd/BUILD.md`. Upstream test certificates and fixture keys in the source tree are for automated tests only. The installable package ships no keys, passwords or shared camouflage secret.
