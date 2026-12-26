# ocserv 1.6.2.a20261226_2 for FreeBSD 15.1 amd64

This package lets an administrator close `/stats.html` while the VPN keeps recording traffic. The package and matching source are based on upstream ocserv commit `113d1e1fdb8ea61d8dcd7c64db50f89d7069d002`. The package is unsigned.

## Upgrade from revision 1

Run these commands as root from this release directory during a service restart window. Back up the active configuration, credentials and SQLite database first. Revision 1's [administration guide](../1.6.2.a20261226_1/README.md) includes the online database backup procedure and the provisioning steps for a new installation.

```sh
sha256sum -c SHA256SUMS
service ocserv stop
pkg add -f ./ocserv-camouflage-1.6.2.a20261226_2.pkg
pkg check -d -s ocserv-camouflage
```

To keep recording with the dashboard closed, set these options in the global section of `/usr/local/etc/ocserv/ocserv.conf`. Use the existing database and credential paths for your installation. The existing configuration also works as written if you prefer to keep serving the dashboard.

```ini
stats-page-enabled = false
stats-admin-file = /usr/local/etc/ocserv/stats.admin
stats-database = /var/db/ocserv/stats.sqlite
stats-report-time = 30
```

```sh
service ocserv oneconfigtest
service ocserv start
```

| Global setting | GET and HEAD on `/stats.html` | Traffic accounting |
| --- | --- | --- |
| `false` | 404, including with valid administrator credentials | Continues when either file path is configured |
| `true` | Requires the dedicated administrator login | Enabled |
| Omitted | The administrator file enables the dashboard | Enabled when either file path is configured |

An explicit `true` requires `stats-admin-file`. When only the administrator file is configured, accounting uses `/var/db/ocserv/stats.sqlite`. Provision its parent directory as root with mode 0700. To reopen the dashboard, change the switch to `true`, run `service ocserv oneconfigtest`, then `service ocserv restart`. The same administrator credentials give access to totals accumulated across both restarts.

## Roll back to revision 1

Revision 1 enables the dashboard whenever it sees `stats-admin-file`. To keep the page closed after rollback, leave `stats-database` pointing at the current database and remove both `stats-page-enabled` and `stats-admin-file` from the configuration. Keep the credential file on disk. To serve the dashboard after rollback, retain the administrator file setting and remove only the new switch.

```sh
service ocserv stop
pkg add -f ../1.6.2.a20261226_1/ocserv-camouflage-1.6.2.a20261226_1.pkg
service ocserv oneconfigtest
service ocserv start
```

## Verification

The package was built from the accompanying source archive on FreeBSD 15.1-RELEASE amd64. An upgrade from revision 1 in an isolated package root passed package integrity checks and preserved the site configuration, administrator file, homepage and database. With the dashboard closed, GET and HEAD returned 404 for anonymous, VPN and administrator credentials, including with a camouflage realm. The public homepage and OpenConnect login worked.

A VPN tunnel increased the stored totals from 240 to 360 bytes in each direction while the dashboard was closed. After restart the same login displayed those totals. Edits to the switch took effect on restart. A separate security-module check returned 404 and zero rows for a valid administrator request in disabled mode.

Twenty-one native regression tests passed. The Linux-only PAM guard-page test skipped on FreeBSD. The full upstream Linux VM suite requires virtme-ng, which was unavailable on the build host. The source archive includes the build instructions in `packaging/freebsd/BUILD.md`.
