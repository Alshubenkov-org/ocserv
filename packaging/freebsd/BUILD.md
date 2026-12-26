# Build the FreeBSD package

This source snapshot is based on upstream ocserv commit
`113d1e1fdb8ea61d8dcd7c64db50f89d7069d002` (upstream reports version 1.6.2).
It includes the public homepage, its tests, FreeBSD TUN includes, the procfs
capability check, FreeBSD configuration paths and UDP socket reuse for DTLS.
Revision 1 adds SQLite traffic checkpoints, the administrator page, and the
interactive ocserv-stats-passwd utility. SQLite 3.37 or later is required.
Revision 2 adds the global `stats-page-enabled` switch.

From a FreeBSD 15.1 amd64 system with the base C toolchain, install the build
and runtime dependencies before building as an ordinary user.

```sh
pkg install meson ninja python312 pkgconf gperf ipcalc protobuf protobuf-c gnutls nettle libev liblz4 libtasn1 talloc readline sqlite3
```

From the top of the extracted source tree, use empty build, staging and package output directories.

```sh
env CFLAGS="-I/usr/local/include -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
    LDFLAGS="-L/usr/local/lib -Wl,-z,relro,-z,now" \
    meson setup build --buildtype=release --prefix=/usr/local --strip \
    -Doptimization=2 -Db_pie=true -Db_ndebug=false -Dnamespaces=disabled \
    -Droot-tests=false -Dtun-tests=false
ninja -C build
env DESTDIR="$PWD/stage" meson install -C build --no-rebuild
python3.12 packaging/freebsd/package.py "$PWD/stage" "$PWD/packages"
```

The packaging step derives the package dependencies from the ELF binaries and
the local FreeBSD package database. Meson detects optional features available
on the build machine. Keep the final package and its matching source together.
