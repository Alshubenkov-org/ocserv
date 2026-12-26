"""Build the native package from a stripped Meson DESTDIR."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

source = Path(__file__).resolve().parents[2]
stage, output = (Path(arg).resolve() for arg in sys.argv[1:])
prefix = stage / "usr/local"
assets = Path(__file__).resolve().parent
version = "1.6.2.a20261226_2"

target_package = output / f"ocserv-camouflage-{version}.pkg"
if target_package.exists():
    sys.exit(f"{target_package} already exists. Choose a new output directory.")

def run(*args):
    return subprocess.check_output(args, text=True).strip()

def install(src, dest, mode=0o644):
    target = prefix / dest
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, target)
    target.chmod(mode)

install(assets / "ocserv.rc", "etc/rc.d/ocserv", 0o755)
install(assets / "ocserv.conf.sample", "etc/ocserv/ocserv.conf.sample")
install(source / "doc/index.html", "etc/ocserv/index.html.sample")
install(source / "COPYING", "share/licenses/ocserv-camouflage/COPYING")
for name in ("ocserv.8.md", "occtl.8.md", "ocpasswd.8.md", "ocserv.conf"):
    install(source / "doc" / name, "share/doc/ocserv-camouflage/" + name)

executables = [prefix / path for path in ("bin/occtl", "bin/ocpasswd", "sbin/ocserv", "sbin/ocserv-worker")]
deps, libraries = {}, set()
for exe in executables:
    needed = re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', run("readelf", "-d", exe))
    resolved = dict(re.findall(r'^\s*(\S+) => (/\S+)', run("ldd", exe), re.M))
    for soname in needed:
        lib = Path(resolved[soname])
        libraries.add(soname)
        if str(lib).startswith("/usr/local/"):
            package = run("pkg", "which", "-qo", lib)
            name, ver = run("pkg", "query", "%n %v", package).split()
            deps[name] = {"origin": package, "version": ver}

install(assets / "ocserv-stats-passwd", "sbin/ocserv-stats-passwd", 0o755)

manifest = {
    "name": "ocserv-camouflage", "origin": "local/ocserv-camouflage",
    "version": version, "comment": "OpenConnect VPN server with a public homepage and per-user traffic accounting",
    "desc": "Local FreeBSD build of ocserv with a static homepage and an authenticated traffic dashboard.",
    "www": "https://gitlab.com/openconnect/ocserv", "prefix": "/usr/local",
    "maintainer": "local-admin@localhost", "abi": run("pkg", "config", "ABI"),
    "arch": run("pkg", "config", "ABI"), "licenses": ["GPLv2+"],
    "licenselogic": "single", "deps": deps, "shlibs_required": sorted(libraries),
}
# Use an explicit inventory. The Meson firewall helper is Linux-specific.
paths = sorted(str(p.relative_to(prefix)) for p in executables)
paths += ["sbin/ocserv-stats-passwd", "etc/rc.d/ocserv", "etc/ocserv/ocserv.conf.sample",
          "@sample etc/ocserv/index.html.sample"]
paths += sorted(str(p.relative_to(prefix)) for p in prefix.glob("share/**/*") if p.is_file())
output.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as metadata:
    meta = Path(metadata)
    (meta / "+MANIFEST").write_text(json.dumps(manifest))
    plist = meta / "plist"
    plist.write_text("@owner root\n@group wheel\n" + "\n".join(paths) + "\n")
    subprocess.run(["pkg", "create", "-n", "-r", stage, "-m", meta, "-p", plist, "-o", output], check=True)
