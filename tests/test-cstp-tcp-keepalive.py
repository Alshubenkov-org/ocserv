#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify REQ-WORKER-NET-013: CONNECT replies X-CSTP-TCP-Keepalive: false."""

import grp
import os
import pwd
import random
import socket
import subprocess
import sys
import tempfile
import time


def pick_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pick_vpn_net() -> str:
    b = random.randint(1, 254)
    c = random.randint(1, 254)
    return f"10.{b}.{c}.0/24"


def wait_port(proc: subprocess.Popen, port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            _, stderr = proc.communicate(timeout=5)
            raise RuntimeError(
                f"ocserv exited early (rc={proc.returncode}) before listening "
                f"on 127.0.0.1:{port}:\n{stderr}"
            )
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(
        f"ocserv did not listen on 127.0.0.1:{port} within {timeout}s"
    )


def build_config(cfg_path: str, tmp: str, srcdir: str, port: int) -> None:
    user = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    isolate = os.environ.get("ISOLATE_WORKERS", "")
    asan = os.environ.get("DISABLE_ASAN_BROKEN_TESTS") == "1"
    if asan:
        isolate = "false"
    elif not isolate:
        isolate = "false" if os.environ.get("COVERAGE") == "1" else "true"

    extra = "limit-worker-memory = false\n" if asan else ""
    vpn_net = pick_vpn_net()
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(
            f'auth = "plain[{srcdir}/data/test1.passwd]"\n'
            f"tcp-port = {port}\n"
            f"listen-host = 127.0.0.1\n"
            f"run-as-user = {user}\n"
            f"run-as-group = {group}\n"
            f"socket-file = {os.path.join(tmp, 'ocserv.sock')}\n"
            f"occtl-socket-file = {os.path.join(tmp, 'occtl.sock')}\n"
            f"pid-file = {os.path.join(tmp, 'ocserv.pid')}\n"
            f"use-occtl = false\n"
            f"device = vpns\n"
            f"server-cert = {srcdir}/certs/server-cert.pem\n"
            f"server-key = {srcdir}/certs/server-key.pem\n"
            f"isolate-workers = {isolate}\n"
            f"{extra}"
            f"max-clients = 4\n"
            f"max-same-clients = 2\n"
            f"max-ban-score = 0\n"
            f"ipv4-network = {vpn_net}\n"
            f"ping-leases = false\n"
            f"try-mtu-discovery = false\n"
            f"cisco-client-compat = true\n"
        )


def check_keepalive_headers(headers: list[str]) -> tuple[bool, str]:
    values = []
    for line in headers:
        name, sep, value = line.partition(":")
        if sep and name.strip().lower() == "x-cstp-tcp-keepalive":
            values.append(value.strip())

    if "false" not in values:
        return False, f"missing X-CSTP-TCP-Keepalive: false (saw {values!r})"
    if any(v.lower() == "true" for v in values):
        return False, f"unexpected X-CSTP-TCP-Keepalive: true (saw {values!r})"
    if values != ["false"]:
        return False, f"unexpected X-CSTP-TCP-Keepalive values: {values!r}"
    return True, "ok"


def main() -> int:
    if not os.access("/dev/net/tun", os.R_OK | os.W_OK):
        print("SKIP: /dev/net/tun is not accessible")
        return 77

    serv = os.environ.get("SERV", "../src/ocserv")
    srcdir = os.environ.get("srcdir", ".")
    oc_client = os.path.join(srcdir, "oc-client.py")
    port = pick_port()

    with tempfile.TemporaryDirectory(prefix="ocserv-keepalive-") as tmp:
        cfg = os.path.join(tmp, "ocserv.conf")
        build_config(cfg, tmp, srcdir, port)

        proc = subprocess.Popen(
            [serv, "-e", "-f", "-d", "1", "-c", cfg],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_port(proc, port)
            res = subprocess.run(
                [
                    sys.executable,
                    oc_client,
                    "--address",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "connect",
                    "--user",
                    "test",
                    "--password",
                    "test",
                ],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                _, server_err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, server_err = proc.communicate(timeout=5)

    if res.returncode != 0:
        sys.stderr.write(
            f"FAIL: oc-client.py connect exited with {res.returncode}\n"
            f"--- client stdout ---\n{res.stdout}\n"
            f"--- client stderr ---\n{res.stderr}\n"
            f"--- server stderr ---\n{server_err}\n"
        )
        return 1

    ok, detail = check_keepalive_headers(res.stdout.splitlines())
    if not ok:
        sys.stderr.write(
            f"FAIL: {detail}\n"
            f"--- client stdout ---\n{res.stdout}\n"
            f"--- client stderr ---\n{res.stderr}\n"
        )
        return 1

    print("PASS: CONNECT replied X-CSTP-TCP-Keepalive: false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
