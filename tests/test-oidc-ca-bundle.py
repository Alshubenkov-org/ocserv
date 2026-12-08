# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify REQ-AUTH-AUTH-044: custom CA bundle for OIDC provider HTTPS requests."""

import grp
import http.server
import json
import os
import pwd
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def pick_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_https_oidc_provider(cert_file, key_file):
    port = pick_port()
    jwks_doc = json.dumps({"keys": []}).encode("utf-8")
    disc_doc = json.dumps(
        {
            "issuer": f"https://localhost:{port}",
            "jwks_uri": f"https://localhost:{port}/jwks",
        }
    ).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/.well-known/openid-configuration":
                payload = disc_doc
            elif self.path == "/jwks":
                payload = jwks_doc
            else:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return

    server = http.server.HTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_ocserv(serv, srcdir, provider_port, auth_subopts, extra_oidc_cfg):
    port = pick_port()
    user = pwd.getpwuid(os.getuid()).pw_name
    group = grp.getgrgid(os.getgid()).gr_name
    with tempfile.TemporaryDirectory(prefix="ocserv-oidc-ca-") as tmp:
        oidc_cfg = {
            "openid_configuration_url": (
                f"https://localhost:{provider_port}/.well-known/openid-configuration"
            ),
            "required_claims": {},
            "user_name_claim": "sub",
        }
        oidc_cfg.update(extra_oidc_cfg)
        oidc_path = os.path.join(tmp, "oidc.json")
        with open(oidc_path, "w", encoding="utf-8") as f:
            json.dump(oidc_cfg, f)

        sub = f"config={oidc_path}"
        if auth_subopts:
            sub = f"{sub},{auth_subopts}"

        cfg_path = os.path.join(tmp, "ocserv.conf")
        with open(cfg_path, "w", encoding="utf-8") as f:
            f.write(
                f'auth = "oidc[{sub}]"\n'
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
                f"ca-cert = {srcdir}/certs/ca.pem\n"
                f"isolate-workers = false\n"
                f"max-clients = 4\n"
                f"max-same-clients = 2\n"
                f"ipv4-network = 192.0.2.0/24\n"
                f"try-mtu-discovery = false\n"
            )

        proc = subprocess.Popen(
            [serv, "-f", "-d", "2", "-c", cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
        )
        started = False
        deadline = time.monotonic() + 8.0
        try:
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        time.sleep(0.5)
                        started = proc.poll() is None
                        break
                except OSError:
                    time.sleep(0.1)
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                _, stderr = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr = proc.communicate(timeout=5)
        return started, proc.returncode, stderr


def main():
    serv = os.environ.get("SERV", "../src/ocserv")
    srcdir = os.environ.get("srcdir", ".")
    ca_pem = os.path.join(srcdir, "certs", "ca.pem")
    other_pem = os.path.join(srcdir, "certs", "server-cert.pem")
    server_cert = os.path.join(srcdir, "certs", "server-cert.pem")
    server_key = os.path.join(srcdir, "certs", "server-key.pem")

    provider, provider_port = start_https_oidc_provider(server_cert, server_key)
    try:
        # 1. Negative: private CA rejected without provider-ca / ca_file
        started, rc, err = run_ocserv(serv, srcdir, provider_port, "", {})
        if started or "CURLcode 60" not in err:
            sys.stderr.write(
                f"FAIL: expected CURLcode 60 without provider-ca/ca_file (started={started}, rc={rc})\n{err}\n"
            )
            return 1

        # 2. Positive: provider-ca suboption trusts private CA
        started, rc, err = run_ocserv(
            serv, srcdir, provider_port, f"provider-ca={ca_pem}", {}
        )
        if not started:
            sys.stderr.write(
                f"FAIL: ocserv failed to start with valid provider-ca (rc={rc})\n{err}\n"
            )
            return 1

        # 3. Positive: ca_file in oidc.json trusts private CA
        started, rc, err = run_ocserv(
            serv, srcdir, provider_port, "", {"ca_file": ca_pem}
        )
        if not started:
            sys.stderr.write(
                f"FAIL: ocserv failed to start with valid ca_file (rc={rc})\n{err}\n"
            )
            return 1

        # 4. Negative: unreadable provider-ca path fails closed
        started, rc, err = run_ocserv(
            serv,
            srcdir,
            provider_port,
            "provider-ca=/nonexistent/ocserv-oidc-ca.pem",
            {},
        )
        if started:
            sys.stderr.write(
                f"FAIL: ocserv started with nonexistent provider-ca\n{err}\n"
            )
            return 1

        # 5. Negative: conflicting provider-ca and ca_file fails closed
        started, rc, err = run_ocserv(
            serv,
            srcdir,
            provider_port,
            f"provider-ca={ca_pem}",
            {"ca_file": other_pem},
        )
        if started:
            sys.stderr.write(
                f"FAIL: ocserv started with conflicting provider-ca and ca_file\n{err}\n"
            )
            return 1
    finally:
        provider.shutdown()
        provider.server_close()

    print("PASS: OIDC provider-ca and ca_file positive and negative checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
