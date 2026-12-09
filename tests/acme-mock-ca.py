#!/usr/bin/env python3
#
# Copyright (C) 2026 ocserv contributors
#
# This file is part of ocserv.
#
# ocserv is free software; you can redistribute it and/or modify it
# under the terms of the GNU General Public License as published by the
# Free Software Foundation; either version 2 of the License, or (at
# your option) any later version.
#
# ocserv is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.
#
"""A minimal ACME (RFC 8555) certificate authority, enough to drive the
ACME client of ocserv in the test suite.

serve:  answers the requests of an ACME client. Every request is checked
        the way a real authority checks it: the ES256 signature, the nonce,
        the URL and the account. An authorization is completed with the
        tls-alpn-01 challenge (RFC 8737) only, by connecting to the server
        under test, and the certificate is issued with certtool. What
        happened is appended to the events file, one word per line, for the
        test to inspect.

probe:  connects to the server offering the acme-tls/1 protocol, as a
        validating authority does, and prints what the server answered.
"""

import argparse
import base64
import hashlib
import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import threading

ACME_ALPN = "acme-tls/1"
# DER of the acmeIdentifier extension up to its value: the OID
# 1.3.6.1.5.5.7.1.31, critical, and an OCTET STRING holding the OCTET STRING
# of a SHA-256 digest
ACME_IDENTIFIER = bytes.fromhex("06082b0601050507011f0101ff04220420")

# NIST P-256
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % P == 0:
        return None
    if p == q:
        m = (3 * p[0] * p[0] - 3) * pow(2 * p[1], -1, P) % P
    else:
        m = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (m * m - p[0] - q[0]) % P
    return (x, (m * (p[0] - x) - p[1]) % P)


def ec_mul(k, p):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, p)
        p = ec_add(p, p)
        k >>= 1
    return r


def es256_verify(pub, msg, sig):
    if len(sig) != 64:
        return False
    x, y = pub
    if (y * y - (x * x * x - 3 * x + B)) % P != 0:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    pt = ec_add(ec_mul(e * w % N, G), ec_mul(r * w % N, pub))
    return pt is not None and pt[0] % N == r


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def thumbprint(jwk):
    # RFC 7638: the required members, in lexicographic order, no whitespace
    canon = '{"crv":"%s","kty":"%s","x":"%s","y":"%s"}' % (
        jwk["crv"],
        jwk["kty"],
        jwk["x"],
        jwk["y"],
    )
    return b64url(hashlib.sha256(canon.encode()).digest())


class Refused(Exception):
    def __init__(self, status, kind, detail):
        super().__init__(detail)
        self.status = status
        self.kind = "urn:ietf:params:acme:error:" + kind
        self.detail = detail


class Authority:
    def __init__(self, args):
        self.args = args
        self.base = "https://%s:%d" % (args.address, args.port)
        self.lock = threading.Lock()
        self.nonces = set()
        self.accounts = {}  # thumbprint -> jwk
        self.authzs = {}
        self.orders = {}
        self.serial = 0
        self.refuse_nonce = args.bad_nonce

    def event(self, word):
        sys.stderr.write("acme-mock-ca: %s\n" % word)
        with open(self.args.events, "a") as f:
            f.write(word + "\n")

    def new_nonce(self):
        nonce = b64url(os.urandom(16))
        with self.lock:
            self.nonces.add(nonce)
        return nonce

    def check_jws(self, path, body):
        """Returns the account (the thumbprint of its key) and the payload
        of a request, or refuses it."""
        try:
            jws = json.loads(body)
            protected = json.loads(b64url_decode(jws["protected"]))
            signed = (jws["protected"] + "." + jws["payload"]).encode()
            sig = b64url_decode(jws["signature"])
            payload = b64url_decode(jws["payload"])
        except (ValueError, KeyError, TypeError):
            raise Refused(400, "malformed", "not a flattened JWS")

        if protected.get("alg") != "ES256":
            raise Refused(400, "badSignatureAlgorithm", "ES256 only")
        if protected.get("url") != self.base + path:
            raise Refused(400, "unauthorized", "wrong url in the JWS")

        with self.lock:
            fresh = protected.get("nonce") in self.nonces
            self.nonces.discard(protected.get("nonce"))
            refuse = self.refuse_nonce
            self.refuse_nonce = False
        if refuse or not fresh:
            if refuse:
                self.event("bad-nonce-sent")
            raise Refused(400, "badNonce", "unknown nonce")

        if ("jwk" in protected) == ("kid" in protected):
            raise Refused(400, "malformed", "one of jwk and kid is needed")
        if "jwk" in protected:
            if path != "/new-acct":
                raise Refused(400, "malformed", "kid is needed here")
            jwk = protected["jwk"]
            account = thumbprint(jwk)
        else:
            prefix = self.base + "/acct/"
            account = protected["kid"][len(prefix):]
            jwk = self.accounts.get(account)
            if not protected["kid"].startswith(prefix) or jwk is None:
                raise Refused(400, "accountDoesNotExist", "unknown kid")

        try:
            pub = (
                int.from_bytes(b64url_decode(jwk["x"]), "big"),
                int.from_bytes(b64url_decode(jwk["y"]), "big"),
            )
        except (ValueError, KeyError, TypeError):
            raise Refused(400, "badPublicKey", "not a P-256 key")
        if jwk.get("crv") != "P-256" or not es256_verify(pub, signed, sig):
            raise Refused(400, "unauthorized", "the JWS signature is wrong")

        return account, jwk, payload

    def validate(self, authz):
        """tls-alpn-01: the server presents, to a client that offers only
        acme-tls/1 and asks for the name, a certificate for that name which
        carries the digest of the key authorization."""
        domain = authz["domain"]
        digest = hashlib.sha256(
            (authz["token"] + "." + authz["account"]).encode()
        ).digest()
        error = None
        try:
            alpn, der = handshake(
                self.args.target, self.args.target_port, domain
            )
            name = domain.encode()
            if alpn != ACME_ALPN:
                error = "the server did not negotiate " + ACME_ALPN
            elif ACME_IDENTIFIER + digest not in der:
                error = "no acmeIdentifier with the expected digest"
            elif b"\x82" + bytes([len(name)]) + name not in der:
                error = "the certificate is not for " + domain
        except OSError as e:
            error = "connection failed: %s" % e

        with self.lock:
            authz["status"] = "invalid" if error else "valid"
            authz["error"] = error
        self.event("validation-%s" % ("failed" if error else "ok"))
        if error:
            sys.stderr.write("acme-mock-ca: %s: %s\n" % (domain, error))

    def issue(self, order, csr_der):
        workdir = self.args.workdir
        with self.lock:
            self.serial += 1
            serial = self.serial
        stem = os.path.join(workdir, "issued-%d" % serial)

        tmpl = ["serial = %d" % (0x1000 + serial), "tls_www_server"]
        tmpl += ["signing_key", "encryption_key"]
        tmpl += ["expiration_days = %d" % self.args.validity_days]
        if self.args.wrong_name:
            # a certificate for a name the client never asked for
            tmpl += ['dns_name = "unrelated.example.net"']
        else:
            tmpl += ['dns_name = "%s"' % d for d in order["domains"]]
        with open(stem + ".tmpl", "w") as f:
            f.write("\n".join(tmpl) + "\n")

        cmd = ["certtool", "--generate-certificate", "--template"]
        cmd += [stem + ".tmpl", "--outfile", stem + ".pem"]
        cmd += ["--load-ca-certificate", self.args.ca_cert]
        cmd += ["--load-ca-privkey", self.args.ca_key]
        if self.args.wrong_key:
            # a certificate for a key the client never asked for
            subprocess.run(
                ["certtool", "--generate-privkey", "--key-type", "ecdsa"]
                + ["--outfile", stem + ".key"],
                check=True,
                capture_output=True,
            )
            cmd += ["--load-privkey", stem + ".key"]
        else:
            with open(stem + ".csr", "w") as f:
                f.write("-----BEGIN NEW CERTIFICATE REQUEST-----\n")
                f.write(base64.encodebytes(csr_der).decode())
                f.write("-----END NEW CERTIFICATE REQUEST-----\n")
            cmd += ["--load-request", stem + ".csr"]
        done = subprocess.run(cmd, capture_output=True)
        if done.returncode != 0:
            sys.stderr.write(done.stderr.decode(errors="replace"))
            raise Refused(400, "badCSR", "certtool refused the request")

        with open(stem + ".pem") as f:
            chain = f.read()
        with open(self.args.ca_cert) as f:
            chain += f.read()
        self.event("issued")
        return chain


def handshake(address, port, name):
    """Connects as a tls-alpn-01 validator does. Returns the protocol the
    server selected and its certificate."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols([ACME_ALPN])
    with socket.create_connection((address, port), timeout=20) as raw:
        with ctx.wrap_socket(raw, server_hostname=name) as tls:
            return tls.selected_alpn_protocol(), tls.getpeercert(True)


class Handler(http.server.BaseHTTPRequestHandler):
    ca = None

    def log_message(self, fmt, *args):
        sys.stderr.write("acme-mock-ca: " + (fmt % args) + "\n")

    def reply(self, status, obj=None, location=None, pem=None):
        body = b""
        ctype = "application/json"
        if pem is not None:
            body = pem.encode()
            ctype = "application/pem-certificate-chain"
        elif obj is not None:
            body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce", self.ca.new_nonce())
        if location is not None:
            self.send_header("Location", self.ca.base + location)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.reply(200 if self.path == "/new-nonce" else 404)

    def do_GET(self):
        if self.path != "/dir":
            self.reply(404)
            return
        base = self.ca.base
        self.reply(
            200,
            {
                "newNonce": base + "/new-nonce",
                "newAccount": base + "/new-acct",
                "newOrder": base + "/new-order",
            },
        )

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        try:
            if self.headers.get("Content-Type") != "application/jose+json":
                raise Refused(415, "malformed", "wrong Content-Type")
            account, jwk, payload = self.ca.check_jws(self.path, body)
            self.dispatch(account, jwk, payload)
        except Refused as e:
            body = json.dumps({"type": e.kind, "detail": e.detail}).encode()
            self.send_response(e.status)
            self.send_header("Replay-Nonce", self.ca.new_nonce())
            self.send_header("Content-Type", "application/problem+json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    def owned(self, table, account):
        obj = table.get(self.path.rsplit("/", 1)[1])
        if obj is None or obj["account"] != account:
            raise Refused(404, "malformed", "no such object")
        return obj

    def dispatch(self, account, jwk, payload):
        ca = self.ca
        kind = self.path.split("/")[1]

        if kind == "new-acct":
            req = json.loads(payload)
            if req.get("termsOfServiceAgreed") is not True:
                raise Refused(400, "userActionRequired", "terms not agreed")
            new = account not in ca.accounts
            ca.accounts[account] = jwk
            ca.event("account-created" if new else "account-found")
            for contact in req.get("contact", []):
                ca.event("contact=" + contact)
            self.reply(
                201 if new else 200,
                {"status": "valid"},
                location="/acct/" + account,
            )
        elif kind == "new-order":
            req = json.loads(payload)
            domains = [i["value"] for i in req["identifiers"]]
            oid = str(len(ca.orders) + 1)
            authzs = []
            for domain in domains:
                aid = str(len(ca.authzs) + 1)
                ca.authzs[aid] = {
                    "account": account,
                    "domain": domain,
                    "token": b64url(os.urandom(24)),
                    "status": "pending",
                    "error": None,
                }
                authzs.append(aid)
            ca.orders[oid] = {
                "account": account,
                "domains": domains,
                "authzs": authzs,
                "chain": None,
                "polls": 0,
            }
            ca.event("order")
            self.reply(201, self.order(oid), location="/order/" + oid)
        elif kind == "authz":
            self.reply(200, self.authz(self.owned(ca.authzs, account)))
        elif kind == "chal":
            authz = self.owned(ca.authzs, account)
            if json.loads(payload) != {}:
                raise Refused(400, "malformed", "the response is not {}")
            # validation is not instant with a real authority either
            threading.Thread(target=ca.validate, args=(authz,)).start()
            self.reply(200, self.authz(authz)["challenges"][1])
        elif kind == "order":
            self.owned(ca.orders, account)
            self.reply(200, self.order(self.path.rsplit("/", 1)[1]))
        elif kind == "finalize":
            order = self.owned(ca.orders, account)
            oid = self.path.rsplit("/", 1)[1]
            if self.order(oid)["status"] != "ready":
                raise Refused(403, "orderNotReady", "the order is not ready")
            csr = b64url_decode(json.loads(payload)["csr"])
            order["chain"] = ca.issue(order, csr)
            self.reply(200, self.order(oid))
        elif kind == "cert":
            order = self.owned(ca.orders, account)
            if payload != b"" or order["chain"] is None:
                raise Refused(404, "malformed", "no certificate")
            self.reply(200, pem=order["chain"])
        else:
            raise Refused(404, "malformed", "no such resource")

    def authz(self, authz):
        aid = [k for k, v in self.ca.authzs.items() if v is authz][0]
        challenges = []
        for ctype in ("http-01", "tls-alpn-01"):
            chal = {
                "type": ctype,
                "url": "%s/chal/%s" % (self.ca.base, aid),
                "token": authz["token"],
                "status": "pending",
            }
            if ctype == "tls-alpn-01" and authz["status"] != "pending":
                chal["status"] = authz["status"]
            if ctype == "tls-alpn-01" and authz["error"]:
                chal["error"] = {
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": authz["error"],
                }
            challenges.append(chal)
        return {
            "identifier": {"type": "dns", "value": authz["domain"]},
            "status": authz["status"],
            "challenges": challenges,
        }

    def order(self, oid):
        ca = self.ca
        order = ca.orders[oid]
        states = [ca.authzs[a]["status"] for a in order["authzs"]]
        obj = {
            "identifiers": [
                {"type": "dns", "value": d} for d in order["domains"]
            ],
            "authorizations": [
                "%s/authz/%s" % (ca.base, a) for a in order["authzs"]
            ],
            "finalize": "%s/finalize/%s" % (ca.base, oid),
        }
        if "invalid" in states:
            obj["status"] = "invalid"
        elif "pending" in states:
            obj["status"] = "pending"
        elif order["chain"] is None:
            obj["status"] = "ready"
        elif order["polls"] == 0:
            # issuance is not instant with a real authority either
            order["polls"] += 1
            obj["status"] = "processing"
        else:
            obj["status"] = "valid"
            obj["certificate"] = "%s/cert/%s" % (ca.base, oid)
        return obj


def serve(args):
    Handler.ca = Authority(args)
    httpd = http.server.ThreadingHTTPServer((args.address, args.port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    Handler.ca.event("listening")
    httpd.serve_forever()


def probe(args):
    try:
        alpn, der = handshake(args.address, args.port, args.name)
    except OSError as e:
        print("handshake=failed (%s)" % e)
        return
    print("handshake=ok")
    print("alpn=%s" % alpn)
    print("acme-identifier=%s" % ("yes" if ACME_IDENTIFIER in der else "no"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("serve")
    p.add_argument("--address", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--cert", required=True, help="HTTPS certificate")
    p.add_argument("--key", required=True, help="HTTPS key")
    p.add_argument("--ca-cert", required=True, help="issuing certificate")
    p.add_argument("--ca-key", required=True, help="issuing key")
    p.add_argument("--target", required=True, help="server to validate")
    p.add_argument("--target-port", type=int, required=True)
    p.add_argument("--workdir", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--validity-days", type=int, default=90)
    p.add_argument(
        "--bad-nonce",
        action="store_true",
        help="refuse the first signed request with badNonce",
    )
    p.add_argument(
        "--wrong-key",
        action="store_true",
        help="issue certificates for a key other than the requested",
    )
    p.add_argument(
        "--wrong-name",
        action="store_true",
        help="issue certificates for a name other than the requested",
    )
    p.set_defaults(func=serve)

    p = sub.add_parser("probe")
    p.add_argument("--address", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--name", required=True)
    p.set_defaults(func=probe)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
