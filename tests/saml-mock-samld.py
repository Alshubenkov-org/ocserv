#!/usr/bin/env python3
#
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Andrei-Alexandru Bleortu

"""A stand-in for ocserv-samld, for test-saml-sso.

It speaks the daemon's protocol (a 4-byte big-endian length, then JSON, one
request per connection) without any SAML: the "assertion" the test posts is
base64 of "user|group|request-id", optionally followed by "|padding", which
it accepts as the answer to the request whose ID it carries. The request ID
is put in the login URL as its SAMLRequest, so that the test can play the
identity provider.

Some users make it misbehave, to see that ocserv refuses what it cannot
trust: "refused" is refused, "unsafe" gets a user name ocserv must not
accept, "contradiction" gets ok:true with an error, "silent" gets no reply
at all, and the others get a reply ocserv must not recognise (MISSHAPEN).
"start" misbehaves the same way while the control file names one of
START_MODES.

Every login gets a logout hint naming its user, except "badhint", which
gets one ocserv must not accept. "logout" answers with a sign-out URL which
carries the hint, and refuses the hint of the user "refused".
"""

import argparse
import base64
import json
import os
import secrets
import socket
import struct
import sys
import threading

LOGIN_URL = "https://idp.example.com/sso"
LOGOUT_URL = "https://idp.example.com/slo"


def logout_hint(user):
    part = base64.urlsafe_b64encode(user.encode()).decode().rstrip("=")
    return "%s.Zg...c2Vzc2lvbg" % part


def reply(conn, obj):
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    conn.sendall(struct.pack(">I", len(body)) + body)


def recv_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            raise EOFError
        data += chunk
    return data


# Replies that are not exactly a documented shape, by user.
MISSHAPEN = {
    "garbage": b"{not json",
    "dupkey": b'{"v":1,"ok":true,"username":"dupkey","username":"x",'
              b'"error":null}',
    "escape": b'{"v":1,"ok":true,"username":"esc\\u0061pe","error":null}',
    "trailing": b'{"v":1,"ok":true,"username":"trailing","error":null}{}',
    "unknown": b'{"v":1,"ok":true,"username":"unknown","error":null,'
               b'"admin":true}',
    "oversize": b'{"v":1,"ok":true,"username":"oversize","error":null}'
                + b" " * 9000,
}


def validate(req):
    try:
        user, group, request_id = (
            base64.b64decode(req["saml_response"], validate=True)
            .decode()
            .split("|")[:3]
        )
    except Exception:
        return {"v": 1, "ok": False, "username": None, "error": "malformed"}

    if request_id != req.get("in_response_to"):
        return {"v": 1, "ok": False, "username": None,
                "error": "request_mismatch"}
    if user == "refused":
        return {"v": 1, "ok": False, "username": None,
                "error": "signature_invalid"}
    if user in MISSHAPEN:
        return MISSHAPEN[user]
    if user == "unsafe":
        return {"v": 1, "ok": True, "username": "../evil", "error": None}
    if user == "contradiction":
        return {"v": 1, "ok": True, "username": user,
                "error": "signature_invalid"}
    if user == "silent":
        return None

    out = {"v": 1, "ok": True, "username": user, "error": None}
    if group:
        out["group"] = group
    out["logout_hint"] = "a<b" if user == "badhint" else logout_hint(user)
    return out


def logout(req):
    hint = req.get("logout_hint", "")
    if hint == logout_hint("refused"):
        return {"v": 1, "ok": False, "url": None, "error": "bad_hint"}
    return {"v": 1, "ok": True, "url": "%s?SAMLRequest=%s" % (LOGOUT_URL, hint),
            "error": None}


# What "start" answers instead of a login URL, by the control file's content.
START_MODES = {
    "refused": {"v": 1, "ok": False, "url": None, "request_id": None,
                "error": "not_configured"},
    "http": {"v": 1, "ok": True, "url": "http://idp.example.com/sso",
             "request_id": "_" + "0" * 40, "error": None},
    "quote": {"v": 1, "ok": True, "url": "https://idp.example.com/'x",
              "request_id": "_" + "0" * 40, "error": None},
    "badid": {"v": 1, "ok": True, "url": LOGIN_URL, "request_id": "_short",
              "error": None},
    "garbage": b"{not json",
}


def start(req, control):
    try:
        mode = open(control).read().strip()
    except OSError:
        mode = ""
    if mode in START_MODES:
        return START_MODES[mode]

    relay_state = req["relay_state"]
    request_id = "_" + secrets.token_hex(20)
    url = "%s?SAMLRequest=%s&RelayState=%s" % (LOGIN_URL, request_id,
                                                 relay_state)
    return {"v": 1, "ok": True, "url": url, "request_id": request_id,
            "error": None}


def serve(conn, log, control):
    with conn:
        try:
            (n,) = struct.unpack(">I", recv_exact(conn, 4))
            req = json.loads(recv_exact(conn, n))
        except Exception:
            return
        log.write("%s\n" % json.dumps({k: v for k, v in req.items()
                                         if k != "saml_response"}))
        log.flush()
        if req.get("op") == "start":
            out = start(req, control)
        elif req.get("op") == "validate":
            out = validate(req)
        elif req.get("op") == "logout":
            out = logout(req)
        else:
            out = {"v": 1, "ok": False, "username": None, "error": "malformed"}
        if out is not None:
            reply(conn, out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--socket", required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--control", required=True)
    args = ap.parse_args()

    if os.path.exists(args.socket):
        os.unlink(args.socket)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.socket)
    srv.listen(16)
    log = open(args.log, "a")
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn, log, args.control),
                         daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
