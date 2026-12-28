#!/usr/bin/env python3
#
# Copyright (C) 2026 Nikos Mavrogiannopoulos
# Copyright (C) 2026 Pierre-Yves Le Borgne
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
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
"""A scriptable AnyConnect client for the ocserv tests.

openconnect is the client for everything a conforming client does. This
tool is for what openconnect cannot be asked to do or does not show: it
reports what the server offered, and sends what it is told to send, even
when a conforming client would refuse to, so that a test checks that the
server enforces a rule instead of relying on the client to.

Every command prints what it observed, one item per line, to standard
output or to the file given with --output, and exits with:

  0  the server did what the command checks for (e.g. accepted a login)
  1  the server refused (e.g. rejected a login)
  2  anything else (no connection, an unexpected response), with the
     reason on stderr, so that a broken exchange is never mistaken for
     a refusal

Every message exchanged with the server is written to standard error or
to the file given with --log, so that a failing test can show what was sent
and what came back.

To add a command, write a cmd_<name>(server, args) function returning one
of the exit codes above and register it with @command. Before adding one,
check whether an option of an existing command covers the request; a new
command is for a request that needs knowledge no command has: a message
format, connection handling, or a rule for judging the outcome.
"""

import argparse
import base64
import html
import http.client
import ipaddress
import os
import re
import socket
import ssl
import struct
import sys
import time
from urllib.parse import urlencode
from xml.sax.saxutils import escape

OK = 0
REFUSED = 1
ERROR = 2

CLIENT_VERSION = "4.8.03036"
# The User-Agent of each class of client ocserv tells apart; it acts on the
# class, not on the exact string
CLIENTS = {
    "anyconnect": "AnyConnect Darwin_i386 " + CLIENT_VERSION,
    "openconnect": "Open AnyConnect VPN Agent v9.12",
    "svc": "Cisco SVC IPPhone Client v1.0",
    "none": None,
}
TIMEOUT = 10


class ProtocolError(Exception):
    """The server answered in a way the command does not expect."""


class ConnectRefused(ProtocolError):
    """The server answered the CONNECT with an error status."""


# ---------------------------------------------------------------------------
# Transport: one TLS connection to a virtual host
# ---------------------------------------------------------------------------


class _VhostConnection(http.client.HTTPSConnection):
    """Connects to an address but names the virtual host in SNI and in the
    Host header, like curl --resolve. The tests' server certificates are
    not verified; a client certificate is presented when one is given."""

    def __init__(self, address, port, vhost, cert=None, key=None):
        self.tls = ssl.create_default_context()
        self.tls.check_hostname = False
        self.tls.verify_mode = ssl.CERT_NONE
        if cert is not None:
            self.tls.load_cert_chain(cert, key)
        super().__init__(vhost, port, timeout=TIMEOUT, context=self.tls)
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port),
                                        self.timeout, self.source_address)
        self.sock = self.tls.wrap_socket(sock, server_hostname=self.host)


class Reply:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers
        self.body = body
        self.set_cookies = headers.get_all("Set-Cookie") or []


class Server:
    """Sends requests to one virtual host as the client named by its
    User-Agent, and keeps the cookies the server sets, as a client must to
    continue a login."""

    def __init__(self, address, port, vhost, user_agent, output, log,
                 cert=None, key=None):
        self.conn = _VhostConnection(address, port, vhost, cert, key)
        self.user_agent = user_agent
        self.cookies = {}
        self.output = output
        self.log = log

    def report(self, line):
        """Prints one item of what the command observed."""
        print(line, file=self.output)

    def trace(self, direction, first_line, body=""):
        """Logs one message of the exchange."""
        print("%s %s" % (direction, first_line), file=self.log)
        for line in body.splitlines():
            print("%s   %s" % (direction, line), file=self.log)

    def post_xml(self, body, path="/"):
        """Posts an AnyConnect aggregate authentication message."""
        return self.request("POST", path, body,
                            {"X-Transcend-Version": "1",
                             "X-Aggregate-Auth": "1"})

    def post_form(self, fields, path):
        """Posts HTML form fields, as the Cisco SVC client does."""
        return self.request(
            "POST", path, urlencode(fields),
            {"Content-Type": "application/x-www-form-urlencoded"})

    def request(self, method, path, body=None, headers=None):
        headers = dict(headers or {})
        if self.user_agent and "User-Agent" not in headers:
            headers["User-Agent"] = self.user_agent
        if self.cookies:
            headers["Cookie"] = "; ".join(
                "%s=%s" % c for c in self.cookies.items())
        self.trace(">", "%s %s" % (method, path), body or "")
        self.conn.request(method, path,
                          None if body is None else body.encode(), headers)
        resp = self.conn.getresponse()
        reply = Reply(resp.status, resp.msg,
                      resp.read().decode(errors="replace"))
        self.trace("<", "HTTP %d %s" % (resp.status, resp.reason),
                   "".join("Set-Cookie: %s\n" % c for c in reply.set_cookies)
                   + reply.body)
        for cookie in reply.set_cookies:
            self._keep(cookie)
        return reply

    def _keep(self, set_cookie):
        name, _, value = set_cookie.split(";", 1)[0].partition("=")
        if value:
            self.cookies[name.strip()] = value
        else:
            self.cookies.pop(name.strip(), None)


# ---------------------------------------------------------------------------
# AnyConnect messages (aggregate authentication, XML)
# ---------------------------------------------------------------------------


def config_auth(msg_type, elements):
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<config-auth client="vpn" type="%s" '
            'aggregate-auth-version="2">\n'
            '<version who="vpn">%s</version>\n'
            '%s</config-auth>\n') % (msg_type, CLIENT_VERSION,
                                     "".join(e + "\n" for e in elements))


def element(name, value):
    return "<%s>%s</%s>" % (name, escape(value), name)


def group_select(group):
    return [] if group is None else [element("group-select", group)]


def init_request(group=None):
    """The message that starts a login; AnyConnect proposes the group it
    used last."""
    return config_auth("init", group_select(group))


def auth_reply(username, password, group=None):
    """The answer to the login form. The username and password go
    together: the server reads the password from the same request as the
    username."""
    return config_auth("auth-reply",
                       ["<auth>" + element("username", username)
                        + element("password", password) + "</auth>"]
                       + group_select(group))


_GROUP_LIST = re.compile(r'<select name="group_list"[^>]*>(.*?)</select>',
                         re.S)
_OPTION = re.compile(r'<option(?: value="([^"]*)")?>([^<]*)</option>')


def offered_groups(form):
    """The (value, label) of each group in the login form, in the order
    offered, or None if the form has no group list."""
    match = _GROUP_LIST.search(form)
    if match is None:
        return None
    groups = []
    for value, label in _OPTION.findall(match.group(1)):
        label = html.unescape(label)
        groups.append((html.unescape(value) if value else label, label))
    return groups


def asks_for_password(form):
    return 'type="password"' in form


_MESSAGE = re.compile(r"<message>(.*?)</message>", re.S)
_AUTH_ID = re.compile(r'<auth id="([^"]*)"')


def messages(body):
    return [html.unescape(m) for m in _MESSAGE.findall(body)]


def auth_ids(body):
    """The id of each <auth> element: "main" for a form, "success" for a
    completed login."""
    return _AUTH_ID.findall(body)


# ---------------------------------------------------------------------------
# CSTP tunnel: IP packets in CSTP records, sent directly over the TLS
# connection once a CONNECT has opened the tunnel
# ---------------------------------------------------------------------------

AC_PKT_DATA = 0
AC_PKT_DISCONNECT = 5
ICMP_ECHO_REPLY = 0
ICMP_ECHO_REQUEST = 8


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    total = (total >> 16) + (total & 0xFFFF)
    total += total >> 16
    return ~total & 0xFFFF


def echo_request(src, dst, ident, seq):
    icmp = struct.pack("!BBHHH", ICMP_ECHO_REQUEST, 0, 0, ident, seq)
    icmp += b"cstp-burst %d" % seq
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), seq, 0, 64,
                     socket.IPPROTO_ICMP, 0, src.packed, dst.packed)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ip + icmp


def echo_reply_seq(packet, src, dst, ident):
    """The sequence number of an echo reply from src to dst, or None."""
    if len(packet) < 28 or packet[0] >> 4 != 4:
        return None
    hlen = (packet[0] & 0x0F) * 4
    if (packet[9] != socket.IPPROTO_ICMP or packet[12:16] != src.packed
            or packet[16:20] != dst.packed or len(packet) < hlen + 8):
        return None
    icmp_type, _, _, reply_ident, seq = struct.unpack(
        "!BBHHH", packet[hlen:hlen + 8])
    if icmp_type != ICMP_ECHO_REPLY or reply_ident != ident:
        return None
    return seq


def cstp_record(payload, packet_type=AC_PKT_DATA):
    # Use the same record framing for data and an explicit client disconnect.
    return b"STF\x01" + struct.pack("!HBB", len(payload), packet_type,
                                    0) + payload


class Tunnel:
    """A tunnel opened with a CONNECT that carries a session cookie, over
    which IPv4 packets travel in CSTP records. Each (name, value) of
    extra_headers is added to the CONNECT request."""

    def __init__(self, server, cookie, extra_headers=(), *, observe=False,
                 full_cookie=False):
        self.server = server
        server.conn.connect()
        self.tls = server.conn.sock
        # OpenConnect supplies the whole Cookie header value, which may
        # contain several fields. A login inside this tool stores only webvpn.
        if not full_cookie:
            cookie = "webvpn=" + cookie
        request = ("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n"
                   "Host: %s\r\n"
                   "User-Agent: %s\r\n"
                   "Cookie: %s\r\n"
                   "X-CSTP-Version: 1\r\n"
                   "X-CSTP-Hostname: cstp-burst\r\n"
                   "X-CSTP-Address-Type: IPv4\r\n"
                   "%s"
                   "\r\n" % (server.conn.host, server.user_agent, cookie,
                             "".join("%s: %s\r\n" % h
                                     for h in extra_headers)))
        first, _, headers = request.partition("\r\n")
        server.trace(">", first, headers.replace("\r\n", "\n"))
        self.tls.sendall(request.encode())
        # Let a controlling test order peer replies after the CONNECT write.
        if observe:
            server.report("CONNECT sent")
            server.output.flush()
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            data = self.tls.recv(4096)
            if not data:
                raise ProtocolError("connection closed before the end of "
                                    "the CONNECT reply: %r" % self.buf)
            self.buf += data
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        server.trace("<", lines[0], "\n".join(lines[1:]))
        self.status = lines[0]
        # Report refusal before unwinding. Success is reported only after
        # the complete CONNECT headers have passed the tunnel checks.
        if not self.status.startswith("HTTP/1.1 200"):
            if observe:
                server.report(self.status)
                server.output.flush()
            raise ConnectRefused("CONNECT refused: %s" % lines[0])
        self.headers = lines[1:]
        self.address = None
        for line in lines[1:]:
            name, _, value = line.partition(":")
            if name.strip().lower() != "x-cstp-address":
                continue
            try:
                self.address = ipaddress.IPv4Address(value.strip())
                break
            except ValueError:
                pass
        if self.address is None:
            raise ProtocolError("no IPv4 X-CSTP-Address in the CONNECT "
                                "reply")

    def send(self, records):
        self.server.trace(">", "%d CSTP record(s)" % len(records))
        # one sendall() per record: each goes out in its own TLS record
        for record in records:
            self.tls.sendall(record)

    def echo_requests(self, target, ident, seqs):
        return [cstp_record(echo_request(self.address, target, ident, s))
                for s in seqs]

    def receive(self, timeout, handle):
        """Call handle(type, payload) for each CSTP packet received, until
        it returns True ("done"), the server closes the connection
        ("closed") or timeout seconds pass ("timeout")."""
        deadline = time.monotonic() + timeout
        while True:
            while len(self.buf) >= 8:
                if self.buf[:4] != b"STF\x01":
                    raise ProtocolError("unexpected data from the server: "
                                        "%r" % self.buf[:16])
                length = struct.unpack("!H", self.buf[4:6])[0]
                if len(self.buf) < 8 + length:
                    break
                packet_type = self.buf[6]
                payload = self.buf[8:8 + length]
                self.buf = self.buf[8 + length:]
                if handle(packet_type, payload):
                    return "done"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return "timeout"
            self.tls.settimeout(remaining)
            try:
                data = self.tls.recv(16384)
            except socket.timeout:
                return "timeout"
            except (ConnectionError, ssl.SSLError):
                return "closed"
            if not data:
                return "closed"
            self.buf += data


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

COMMANDS = {}


def arg(*flags, **options):
    return flags, options


def command(name, *arguments):
    """Registers a command; each argument is an arg(...) passed on to
    argparse. The function's docstring is the command's help, its first
    line the summary in the list of commands."""
    def register(func):
        COMMANDS[name] = (func, arguments)
        return func
    return register


@command("groups",
         arg("--group", help="group to propose, as a client does with the "
             "group it used last"))
def cmd_groups(server, args):
    """Print the groups the login form offers.

    One 'value<TAB>label' line per group, in the order offered."""
    reply = server.post_xml(init_request(group=args.group))
    if reply.status != 200:
        raise ProtocolError("expected the login form, got HTTP %d"
                            % reply.status)
    groups = offered_groups(reply.body)
    if groups is None:
        raise ProtocolError("the login form has no group list:\n"
                            + reply.body)
    for value, label in groups:
        server.report("%s\t%s" % (value, label))
    return OK


@command("init",
         arg("--group", help="group to propose, sent as given even if the "
             "server does not list it"))
def cmd_init(server, args):
    """Start a login and print what the server answered.

    One item per line, headers as the server sent them:
      Content-Type: VALUE
      Message: TEXT                       each message of the form
      Group: value="VALUE" label="LABEL"  each group, in the order offered
      Auth: ID                            each <auth> id ("success" for a
                                          completed login)
      Set-Cookie: HEADER                  each Set-Cookie header"""
    reply = server.post_xml(init_request(group=args.group))
    if reply.status != 200:
        raise ProtocolError("expected an answer to the init message, got "
                            "HTTP %d" % reply.status)
    server.report("Content-Type: %s" % reply.headers.get("Content-Type", ""))
    for text in messages(reply.body):
        server.report("Message: %s" % text)
    for value, label in offered_groups(reply.body) or []:
        server.report('Group: value="%s" label="%s"' % (value, label))
    for auth_id in auth_ids(reply.body):
        server.report("Auth: %s" % auth_id)
    report_cookies(server, reply)
    return OK


def report_cookies(server, reply):
    for cookie in reply.set_cookies:
        server.report("Set-Cookie: %s" % cookie)


@command("form",
         arg("--method", choices=["GET", "POST"], default="POST"),
         arg("--path", default="/auth"),
         arg("--field", action="append", default=[], metavar="NAME=VALUE",
             help="HTML form field to post; repeat for more"))
def cmd_form(server, args):
    """Send HTML form fields, as the Cisco SVC client does.

    Posts the fields given, in order; a request without fields has no
    body. Prints 'Status: CODE' and each Set-Cookie header as
    'Set-Cookie: HEADER'. Succeeds whenever the server answers, so that
    the test judges the answer from what was printed."""
    fields = [field.partition("=")[::2] for field in args.field]
    if fields and args.method != "POST":
        raise ProtocolError("form fields can only be posted")
    if fields:
        reply = server.post_form(fields, args.path)
    else:
        reply = server.request(args.method, args.path)
    server.report("Status: %d" % reply.status)
    report_cookies(server, reply)
    return OK


@command("login",
         arg("--group", help="group to propose, sent as given even if the "
             "form does not offer it"),
         arg("--user", required=True),
         arg("--password", required=True))
def cmd_login(server, args):
    """Log in with a username and password.

    Succeeds if the server issues a session cookie, refuses if it rejects
    the login."""
    reply = server.post_xml(init_request(group=args.group))
    if reply.status != 200 or not asks_for_password(reply.body):
        raise ProtocolError("expected the login form, got HTTP %d"
                            % reply.status)
    reply = server.post_xml(auth_reply(args.user, args.password, args.group))
    if reply.status == 401:
        server.report("login rejected")
        return REFUSED
    if reply.status == 200 and "webvpn" in server.cookies:
        server.report("session cookie issued")
        return OK
    raise ProtocolError("expected a session cookie or a rejection, got "
                        "HTTP %d:\n%s" % (reply.status, reply.body))


@command("connect",
         arg("--group", help="group to propose, sent as given even if the "
             "form does not offer it"),
         arg("--user"), arg("--password"),
         arg("--cookie-stdin", action="store_true",
             help="resume the test login supplied on the first input line"),
         arg("--source-address", help="local address for the CONNECT"),
         arg("--dtls-ciphers", metavar="LIST",
             help="ask for legacy DTLS: send X-DTLS-CipherSuite: LIST, "
             "sent as given even if the server supports none of it"),
         arg("--hold", action="store_true",
             help="report progress and keep the tunnel until EOF or disconnect"))
def cmd_connect(server, args):
    """Log in or resume a test login and report the CONNECT response.

    With --hold, report submission and the HTTP status as separate lines.
    Read 'disconnect' for an orderly disconnect or EOF for transport loss.
    """
    # A test may need several connections for a single OpenConnect login.
    if args.cookie_stdin:
        if args.user is not None or args.password is not None or args.group is not None:
            raise ProtocolError("choose a login or --cookie-stdin")
        cookie = sys.stdin.readline().strip()
        if not cookie or "\r" in cookie:
            raise ProtocolError("expected the OpenConnect cookie line")
    else:
        if args.user is None or args.password is None:
            raise ProtocolError("connect requires --user and --password")
        result = cmd_login(server, args)
        if result != OK:
            return result
        cookie = server.cookies["webvpn"]

    # The second connection can originate from another address in the fixture.
    if args.source_address:
        server.conn.source_address = (args.source_address, 0)
    if args.hold:
        server.conn.timeout = 60
    headers = []
    if args.dtls_ciphers is not None:
        # the server offers no DTLS to a client that sends no master
        # secret, so a cipher list alone would never be answered
        headers = [("X-DTLS-Master-Secret", os.urandom(48).hex()),
                   ("X-DTLS-CipherSuite", args.dtls_ciphers)]
    try:
        tun = Tunnel(server, cookie, headers, observe=args.hold,
                     full_cookie=args.cookie_stdin)
    except ConnectRefused as e:
        server.report(str(e))
        return REFUSED
    if not args.hold:
        for line in tun.headers:
            server.report(line)
        return OK
    # Keep the live tunnel owned by this process until the test releases it.
    server.report(tun.status)
    server.output.flush()
    command_line = sys.stdin.readline()
    if command_line == "disconnect\n":
        tun.send([cstp_record(b"\xb0", packet_type=AC_PKT_DISCONNECT)])
    elif command_line:
        raise ProtocolError("expected disconnect or EOF")
    return OK


# A captured, generic GSSAPI/SPNEGO NTLMSSP Type1 (negotiate) token. Type1
# carries only capability flags, no credentials, so it is not tied to any
# particular username/password and is safe to reuse as a static fixture.
NTLMSSP_TYPE1 = (
    "YEgGBisGAQUFAqA+MDygDjAMBgorBgEEAYI3AgIKoioEKE5UTE1TU1AAAQAAABeCCOIA"
    "AAAAAAAAAAAAAAAAAAAABgIAAAAAAA8="
)


@command("negotiate-fallback",
         arg("--user", required=True),
         arg("--password", required=True))
def cmd_negotiate_fallback(server, args):
    """Fail GSSAPI, then log in with a password on the same connection.

    Sends an NTLMSSP Type1 token, which the server answers with a
    challenge, then the same token again as the continuation, which
    fails, and finally the username and password, all over one connection
    and therefore to one worker. Succeeds if the password login completes,
    refuses if it is rejected."""
    negotiate = {"Authorization": "Negotiate " + NTLMSSP_TYPE1,
                 "X-Support-HTTP-Auth": "1"}
    server.request("GET", "/", headers=negotiate)
    server.request("GET", "/", headers=negotiate)
    reply = server.post_form({"username": args.user,
                              "password": args.password}, "/auth")
    return login_result(server, reply)


@command("oversized",
         arg("--method", choices=["GET", "POST"], default="POST"),
         arg("--path", default="/"),
         arg("--body-size", type=int, default=0,
             help="send a body of this many zero bytes"),
         arg("--headers", type=int, default=0,
             help="add this many 1 KiB X-Test-N headers"),
         arg("--cookie", metavar="NAME:BYTES",
             help="send cookie NAME with the base64 encoding of BYTES "
             "zero bytes as its value"))
def cmd_oversized(server, args):
    """Send a request with an oversized part and report the outcome.

    Prints 'Status: CODE' if the server answered. Succeeds if it
    answered with any status but 413 or 431. Refuses if it answered 413
    or 431, or closed the connection without answering after the TLS
    handshake, even while the request was still being sent: this is how
    ocserv refuses a request over its limits, and also how a worker that
    crashed looks, so a test must check the server's log for crashes."""
    headers = {}
    for i in range(args.headers):
        headers["X-Test-%d" % i] = "A" * 1024
    if args.cookie:
        name, _, size = args.cookie.partition(":")
        value = base64.b64encode(bytes(int(size))).decode()
        headers["Cookie"] = "%s=%s" % (name, value)
    body = None
    if args.method == "POST":
        body = "\0" * args.body_size
        headers["Content-Type"] = "application/x-www-form-urlencoded"

    server.conn.connect()
    try:
        reply = server.request(args.method, args.path, body, headers)
    except (ConnectionError, ssl.SSLError) as e:
        server.report("closed without a response")
        server.trace("<", "connection closed: %s" % e)
        return REFUSED
    server.report("Status: %d" % reply.status)
    return REFUSED if reply.status in (413, 431) else OK


TUNNEL_ARGS = (
    arg("--cookie", required=True,
        help="session cookie (webvpn) to open the tunnel with"),
    arg("--target", type=ipaddress.IPv4Address, required=True,
        help="the server's address in the tunnel"),
    arg("--timeout", type=float, default=10,
        help="seconds to wait for the server"))


@command("cstp-echo",
         *TUNNEL_ARGS,
         arg("--count", type=int, default=20,
             help="echo requests sent back to back"))
def cmd_cstp_echo(server, args):
    """Ping the server through the tunnel, alone and back to back.

    Sends one ICMP echo request in a CSTP record, then COUNT of them back
    to back, each record in its own TLS record. The worker reads the one
    record there is, and must then go back to its event loop to forward
    the reply from the TUN device. Succeeds if every request is answered
    within the timeout, refuses if one is not, or if a data packet which
    is neither IPv4 nor IPv6 arrives."""
    tun = Tunnel(server, args.cookie)
    ident = os.getpid() & 0xFFFF
    replies = set()
    non_ip = []

    def answered(seqs, what):
        def handle(packet_type, payload):
            if packet_type == AC_PKT_DATA and \
                    (not payload or (payload[0] >> 4) not in (4, 6)):
                non_ip.append(payload[:8].hex())
            elif packet_type == AC_PKT_DATA:
                seq = echo_reply_seq(payload, args.target, tun.address,
                                     ident)
                if seq is not None:
                    replies.add(seq)
            return replies.issuperset(seqs)

        result = tun.receive(args.timeout, handle)
        if result != "done":
            server.report("%s: no reply to echo request(s) %s "
                          "(connection %s)"
                          % (what, sorted(set(seqs) - replies), result))
            return False
        server.report("%s answered" % what)
        return True

    tun.send(tun.echo_requests(args.target, ident, [0]))
    if not answered([0], "a single echo request"):
        return REFUSED
    burst = range(1, args.count + 1)
    tun.send(tun.echo_requests(args.target, ident, burst))
    if not answered(burst, "%d echo requests sent back to back"
                    % args.count):
        return REFUSED
    if non_ip:
        server.report("%d data packet(s) neither IPv4 nor IPv6, starting %s"
                      % (len(non_ip), ", ".join(non_ip)))
        return REFUSED
    return OK


@command("cstp-malformed", *TUNNEL_ARGS)
def cmd_cstp_malformed(server, args):
    """Send echo requests, then a record with a malformed CSTP header.

    Succeeds if the server closes the connection within the timeout,
    refuses if it keeps it open."""
    tun = Tunnel(server, args.cookie)
    bad_header = b"XTF\x01" + struct.pack("!HBB", 0, AC_PKT_DATA, 0)
    tun.send(tun.echo_requests(args.target, os.getpid() & 0xFFFF, range(3))
             + [bad_header])
    if tun.receive(args.timeout, lambda packet_type, payload: False) \
            == "closed":
        server.report("the server closed the connection after a malformed "
                      "record")
        return OK
    server.report("the connection was still open %g s after a record with "
                  "a malformed CSTP header" % args.timeout)
    return REFUSED


@command("dtls-hello-rate",
         arg("--group", help="group to propose, sent as given even if the "
             "form does not offer it"),
         arg("--user", required=True),
         arg("--password", required=True),
         arg("--mode", choices=["record-then-hello", "duplicate-hello"],
             default="record-then-hello",
             help="record-then-hello sends a non-handshake DTLS record "
             "before one ClientHello; duplicate-hello sends two "
             "ClientHellos back to back"))
def cmd_dtls_hello_rate(server, args):
    """Probe DTLS ClientHello rate limiting over DTLS 1.2 PSK.

    Opens a CSTP session with PSK-NEGOTIATE (DTLS 1.2 PSK) negotiated.
    In record-then-hello mode, sends a non-handshake DTLS record followed
    immediately by one DTLS 1.2 ClientHello carrying X-DTLS-App-ID in the
    TLS_EXT_APP_ID extension; exits 0 if the server answers with a DTLS
    handshake record and 1 if the server throttles the ClientHello. In
    duplicate-hello mode, requires the first ClientHello to be answered
    (exiting 2 otherwise) and immediately sends a second ClientHello;
    exits 0 if the second ClientHello is answered and 1 if it is
    rate-limited."""
    result = cmd_login(server, args)
    if result != OK:
        raise ProtocolError("pre-step login returned %d, expected %d"
                            % (result, OK))
    headers = [("X-DTLS-CipherSuite", "PSK-NEGOTIATE")]
    tun = Tunnel(server, server.cookies["webvpn"], headers)
    try:
        family = tun.tls.family
        local_ip = tun.tls.getsockname()[0]
        peer_ip = tun.tls.getpeername()[0]
        app_id = None
        for line in tun.headers:
            name, _, value = line.partition(":")
            if name.strip().lower() == "x-dtls-app-id":
                try:
                    app_id = bytes.fromhex(value.strip())
                except ValueError:
                    raise ProtocolError("invalid hex X-DTLS-App-ID: %r"
                                        % value.strip())
                break
        if app_id is None or len(app_id) != 32:
            raise ProtocolError("missing 32-byte X-DTLS-App-ID in CONNECT")

        def build_hello():
            # DTLS 1.2 ClientHello with PSK ciphersuites and TLS_EXT_APP_ID
            # (48018) so ocserv matches the owning worker across modern GnuTLS
            # builds where DTLS 0.9 / SHA1 ciphersuites are disabled.
            rnd = os.urandom(31) + b"\x01"
            ciphers = (
                b"\x00\xa8"  # TLS_PSK_WITH_AES_128_GCM_SHA256
                b"\x00\xa9"  # TLS_PSK_WITH_AES_256_GCM_SHA384
                b"\xcc\xab"  # TLS_PSK_WITH_CHACHA20_POLY1305_SHA256
                b"\x00\xae"  # TLS_PSK_WITH_AES_128_CBC_SHA256
                b"\x00\xaf"  # TLS_PSK_WITH_AES_256_CBC_SHA384
            )
            ext_data = struct.pack("!B", len(app_id)) + app_id
            ext = struct.pack("!HH", 48018, len(ext_data)) + ext_data
            exts = struct.pack("!H", len(ext)) + ext
            body = (b"\xfe\xfd" + rnd + b"\x00" + b"\x00"
                    + struct.pack("!H", len(ciphers)) + ciphers
                    + b"\x01\x00" + exts)
            blen = len(body)
            hsk = (b"\x01" + struct.pack("!I", blen)[1:] + b"\x00\x00"
                   + b"\x00\x00\x00" + struct.pack("!I", blen)[1:] + body)
            return (b"\x16\xfe\xff\x00\x00\x00\x00\x00\x00\x00\x00"
                    + struct.pack("!H", len(hsk)) + hsk)

        def require_server_hello(packet, label):
            if len(packet) < 63 or packet[0] != 22:
                raise ProtocolError("%s: expected DTLS ServerHello (>=63 B), "
                                    "got %d bytes" % (label, len(packet)))
            frag_len = struct.unpack("!H", packet[11:13])[0]
            if frag_len < 50 or (13 + frag_len) > len(packet):
                raise ProtocolError("%s: invalid DTLS record fragment length "
                                    "%d for %d-byte packet"
                                    % (label, frag_len, len(packet)))
            if packet[13] != 2:
                raise ProtocolError("%s: expected ServerHello (2), got "
                                    "handshake type %d" % (label, packet[13]))
            msg_len = struct.unpack("!I", b"\x00" + packet[14:17])[0]
            frag_off = struct.unpack("!I", b"\x00" + packet[19:22])[0]
            frag_data = struct.unpack("!I", b"\x00" + packet[22:25])[0]
            if (frag_off != 0 or frag_data != msg_len or msg_len < 38
                    or (12 + msg_len) > frag_len):
                raise ProtocolError("%s: malformed DTLS ServerHello lengths "
                                    "(msg=%d off=%d frag=%d rec=%d)"
                                    % (label, msg_len, frag_off, frag_data,
                                       frag_len))
            sid_len = packet[59]
            if sid_len > 32 or (38 + sid_len) > msg_len:
                raise ProtocolError("%s: invalid ServerHello session_id "
                                    "length %d in %d-byte body"
                                    % (label, sid_len, msg_len))

        def probe_udp(packet, wait_sec):
            sock = socket.socket(family, socket.SOCK_DGRAM)
            try:
                sock.bind((local_ip, 0))
                sock.settimeout(wait_sec)
                sock.connect((peer_ip, server.conn.port))
                sent = sock.send(packet)
                if sent != len(packet):
                    raise ProtocolError("short UDP send (%d of %d bytes)"
                                        % (sent, len(packet)))
                if wait_sec <= 0:
                    return None
                try:
                    return sock.recv(4096)
                except socket.timeout:
                    return None
            finally:
                sock.close()

        if args.mode == "record-then-hello":
            stale = (b"\x17\xfe\xfd\x00\x01\x00\x00\x00\x00\x00\x01\x00\x10"
                     + (b"\xaa" * 16))
            probe_udp(stale, 0)
            time.sleep(0.2)

            reply = probe_udp(build_hello(), 1.5)
            if reply is None:
                server.report("ClientHello throttled after non-handshake "
                              "record")
                return REFUSED
            require_server_hello(reply, "ClientHello")
            server.report("ClientHello answered after non-handshake record")
            return OK

        first = probe_udp(build_hello(), 1.5)
        if first is None:
            raise ProtocolError("initial ClientHello timed out without "
                                "a DTLS ServerHello")
        require_server_hello(first, "initial ClientHello")
        second = probe_udp(build_hello(), 0.5)
        if second is not None:
            require_server_hello(second, "duplicate ClientHello")
            server.report("duplicate ClientHello answered")
            return OK
        # Confirm UDP DTLS setup recovers right after UDP_FD_RESEND_TIME (3 s)
        # so an unrelated UDP transport failure cannot pass as rate-limiting.
        time.sleep(3.7)
        third = probe_udp(build_hello(), 1.5)
        if third is None:
            raise ProtocolError("post-window ClientHello timed out; cannot "
                                "confirm UDP_FD_RESEND_TIME rate-limiting")
        require_server_hello(third, "post-window ClientHello")
        server.report("duplicate ClientHello rate-limited")
        return REFUSED
    finally:
        tun.tls.close()


def login_result(server, reply):
    """The exit code for the reply that ends a login."""
    if reply.status == 401:
        server.report("login rejected")
        return REFUSED
    if reply.status == 200 and 'auth id="success"' in reply.body:
        server.report("login completed")
        return OK
    raise ProtocolError("expected a completed or a rejected login, got "
                        "HTTP %d:\n%s" % (reply.status, reply.body))


# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--address", required=True,
                        help="address the server listens on")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--host",
                        help="virtual host named in SNI and the Host header "
                        "(default: the address)")
    parser.add_argument("--client", choices=CLIENTS, default="anyconnect",
                        help="class of client to present as, by its "
                        "User-Agent; none sends no User-Agent (default: "
                        "%(default)s)")
    parser.add_argument("--user-agent",
                        help="exact User-Agent to send instead of the "
                        "--client one")
    parser.add_argument("--cert", help="client certificate file")
    parser.add_argument("--key", help="client certificate's key file")
    parser.add_argument("--output", type=argparse.FileType("w"),
                        default=sys.stdout,
                        help="file to print what was observed to "
                        "(default: standard output)")
    parser.add_argument("--log", type=argparse.FileType("w"),
                        default=sys.stderr,
                        help="file to log the exchange with the server to "
                        "(default: standard error)")
    commands = parser.add_subparsers(dest="command")
    commands.required = True
    for name, (func, arguments) in COMMANDS.items():
        sub = commands.add_parser(
            name, help=func.__doc__.split("\n")[0], description=func.__doc__,
            formatter_class=argparse.RawDescriptionHelpFormatter)
        for flags, options in arguments:
            sub.add_argument(*flags, **options)
        sub.set_defaults(func=func)
    args = parser.parse_args()
    user_agent = args.user_agent
    if user_agent is None:
        user_agent = CLIENTS[args.client]

    try:
        server = Server(args.address, args.port, args.host or args.address,
                        user_agent, args.output, args.log, args.cert,
                        args.key)
        return args.func(server, args)
    except (ProtocolError, OSError, http.client.HTTPException) as e:
        print("ERROR: %s" % e, file=sys.stderr)
        if args.log is not sys.stderr:
            print("ERROR: %s" % e, file=args.log)
        return ERROR


if __name__ == "__main__":
    sys.exit(main())
