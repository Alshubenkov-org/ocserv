# SPDX-License-Identifier: GPL-2.0-or-later
"""Shared controlled RADIUS peer for packet ordering and transport tests."""

import hashlib
import hmac
import socket
import struct
import subprocess
import sys

SECRET = b"testing123"
PIN = "pin-sha256:xp3scfzy3rOQsv9NcOve/8YVVv+pHr4qNCXEXrNl5s8="


def attributes(packet):
    """Iterate over the attributes in one complete peer request."""
    offset = 20
    while offset < len(packet):
        if offset + 2 > len(packet):
            raise AssertionError("incomplete RADIUS attribute header")
        kind, length = packet[offset:offset + 2]
        if length < 2 or offset + length > len(packet):
            raise AssertionError("malformed RADIUS attribute from ocserv")
        yield kind, packet[offset + 2:offset + length]
        offset += length


def verify_request(packet):
    """Validate the test client's request before allowing a reply."""
    if len(packet) < 20 or len(packet) != int.from_bytes(packet[2:4], "big"):
        raise AssertionError("invalid RADIUS length")
    if packet[0] == 4:
        expected = hashlib.md5(packet[:4] + bytes(16) + packet[20:] + SECRET).digest()
        if not hmac.compare_digest(packet[4:20], expected):
            raise AssertionError("Accounting-Request has an invalid Request Authenticator")
        return
    signed = bytearray(packet)
    offset = 20
    found = False
    for kind, value in attributes(packet):
        if kind == 80:
            if found or len(value) != 16:
                raise AssertionError("invalid or duplicate Message-Authenticator")
            found = True
            actual = value
            signed[offset + 2:offset + 18] = bytes(16)
        offset += len(value) + 2
    if not found or not hmac.compare_digest(
            actual, hmac.new(SECRET, signed, hashlib.md5).digest()):
        raise AssertionError("Access-Request has an invalid Message-Authenticator")
    password = dict(attributes(packet)).get(2, b"")
    if not password or len(password) % 16 or password in (b"test", b"123456"):
        raise AssertionError("User-Password is not protected with RFC 2865 password hiding")
    previous = packet[4:20]
    plaintext = bytearray()
    for start in range(0, len(password), 16):
        block = password[start:start + 16]
        mask = hashlib.md5(SECRET + previous).digest()
        plaintext.extend(a ^ b for a, b in zip(block, mask))
        previous = block
    if plaintext.rstrip(b"\0") not in (b"test", b"123456"):
        raise AssertionError("User-Password does not decrypt to the submitted test password")


def response(packet, code, extra=b"", secret=SECRET):
    """Construct one reply for any of the UDP, stream or encrypted fixtures."""
    if code == 5:
        # Accounting responses use only the response authenticator.
        header = struct.pack("!BBH", code, packet[1], 20)
        return header + hashlib.md5(header + packet[4:20] + secret).digest()
    # RFC 3579: calculate Message-Authenticator with the request authenticator,
    # then calculate the Response Authenticator over the completed attributes.
    attrs = b"\x50\x12" + bytes(16) + extra
    header = struct.pack("!BBH", code, packet[1], 20 + len(attrs))
    digest = hmac.new(secret, header + packet[4:20] + attrs, hashlib.md5).digest()
    attrs = b"\x50\x12" + digest + extra
    authenticator = hashlib.md5(header + packet[4:20] + attrs + secret).digest()
    return header + authenticator + attrs


def respond(peer, packet, address, code, extra=b""):
    """Allow scenarios to withhold, reorder or replay individual replies."""
    peer.sendto(response(packet, code, extra), address)


def udp_peer(address, port):
    """Bind the private endpoint shared by auth and accounting."""
    peer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
    peer.bind((address, int(port)))
    return peer


def run_adapter(transport, command):
    """Let native tests pass complete requests to the same peer over a local socket."""
    secret = {"tls": b"radsec", "dtls": b"radius/dtls"}.get(transport, SECRET)
    # The native side owns radcli, the real sockets and GnuTLS. Use a datagram
    # pair for the decoded packets so no additional framing protocol is needed.
    peer, client = socket.socketpair(type=socket.SOCK_DGRAM)
    with peer, client, subprocess.Popen(command, stdin=client) as proc:
        client.close()
        peer.settimeout(.1)
        try:
            while proc.poll() is None:
                try:
                    packet = peer.recv(4096)
                except socket.timeout:
                    continue
                if len(packet) < 20 or packet[0] not in (1, 4):
                    raise AssertionError("expected a RADIUS request from the adapter")
                peer.send(response(packet, 2 if packet[0] == 1 else 5, secret=secret))
            return proc.returncode
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    sys.exit(run_adapter(sys.argv[1], sys.argv[2:]))
