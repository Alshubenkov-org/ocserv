#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise ocserv over HTTPS against a controllable UDP RADIUS peer."""

import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import time

from radius_peer import PIN, attributes, respond, udp_peer, verify_request

def run(client, address, port, radius_port, server_pid, server_log, scenario=None,
        fixture_dir=None):
    children = []
    vpn_address = address

    # Only the ban test needs a source outside the server's local subnets.
    client_cmd = [client]
    if scenario == "timeout-ban":
        client_cmd = ["ip", "netns", "exec", os.environ["NSNAME1"], client]

    def start(user, challenge=False):
        options = [] if challenge else ["--non-inter", "--passwd-on-stdin"]
        process = subprocess.Popen(
            [*client_cmd, f"{vpn_address}:{port}", "--cookieonly",
             "--user", user, "--servercert", PIN] + options,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        children.append(process)
        process.stdin.write(b"test\n123456\n" if challenge else b"test\n")
        process.stdin.close()
        process.stdin = None
        return process

    def result(process, succeeds, timeout=5, expected_prompt=None):
        output, errors = process.communicate(timeout=timeout)
        if (process.returncode == 0) != succeeds or (succeeds and not output.strip()):
            raise AssertionError(
                f"expected authentication success={succeeds}, exit={process.returncode}; "
                f"client output: {errors.decode(errors='replace')}"
            )
        if expected_prompt is not None and expected_prompt not in errors:
            raise AssertionError(
                f"expected challenge prompt {expected_prompt!r}; "
                f"client output: {errors.decode(errors='replace')}"
            )
        return output.strip().decode()

    try:
        with udp_peer(address, radius_port) as peer:

            if scenario == 'stats':
                # Use the public control socket to observe main's accumulated
                # deltas, without inspecting sec-mod's private state.
                main_pid = int(server_pid)
                def stats():
                    reply = subprocess.run(
                        [os.environ['OCCTL'], '-s', fixture_dir, '-j', 'show', 'status'],
                        capture_output=True, text=True, timeout=5, check=True)
                    return json.loads(reply.stdout)

                initial = stats()
                secmod = initial['Sec-mod PID']
                baseline = initial['Total authentication failures']
                marker = 'error in sending statistics to main'
                held = [start(f'stats-{i}') for i in range(3)]
                # Wait for all workers to reach RADIUS before pausing the
                # accept loop. Timeout failures then run independently of main.
                users = set()
                peer.settimeout(5)
                while len(users) < len(held):
                    packet, remote = peer.recvfrom(4096)
                    verify_request(packet)
                    users.add(dict(attributes(packet))[1])
                try:
                    os.kill(main_pid, signal.SIGSTOP)
                    # Force real maintenance until both the kernel buffer and
                    # application FIFO refuse another report. Bound setup time.
                    for _ in range(2000):
                        os.kill(secmod, signal.SIGALRM)
                        time.sleep(.002)
                        if marker in Path(server_log).read_text():
                            break
                    else:
                        raise AssertionError('statistics queue did not fill')
                    for process in held:
                        result(process, False, timeout=35)
                    # Repeated failed reports must retain the same delta.
                    for _ in range(3):
                        count = Path(server_log).read_text().count(marker)
                        os.kill(secmod, signal.SIGALRM)
                        time.sleep(.1)
                        if Path(server_log).read_text().count(marker) <= count:
                            raise AssertionError('congested report was not rejected')
                finally:
                    os.kill(main_pid, signal.SIGCONT)

                # The next successful report must catch up, without duplicating
                # the delta when another maintenance pass runs afterwards.
                time.sleep(.5)
                for expected in (3, 3, 4):
                    if expected == 4:
                        result(start('stats-recovered'), False, timeout=35)
                    os.kill(secmod, signal.SIGALRM)
                    deadline = time.monotonic() + 5
                    while True:
                        observed = stats()['Total authentication failures'] - baseline
                        if observed == expected:
                            break
                        if time.monotonic() >= deadline:
                            raise AssertionError(f'expected {expected} failures, got {observed}')
                        time.sleep(.05)
                    print(f'Authentication failures after report: {observed}', flush=True)
                return

            def receive(user, timeout=5):
                deadline = time.monotonic() + timeout
                while True:
                    peer.settimeout(max(0.001, deadline - time.monotonic()))
                    try:
                        packet, remote = peer.recvfrom(4096)
                        verify_request(packet)
                    except socket.timeout as error:
                        raise AssertionError(
                            f"no Access-Request for {user} reached the peer within {timeout}s"
                        ) from error
                    if packet[0] == 4:
                        # Accounting retries must not masquerade as progress
                        # of the independent authentication under test.
                        continue
                    if packet[0] != 1 or len(packet) != int.from_bytes(packet[2:4], "big"):
                        raise AssertionError("expected a complete Access-Request")
                    name = dict(attributes(packet)).get(1, b"").decode()
                    if name == user:
                        return packet, remote
                    if name not in {"slow", "cancel", "timeout"}:
                        raise AssertionError(f"expected user {user}, received {name}")

            if scenario == "reject":
                slow = start("slow")
                held, held_address = receive("slow")

                print("Checking Access-Reject while another request is pending", flush=True)
                rejected = start("reject")
                packet, remote = receive("reject")
                respond(peer, packet, remote, 3)
                result(rejected, False)
                if slow.poll() is not None:
                    raise AssertionError("held authentication completed without a RADIUS reply")
                respond(peer, held, held_address, 2)
                result(slow, True)
                return

            if scenario == "service-type":
                # Every Service-Type is checked, even if an earlier duplicate
                # looked acceptable. Public AVP access must preserve this rule.
                print("Checking conflicting Service-Type attributes", flush=True)
                invalid_service = start("bad-service")
                packet, remote = receive("bad-service")
                respond(peer, packet, remote, 2, struct.pack("!BBIBBI", 6, 6, 2, 6, 6, 1))
                result(invalid_service, False)
                return

            if scenario == "out-of-order":
                slow = start("slow")
                held, held_address = receive("slow")

                print("Checking independent Access-Accept and out-of-order completion", flush=True)
                os.kill(int(server_pid), signal.SIGHUP)
                fast = start("fast")
                packet, remote = receive("fast")
                respond(peer, packet, remote, 2)
                result(fast, True)
                if slow.poll() is not None:
                    raise AssertionError("held authentication consumed another request's reply")
                respond(peer, held, held_address, 2)
                result(slow, True)
                return

            if scenario == "cancel":
                print("Checking worker cancellation and a late Access-Accept", flush=True)
                cancelled = start("cancel")
                packet, remote = receive("cancel")
                # The worker is a test-owned child of ocserv. Kill that worker,
                # because closing the HTTPS client alone does not guarantee the
                # worker has noticed EOF while it is waiting for sec-mod IPC.
                matches = re.findall(r"ocserv\[(\d+)\]: worker\[cancel\]",
                                     Path(server_log).read_text())
                if not matches:
                    raise AssertionError("could not identify the test's cancel worker")
                worker = int(matches[-1])
                os.kill(worker, signal.SIGKILL)
                # OpenConnect may reconnect after its worker disappears. End the
                # client too so this case exercises exactly the cancelled login.
                cancelled.kill()
                output, _ = cancelled.communicate()
                if output.strip():
                    raise AssertionError("cancelled login unexpectedly obtained a cookie")
                respond(peer, packet, remote, 2)
                replacement = start("replacement")
                packet, remote = receive("replacement")
                respond(peer, packet, remote, 3)
                result(replacement, False)
                return

            if scenario == "timeout-ban":
                # Query main through occtl so a failed login alone cannot
                # masquerade as an enforced ban.
                ip = os.environ["CLI_ADDRESS"]

                def scores(*args):
                    reply = subprocess.run(
                        [os.environ["OCCTL"], "-s", fixture_dir, "-j", "show", "ip", *args],
                        capture_output=True, text=True, timeout=5, check=True)
                    return {row["IP"]: row["Score"] for row in json.loads(reply.stdout)}

                # Withhold both responses for each login. Each completed
                # timeout must contribute exactly one password penalty.
                for attempt, expected in enumerate((10, 20, 30), 1):
                    user = f"timeout-{attempt}"
                    login = start(user)
                    receive(user)
                    receive(user)
                    result(login, False, timeout=10)
                    # The worker reply and the score reach different processes.
                    # Allow main to consume the pending score before comparing.
                    deadline = time.monotonic() + 3
                    while True:
                        observed = scores("ban", "points")
                        if observed.get(ip) == expected:
                            break
                        if time.monotonic() >= deadline:
                            raise AssertionError(
                                f"timeout {attempt}: expected {expected} points for {ip}, got {observed}")
                        time.sleep(0.05)
                    print(f"Timeout {attempt}: {expected} points for {ip}", flush=True)

                # A new connection must fail before ocserv contacts RADIUS.
                banned = scores("bans")
                if ip not in banned:
                    raise AssertionError(f"expected {ip} in ban list, got {banned}")
                result(start("blocked"), False)
                peer.setblocking(False)
                try:
                    packet, _ = peer.recvfrom(4096)
                except BlockingIOError:
                    # The failed client has exited without a pending request.
                    pass
                else:
                    raise AssertionError(f"banned client reached RADIUS (code {packet[0]})")

                # Remove only this ban and prove the same client can log in.
                subprocess.run([os.environ["OCCTL"], "-s", fixture_dir, "unban", "ip", ip],
                               check=True, timeout=5)
                recovered = start("recovered")
                packet, remote = receive("recovered")
                respond(peer, packet, remote, 2)
                result(recovered, True)
                print("PASS: IP blocked before RADIUS and login succeeded after unban")
                return

            if scenario == "timeout":
                print("Checking timeout and subsequent recovery", flush=True)
                expired = start("timeout")
                receive("timeout")
                # Two five-second attempts must finish before the worker's
                # 30-second deadline; otherwise OpenConnect may reconnect and
                # hide which layer actually ended the original authentication.
                result(expired, False, timeout=20)
                recovered = start("recovered")
                packet, remote = receive("recovered")
                respond(peer, packet, remote, 2)
                result(recovered, True)
                return

            if scenario in ("challenge", "realm"):
                expected = "challenge"
                if scenario == "realm":
                    # Preserve an explicit realm and send a long composed name intact.
                    realm = os.environ["TEST_RADIUS_REALM"]
                    for user, wire_name in (("bob@other.test", "bob@other.test"),
                                            ("a" * 60, "a" * 60 + "@" + realm)):
                        login = start(user)
                        packet, remote = receive(wire_name)
                        respond(peer, packet, remote, 2)
                        result(login, True)
                    expected += "@" + realm

                # Every challenge round must carry exactly the same User-Name.
                print("Checking Access-Challenge state and completion", flush=True)
                challenged = start("challenge", challenge=True)
                packet, remote = receive(expected)
                state = b"async-second-factor"
                prompt = b"One-time password:"
                instructions = b"Enter your verification code."
                extra = bytes([24, len(state) + 2]) + state
                extra += bytes([18, len(instructions) + 2]) + instructions
                extra += bytes([18, len(prompt) + 2]) + prompt
                respond(peer, packet, remote, 11, extra)
                packet, remote = receive(expected)
                if dict(attributes(packet)).get(24) != state:
                    raise AssertionError("challenge continuation lost its RADIUS State")
                if challenged.poll() is not None:
                    raise AssertionError("challenge completed before final Access-Accept")
                respond(peer, packet, remote, 2)
                result(challenged, True,
                       expected_prompt=instructions + b"\n" + prompt)
                return

            raise AssertionError(f"unknown RADIUS scenario {scenario!r}")

    finally:
        for process in children:
            if process.poll() is None:
                process.kill()
            process.communicate()


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except (AssertionError, OSError, subprocess.TimeoutExpired) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
