#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise ocserv over HTTPS against a controllable UDP RADIUS peer."""

from contextlib import nullcontext
import errno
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

from radius_client import Connection
from radius_peer import PIN, attributes, respond, udp_peer, verify_request


def secmod_state(pid):
    """Treat a reaped sec-mod like a zombie: neither can send another packet."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return "Z"


def nas_identities(scenario, address):
    """Expected (address, identifier) pairs for authentication and accounting."""
    # Keep both backends independent, including when one has only an IP
    # or only an identifier. No explicit NAS options are set in proxy-unset.
    # Without a session address, a configured identifier or the system
    # hostname must stand alone, regardless of the RADIUS transport.
    hostname = socket.gethostname()
    return {
        "nas-configured": (("192.0.2.37", "radcli-auth"), ("2001:db8::37", "radcli-acct")),
        "nas-fallback": ((address, "ocserv-auth"), (address, None)),
        "nas-partial": ((address, "radcli-auth"), ("192.0.2.37", None)),
        "nas-mixed": (("192.0.2.37", "ocserv-auth"), (address, "radcli-acct")),
        "nas-proxy": ((None, "ocserv-auth"), (None, hostname)),
        "nas-proxy-configured": (("192.0.2.37", "radcli-auth"), ("2001:db8::37", "radcli-acct")),
        "nas-proxy-mixed": (("192.0.2.37", "ocserv-auth"), (None, "radcli-acct")),
        "nas-proxy-unset": ((None, hostname), (None, hostname)),
    }[scenario]


def check_nas(packet, stage, identity, session_id=None):
    """Validate all NAS values and correlate accounting with the login."""
    # Compare lists so duplicate addresses, identifiers and session IDs
    # cannot be hidden by conversion to a dictionary.
    attrs = list(attributes(packet))
    ip, identifier = identity
    # An identifier-only request must omit both address attributes.
    expected = []
    if ip is not None:
        if ":" in ip:
            expected.append((95, socket.inet_pton(socket.AF_INET6, ip)))
        else:
            expected.append((4, socket.inet_aton(ip)))
    if identifier is not None:
        expected.append((32, identifier.encode()))
    actual = sorted((k, v) for k, v in attrs if k in (4, 32, 95))
    if actual != sorted(expected):
        raise AssertionError(f"{stage}: expected NAS {sorted(expected)!r}, got {actual!r}")

    # The Access-Request establishes the one nonempty ID used through Stop.
    ids = [v for k, v in attrs if k == 44]
    if len(ids) != 1 or not ids[0]:
        raise AssertionError(f"{stage}: expected one nonempty Acct-Session-Id, got {ids!r}")
    if session_id is not None and ids[0] != session_id:
        raise AssertionError(f"{stage}: expected Acct-Session-Id {session_id!r}, got {ids[0]!r}")
    return ids[0]


def check_nas_accounting(peer, tunnel, secmod, identity, session_id):
    """Observe every datagram from Start until the accounting sender exits."""
    # A filtering receive loop could discard duplicate Starts or a premature
    # Stop. Only Interim-Updates may recur while shutdown is in progress.
    expected = {1}
    deadline = time.monotonic() + 8
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise AssertionError(f"timed out waiting for Acct-Status-Type {expected}")
        peer.settimeout(remaining)
        try:
            packet, remote = peer.recvfrom(4096)
        except socket.timeout as error:
            raise AssertionError(f"timed out waiting for Acct-Status-Type {expected}") from error
        verify_request(packet)
        codes = [int.from_bytes(v, "big") for k, v in attributes(packet) if k == 40]
        if packet[0] != 4 or len(codes) != 1 or codes[0] not in expected:
            raise AssertionError(f"expected Accounting-Request {expected}, got code {packet[0]}, status {codes}")
        code = codes[0]
        stage = {1: "Start", 3: "Interim-Update", 2: "Stop"}[code]
        check_nas(packet, stage, identity, session_id)
        respond(peer, packet, remote, 5)

        # A compensating Stop after a failed CONNECT must never count as a
        # successful admission. Wait for a live session to report statistics.
        if code == 1:
            status = tunnel.status()
            if status != b"HTTP/1.1 200 CONNECTED":
                raise AssertionError(f"expected HTTP 200 CONNECTED, got {status!r}")
            expected = {3}
            deadline = time.monotonic() + 15
        elif code == 3 and expected == {3}:
            # Trigger one final Stop only after the first validated update.
            os.kill(secmod, signal.SIGTERM)
            expected = {2, 3}
            deadline = time.monotonic() + 6
        elif code == 2:
            break

    # Once sec-mod has exited, the socket queue contains any extra packets
    # emitted during shutdown. Check it even when the process exited quickly.
    deadline = time.monotonic() + 5
    while secmod_state(secmod) != "Z":
        if time.monotonic() >= deadline:
            raise AssertionError("sec-mod did not exit after Accounting Stop")
        time.sleep(.01)
    check_peer_empty(peer)


def check_peer_empty(peer):
    """Check for duplicate or misdirected requests after sec-mod has exited."""
    peer.setblocking(False)
    try:
        extra, _ = peer.recvfrom(4096)
    except BlockingIOError:
        return
    extra_status = dict(attributes(extra)).get(40)
    raise AssertionError(f"extra RADIUS packet after Stop, Acct-Status-Type={extra_status!r}")


def run(client, address, port, radius_port, server_pid, server_log, scenario=None,
        fixture_dir=None):
    children = []
    tunnels = []
    # PROXY advertises its frontend, distinct from both RADIUS source addresses.
    use_proxy = (scenario or "").startswith("nas-proxy")
    vpn_address = "127.0.0.4" if use_proxy else address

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

            def connect_cookie(cookie, source_address=None):
                # Record children around the tool's submission event, before
                # the controlled peer can acknowledge an Accounting Start.
                before = set(Path(f"/proc/{server_pid}/task/{server_pid}/children")
                             .read_text().split())
                tunnel = Connection(vpn_address, port, cookie, source_address)
                tunnels.append(tunnel)
                if source_address is not None:
                    return tunnel, None
                after = set(Path(f"/proc/{server_pid}/task/{server_pid}/children")
                            .read_text().split())
                added = after - before
                if len(added) != 1:
                    raise AssertionError(f"expected one new CONNECT worker, got {added}")
                return tunnel, int(added.pop())

            def receive_acct(status, user, timeout=5):
                deadline = time.monotonic() + timeout
                while True:
                    peer.settimeout(max(0.001, deadline - time.monotonic()))
                    packet, remote = peer.recvfrom(4096)
                    verify_request(packet)
                    attrs = dict(attributes(packet))
                    if (packet[0] == 4 and attrs.get(1) == user.encode() and
                            attrs.get(40) == struct.pack("!I", status)):
                        return packet, remote

            def respond_acct(packet, remote):
                """Release a single accounting reply on the shared peer."""
                respond(peer, packet, remote, 5)

            def login_cookie(user):
                """Give each standalone admission scenario its own login."""
                login = start(user)
                packet, remote = receive(user)
                respond(peer, packet, remote, 2)
                return result(login, True)

            if scenario is not None and scenario.startswith(('pending-open', 'pending-roaming')):
                # Authentication completes once. The second TLS connection
                # reuses its cookie while the first Start is still unanswered.
                login = start(scenario)
                packet, remote = receive(scenario)
                respond(peer, packet, remote, 2)
                cookie = result(login, True)
                first, old_worker = connect_cookie(cookie)
                packet, remote = receive_acct(1, scenario)
                session_id = dict(attributes(packet))[44]
                roaming = scenario.startswith('pending-roaming')
                denied = roaming and scenario != 'pending-roaming-allow'
                if not roaming:
                    first.close()
                replacement, _ = connect_cookie(
                    cookie, source_address=os.environ["ROAM_ADDRESS"] if roaming else None)

                # An inadmissible replacement must leave the original request
                # waiting for its Start, even when a per-user policy is used.
                if denied:
                    first.pending(.25)
                    refused = replacement.status(timeout=1)
                    if not refused.startswith(b'HTTP/1.1 401'):
                        raise AssertionError(f'expected roaming rejection, got {refused!r}')
                    print(f'{scenario}: replacement rejected, original still pending', flush=True)
                    replacement = first

                # Keep the Start outstanding long enough to observe an early
                # rejection. Admission is forbidden before its acknowledgement.
                replacement.pending(.75)
                succeeds = scenario != 'pending-open-timeout'
                if succeeds:
                    respond_acct(packet, remote)
                status = replacement.status(timeout=6)
                expected = b'HTTP/1.1 200' if succeeds else b'HTTP/1.1 401'
                if not status.startswith(expected):
                    raise AssertionError(f'expected {expected!r}, got {status!r}')

                # The superseded admission must finish promptly, with no
                # reference holding the old worker until its 120-second timer.
                deadline = time.monotonic() + 5
                while not denied and Path(f'/proc/{old_worker}').exists():
                    if time.monotonic() >= deadline:
                        raise AssertionError('superseded CONNECT worker survived')
                    time.sleep(.01)
                # Shutdown closes the admitted session. A failed Start has
                # already requested its compensating Stop before sending 401.
                os.kill(int(server_pid), signal.SIGTERM)
                stops = 0
                deadline = time.monotonic() + 6
                while True:
                    peer.settimeout(max(.001, deadline - time.monotonic()))
                    try:
                        event, sender = peer.recvfrom(4096)
                    except socket.timeout:
                        if stops != 1:
                            raise AssertionError(f'expected one Stop, got {stops}')
                        break
                    verify_request(event)
                    attrs = dict(attributes(event))
                    if event[0] != 4 or attrs.get(44) != session_id:
                        raise AssertionError('replacement changed the accounting session')
                    kind = int.from_bytes(attrs[40], 'big')
                    if kind == 1:
                        raise AssertionError('replacement sent a second Accounting Start')
                    if kind == 2:
                        stops += 1
                        if stops != 1:
                            raise AssertionError('replacement sent a second Accounting Stop')
                        # Observe a quiet interval after acknowledging the only
                        # Stop, including any shutdown completion callbacks.
                        deadline = time.monotonic() + 1
                    respond_acct(event, sender)
                print(f'{scenario}: {status.decode()}, one Start, one Stop', flush=True)
                return

            if scenario == "late-open":
                user = "late-open"
                login = start(user)
                packet, remote = receive(user)
                respond(peer, packet, remote, 2)
                cookie = result(login, True)

                # A FIFO in this fixture's per-user configuration holds sec-mod
                # inside finish_session_open after Start has succeeded. Opening
                # the writer confirms that sec-mod has reached that exact point.
                gate = Path(fixture_dir) / user
                os.mkfifo(gate, 0o600)
                tunnel, worker = connect_cookie(cookie)
                packet, remote = receive_acct(1, user)
                respond_acct(packet, remote)
                deadline = time.monotonic() + 5
                while True:
                    try:
                        writer = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
                        break
                    except OSError as error:
                        if error.errno != errno.ENXIO or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.01)

                # Wait for main to reap the CONNECT worker before releasing the
                # successful reply. A later CONNECT reads ordinary config again.
                try:
                    gate.unlink()
                    marker = len(Path(server_log).read_text())
                    os.kill(worker, signal.SIGKILL)
                    deadline = time.monotonic() + 5
                    while Path(f"/proc/{worker}").exists():
                        if time.monotonic() >= deadline:
                            raise AssertionError("main did not reap the CONNECT worker")
                        time.sleep(0.01)
                finally:
                    os.close(writer)
                tunnel.close()

                # Observe the compensating close before attempting to reuse
                # the cookie. Neither a fresh login nor a second Start is
                # answered, so only the original retained session can succeed.
                deadline = time.monotonic() + 5
                while True:
                    log = Path(server_log).read_text()[marker:]
                    if "temporarily closing session for late-open " in log:
                        break
                    if "invalidating session of user 'late-open'" in log:
                        raise AssertionError("late session-open invalidated the roaming cookie")
                    if time.monotonic() >= deadline:
                        raise AssertionError("late session-open reference was not released")
                    time.sleep(0.01)
                # sec-mod grants the reference before main checks deny-roaming.
                # A connection refused at this point never owns worker traffic.
                gate.write_text("deny-roaming = true\n")
                marker = len(Path(server_log).read_text())
                refused, _ = connect_cookie(cookie, source_address="127.0.0.3")
                refused.status()
                refused.close()
                deadline = time.monotonic() + 5
                while True:
                    log = Path(server_log).read_text()[marker:]
                    if "temporarily closing session for late-open " in log:
                        break
                    if time.monotonic() >= deadline:
                        raise AssertionError("main did not release the refused open")
                    time.sleep(0.01)
                if "reusing cookie from different IP" not in log:
                    raise AssertionError("main did not reject the alternate client address")
                if "sending msg sm: session close to sec-mod" in log:
                    raise AssertionError("main closed a refused open as a traffic-carrying worker")
                marker = len(Path(server_log).read_text())
                resumed, _ = connect_cookie(cookie)
                resumed.status()
                if "new user session" not in Path(server_log).read_text()[marker:]:
                    raise AssertionError("main did not admit the original cookie on reconnect")
                return

            nas_test = scenario is not None and scenario.startswith("nas-")
            if nas_test or scenario in ("secret-removed", "secret-restore", "answer", "silent"):
                # This isolated invocation starts before any worker exists;
                # the server's only child is the configured sec-mod instance.
                children_path = Path(f"/proc/{server_pid}/task/{server_pid}/children")
                secmods = children_path.read_text().split()
                if len(secmods) != 1:
                    raise AssertionError(f"expected one sec-mod child, got {secmods}")
                secmod = int(secmods[0])
                if nas_test:
                    # Direct logins share one endpoint. Behind HAProxy the
                    # accounting peer must be listening before CONNECT.
                    auth, acct = nas_identities(scenario, address)
                    login = start(scenario)
                    access, remote = receive(scenario)
                    session_id = check_nas(access, "Access-Request", auth)
                    respond(peer, access, remote, 2)
                    if use_proxy:
                        endpoint = udp_peer(os.environ["TEST_ACCT_PEER"], radius_port)
                    else:
                        endpoint = nullcontext(peer)
                    with endpoint as acct_peer:
                        tunnel = Connection(vpn_address, port, result(login, True))
                        tunnels.append(tunnel)
                        check_nas_accounting(acct_peer, tunnel, secmod, acct, session_id)
                        # A duplicate sent to authserver would otherwise go unnoticed.
                        if acct_peer is not peer:
                            check_peer_empty(peer)
                    print(f"{scenario}: HTTP 200 CONNECTED, one Start, Interim-Update and one Stop")
                    return

                if scenario in ("secret-removed", "secret-restore"):
                    servers = Path(fixture_dir) / "servers"
                    saved = servers.with_name("servers.saved")
                    if scenario == "secret-removed":
                        # A previous login must not leave a stale secret in ocserv.
                        login = start(scenario)
                        packet, remote = receive(scenario)
                        respond(peer, packet, remote, 2)
                        result(login, True)
                        servers.rename(saved)

                    # Wait for the local failure before checking the peer's queue.
                    result(start(scenario), False)
                    peer.setblocking(False)
                    try:
                        peer.recvfrom(4096)
                    except BlockingIOError:
                        pass
                    else:
                        raise AssertionError("sent a RADIUS request without a secret")
                    saved.rename(servers)

                    # Validate the password and authenticators on the wire, and
                    # confirm that recovery used the original sec-mod process.
                    login = start(scenario)
                    packet, remote = receive(scenario)
                    respond(peer, packet, remote, 2)
                    connect_cookie(result(login, True))
                    packet, remote = receive_acct(1, scenario)
                    respond_acct(packet, remote)
                    if str(secmod) not in children_path.read_text().split():
                        raise AssertionError("sec-mod was replaced during the secret test")
                    return

                sessions = set()
                for i in range(2):
                    user = f"shutdown-{i}"
                    login = start(user)
                    packet, remote = receive(user)
                    respond(peer, packet, remote, 2)
                    connect_cookie(result(login, True))
                    packet, remote = receive_acct(1, user)
                    sessions.add(dict(attributes(packet))[44])
                # Leave authentication pending as well. Shutdown must cancel
                # it before accounting drain, without admitting its worker.
                start("shutdown-auth")
                receive("shutdown-auth")
                print(f"Checking sec-mod shutdown ({scenario})", flush=True)
                started = time.monotonic()
                os.kill(secmod, signal.SIGTERM)
                stops = []
                while time.monotonic() - started < 4:
                    peer.settimeout(.05)
                    try:
                        packet, remote = peer.recvfrom(4096)
                    except socket.timeout:
                        packet = None
                    if packet is not None:
                        verify_request(packet)
                        attrs = dict(attributes(packet))
                        if packet[0] != 4 or attrs.get(40) != struct.pack("!I", 2):
                            raise AssertionError("shutdown emitted a non-Stop request")
                        stops.append(attrs.get(44))
                        if scenario == "answer":
                            respond_acct(packet, remote)
                    # Zombie also means execution has ended; main owns reaping.
                    state = secmod_state(secmod)
                    if state == "Z":
                        break
                elapsed = time.monotonic() - started
                if state != "Z" or len(stops) != 2 or set(stops) != sessions:
                    raise AssertionError(f"shutdown after {elapsed:.3f}s: state={state}, Stops={stops}, expected={sessions}")
                if scenario == "silent" and not 2.7 <= elapsed < 3.8:
                    raise AssertionError(f"silent shutdown did not use one three-second window: {elapsed:.3f}s")
                if scenario == "answer" and elapsed >= 1.5:
                    raise AssertionError(f"answered shutdown did not finish early: {elapsed:.3f}s")
                print(f"PASS: {len(stops)} unique Stops, sec-mod exited in {elapsed:.3f}s", flush=True)
                return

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

            if scenario == "start-held":
                # The challenge user's fixture produces a large session reply.
                cookie = login_cookie("challenge")
                print("Checking independent login while Accounting Start waits", flush=True)
                tunnel, _ = connect_cookie(cookie)
                accounting, acct_remote = receive_acct(1, "challenge")
                os.kill(int(server_pid), signal.SIGHUP)
                independent = start("during-start")
                packet, remote = receive("during-start")
                respond(peer, packet, remote, 2)
                result(independent, True)
                # Session establishment requires a real TUN only after Start.
                # This test proves progress while Start is held, without TUN/root.
                marker = len(Path(server_log).read_text())
                respond_acct(accounting, acct_remote)
                tunnel.status()
                if "new user session" not in Path(server_log).read_text()[marker:]:
                    raise AssertionError("Accounting-Response did not complete session admission")
                sizes = re.findall(r"message 'sm: session reply' from sec-mod of (\d+) bytes",
                                   Path(server_log).read_text()[marker:])
                if not sizes or max(map(int, sizes)) <= 16384:
                    raise AssertionError(f"expected session reply larger than 16 KiB, got {sizes}")
                tunnel.close()
                return

            if scenario == "start-cancel":
                cancel_cookie = login_cookie("during-start")
                print("Checking cancellation of pending Start and late Accounting-Response", flush=True)
                cancelled_tunnel, worker = connect_cookie(cancel_cookie)
                accounting, acct_remote = receive_acct(1, "during-start")
                os.kill(worker, signal.SIGKILL)
                stop, stop_remote = receive_acct(2, "during-start")
                respond_acct(accounting, acct_remote)
                respond_acct(stop, stop_remote)
                cancelled_tunnel.close()
                return

            if scenario == "start-timeout":
                print("Checking Accounting Start timeout and recovery", flush=True)
                timed = start("acct-timeout")
                packet, remote = receive("acct-timeout")
                respond(peer, packet, remote, 2)
                timed_tunnel, _ = connect_cookie(result(timed, True))
                receive_acct(1, "acct-timeout")
                marker = len(Path(server_log).read_text())
                response = timed_tunnel.status(timeout=20)
                if b"HTTP/1.1 200" in response or "new user session" in Path(server_log).read_text()[marker:]:
                    raise AssertionError("timed-out Start admitted a session")
                stop, remote = receive_acct(2, "acct-timeout")
                respond_acct(stop, remote)
                recovered = start("after-acct-timeout")
                packet, remote = receive("after-acct-timeout")
                respond(peer, packet, remote, 2)
                result(recovered, True)
                return

            if scenario == "start-expired":
                print("Checking cookie expiry while Accounting Start waits", flush=True)
                expiring = start("acct-expired")
                packet, remote = receive("acct-expired")
                respond(peer, packet, remote, 2)
                expiring_cookie = result(expiring, True)
                # The template's cookie-timeout is 30 seconds and sec-mod adds
                # AUTH_SLACK_TIME (15). Cross that deadline within radcli's two
                # five-second attempts, before periodic database cleanup runs.
                time.sleep(42)
                expiring_tunnel, _ = connect_cookie(expiring_cookie)
                accounting, acct_remote = receive_acct(1, "acct-expired")
                time.sleep(4)
                marker = len(Path(server_log).read_text())
                respond_acct(accounting, acct_remote)
                response = expiring_tunnel.status()
                if b"HTTP/1.1 200" in response or "new user session" in Path(server_log).read_text()[marker:]:
                    raise AssertionError("late Start response admitted an expired cookie")
                stop, remote = receive_acct(2, "acct-expired")
                respond_acct(stop, remote)
                return

            raise AssertionError(f"unknown RADIUS scenario {scenario!r}")

    finally:
        for tunnel in tunnels:
            tunnel.close()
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
