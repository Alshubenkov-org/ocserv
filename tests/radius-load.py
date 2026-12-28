#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the real main/sec-mod/worker path with a controlled UDP peer."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from radius_client import Connection
import radius_peer as radius

# radius-load-client.config uses a 30-second retry interval. Allow one retry
# plus scheduling margin, including after a burst overflows the UDP queue.
AUTH_REPLY_TIMEOUT = 45


def run(client, address, port, radius_port, server_pid, occtl, control):
    children = []
    tunnels = []
    peer = radius.LoadPeer(address, radius_port)

    def start(user):
        process = subprocess.Popen(
            [client, f"{address}:{port}", "--cookieonly", "--user", user,
             "--non-inter", "--passwd-on-stdin", "--servercert", radius.PIN],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        children.append(process)
        process.stdin.write(b"test\n")
        process.stdin.close()
        process.stdin = None
        return process

    def result(process, success=True, timeout=AUTH_REPLY_TIMEOUT):
        output, errors = process.communicate(timeout=timeout)
        if (process.returncode == 0) != success or (success and not output.strip()):
            raise AssertionError(f"login success={success}, exit={process.returncode}: "
                                 f"{errors.decode(errors='replace')}")
        return output.strip().decode()

    def connect(cookie):
        # Each command retains its own tunnel while the batch is outstanding.
        tunnel = Connection(address, port, cookie)
        tunnels.append(tunnel)
        return tunnel

    def users():
        query = subprocess.run([occtl, "-s", control, "-j", "show", "users"],
                               capture_output=True, text=True, timeout=5, check=True)
        return sum(user.get("State") == "connected" for user in json.loads(query.stdout))

    def connect_batch(cookies, expected_starts):
        with ThreadPoolExecutor(max_workers=32) as executor:
            batch = list(executor.map(connect, cookies))
        peer.wait(lambda: len(peer.starts) == expected_starts,
                  f"{expected_starts} independent Accounting Starts", timeout=30)
        # Reply in reverse order to stress request-id correlation on main's
        # asynchronous IPC channel, including bursts larger than 64 frames.
        for packet, remote in reversed(list(peer.starts.values())[-len(batch):]):
            peer.reply(packet, remote)
        for tunnel in batch:
            response = tunnel.status(timeout=30)
            if not response.startswith(b"HTTP/1.1 200"):
                raise AssertionError(f"VPN admission failed: {response[:200]!r}")
        if users() != len(batch):
            raise AssertionError(f"expected {len(batch)} live tunnels, got {users()}")
        return batch

    try:
        print("Holding 256 real-worker Access-Requests", flush=True)
        started = time.monotonic()
        pending = [start(f"load-{index}") for index in range(256)]
        peer.wait(lambda: len(peer.auth) == 256, "256 authentication slots", timeout=45)
        extra = start("overload")
        result(extra, False, timeout=10)
        if "overload" in peer.auth or any(p.poll() is not None for p in pending):
            raise AssertionError("257th login was queued/sent or displaced a held login")
        print(f"256 slots occupied; 257th rejected; elapsed {time.monotonic() - started:.2f}s",
              flush=True)
        peer.hold_auth = False
        for packet, remote in reversed(list(peer.auth.values())):
            peer.reply(packet, remote)
        # All clients share one deadline after the burst. A lost UDP reply
        # must have time to trigger the configured retry, but 256 clients
        # must not each receive a fresh timeout that could hide a stuck batch.
        deadline = time.monotonic() + AUTH_REPLY_TIMEOUT
        cookies = []
        for process in pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError("authentication burst exceeded its shared deadline")
            try:
                cookies.append(result(process, timeout=remaining))
            except subprocess.TimeoutExpired as error:
                raise AssertionError(
                    f"authentication burst exceeded {AUTH_REPLY_TIMEOUT}s; "
                    f"{sum(p.poll() is not None for p in pending)}/256 clients exited; "
                    "RADIUS retry interval is 30s") from error
        result(start("recovered"))

        # Verify loss recovery on every run, even when the earlier burst loses
        # no packets. The existing outage case below still requires failure.
        print("Dropping one authentication reply; waiting for the 30s retry", flush=True)
        result(start("retry-once"))
        if peer.retry_requests != 2:
            raise AssertionError(f"expected two retry-once requests, got {peer.retry_requests}")
        print("Authentication recovered after one lost reply", flush=True)

        print("Opening 128 tunnels with delayed, out-of-order Accounting Starts", flush=True)
        batch = connect_batch(cookies[:128], 128)
        # This is an explicit OpenConnect user disconnect, not a lost TCP
        # connection that retains the cookie until expiry.
        for tunnel in batch:
            tunnel.disconnect()
        peer.wait(lambda: len(peer.stops) == 128, "128 normal disconnect Stops", timeout=30)
        peer.wait(lambda: users() == 0, "workers removed after mass disconnect")
        for tunnel in batch:
            tunnel.close()
            tunnels.remove(tunnel)
        print("128 mass disconnects: all Stops received", flush=True)

        print("Opening another 128 tunnels; keeping them live during a RADIUS outage", flush=True)
        connect_batch(cookies[128:], 256)
        peer.interims.clear()
        peer.drop_accounting = True
        outage = start("unavailable")
        peer.wait(lambda: "unavailable" in peer.auth, "outage Access-Request")
        started = time.monotonic()
        if users() != 128:
            raise AssertionError(f"expected 128 connected users during outage, got {users()}")
        result(outage, False, timeout=80)
        result(start("after-outage"))
        if users() != 128:
            raise AssertionError("RADIUS timeout disrupted established tunnels")
        print(f"Unavailable RADIUS timed out after {time.monotonic() - started:.2f}s; "
              "control channel and new authentication recovered", flush=True)
        peer.wait(lambda: len(peer.interims) >= 128, "Interim requests under load", timeout=10)

        print("Stopping ocserv with 128 live sessions and unanswered accounting", flush=True)
        started = time.monotonic()
        os.kill(int(server_pid), signal.SIGTERM)

        def exited():
            # The shell can reap ocserv before procfs opens stat (ENOENT)
            # or between open and read (ESRCH). It checks the exit status.
            try:
                return Path(f"/proc/{server_pid}/stat").read_text().split()[2] == "Z"
            except (FileNotFoundError, ProcessLookupError):
                return True

        peer.wait(exited, "bounded server shutdown", timeout=10)
        elapsed = time.monotonic() - started
        peer.wait(lambda: len(peer.stops) == 256, "128 shutdown Stops", timeout=5)
        if any(count != 1 for count in peer.stops.values()):
            raise AssertionError("duplicate Stop in normal/shutdown burst")
        print(f"Shutdown {elapsed:.2f}s; all 128 final Stops received without replies; "
              "256 distinct Stops total", flush=True)
    finally:
        for tunnel in tunnels:
            tunnel.close()
        for process in children:
            if process.poll() is None:
                process.kill()
            process.communicate()
        peer.close()


if __name__ == "__main__":
    try:
        run(*sys.argv[1:])
    except (AssertionError, OSError, subprocess.SubprocessError, ValueError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        sys.exit(1)
