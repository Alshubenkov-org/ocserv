# SPDX-License-Identifier: GPL-2.0-or-later
"""Coordinate the project's oc_client command with delayed RADIUS replies."""

import os
import select
import signal
import subprocess


class Connection:
    """One oc-client process owns one TLS connection until the test closes it."""

    def __init__(self, address, port, cookie, source=None):
        # Use common.sh's exported command, including its wrapper selection.
        args = ["bash", "-c", 'oc_client "$@"', "oc_client",
                "--host", "localhost", "--log", os.devnull,
                "connect", "--cookie-stdin", "--hold"]
        if source:
            args += ["--source-address", source]
        self.process = subprocess.Popen(
            args, env=dict(os.environ, ADDRESS=address, PORT=str(port)),
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True, bufsize=0)
        try:
            # Keep the test login out of argv and wait for actual submission.
            self.process.stdin.write(cookie.encode() + b"\n")
            if self._line(15) != b"CONNECT sent":
                raise AssertionError("oc_client did not submit CONNECT")
        except BaseException:
            self.close()
            raise

    def _line(self, timeout):
        # The pipe is unbuffered so select observes each progress notification.
        if not select.select([self.process.stdout], [], [], timeout)[0]:
            raise AssertionError(f"no oc_client response within {timeout}s")
        line = self.process.stdout.readline().strip()
        if not line:
            self.process.wait(timeout=3)
            raise AssertionError(f"oc_client exited {self.process.returncode}: "
                                 f"{self.process.stderr.read().decode(errors='replace')}")
        return line

    def pending(self, timeout):
        # Any status or early EOF before the accounting reply is a failure.
        if select.select([self.process.stdout], [], [], timeout)[0]:
            raise AssertionError(f"premature CONNECT response: {self._line(0)!r}")

    def status(self, timeout=5):
        """Read the CONNECT result independently of the subsequent tunnel lifetime."""
        line = self._line(timeout)
        if not line.startswith(b"HTTP/"):
            raise AssertionError(f"expected CONNECT status, got {line!r}")
        return line

    def disconnect(self):
        """Ask oc-client to signal an orderly user disconnect."""
        self.process.stdin.write(b"disconnect\n")
        if self.process.wait(timeout=5):
            raise AssertionError(f"oc_client disconnect failed: {self.process.stderr.read()!r}")

    def close(self):
        # A pending client may still be blocked on the server's response.
        # Terminate the entire private command group and reap the launcher.
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.process.wait(timeout=5)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()
