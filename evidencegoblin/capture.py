"""Runs curl (and later testssl) as argument lists, one at a time, and captures output.

No shell is ever involved: commands are lists passed straight to the program. Filtering
that a report would show as `| grep` is done here in Python, matching grep -F exactly, and
the command line drawn in the image says so.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from evidencegoblin.config import Settings
from evidencegoblin.models import Target

CURL_ERRORS = {
    3: "malformed URL",
    6: "could not resolve host",
    7: "could not connect",
    28: "timed out",
    35: "TLS handshake failed",
    47: "too many redirects",
    51: "certificate does not match the host",
    52: "empty reply from server",
    56: "connection reset while receiving",
    60: "certificate not trusted",
}
CERT_ERRORS = {51, 60}
TESTSSL_ERRORS = {
    255: "bash version too old",
    254: "command line not understood",
    251: "feature not supported",
    250: "problem with its OpenSSL binary",
    249: "DNS lookup tools missing (dig or host)",
    248: "client problem",
    247: "could not resolve the host or IP",
    246: "could not connect",
    245: "unexpected state",
    244: "missing resources",
}


@dataclass
class CommandResult:
    argv: list[str]
    stdout: bytes = b""
    stderr: str = ""
    returncode: int | None = None
    timed_out: bool = False
    truncated: bool = False
    error: str | None = None

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace").replace("\r\n", "\n")

    def failure(self) -> str | None:
        """Why the command did not produce usable output, or None."""
        if self.error:
            return self.error
        if self.timed_out:
            return "timeout"
        if self.truncated:
            return None
        name = os.path.basename(self.argv[0])
        if name in ("smbclient", "netexec", "nxc"):
            return None  # a refused session exits non-zero; its output is the evidence
        if name.startswith("testssl"):
            # testssl's exit code counts findings; only 240 and above are its own errors.
            if self.returncode is not None and self.returncode >= 240:
                meaning = TESTSSL_ERRORS.get(self.returncode, "error")
                return f"testssl exit {self.returncode} ({meaning})"
            return None
        if self.returncode not in (0, None):
            if name == "curl":
                meaning = CURL_ERRORS.get(self.returncode, "error")
                return f"curl exit {self.returncode} ({meaning})"
            return f"{name} exit {self.returncode}"
        return None


def _kill(proc: subprocess.Popen) -> None:
    for sig in (signal.SIGTERM, signal.SIGKILL):
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(proc.pid, sig)
        try:
            proc.wait(3)
            return
        except subprocess.TimeoutExpired:
            continue


def run_command(
    argv: list[str],
    timeout: float,
    max_bytes: int | None = None,
    env: dict[str, str] | None = None,
) -> CommandResult:
    """Run argv with a hard time limit, reading at most max_bytes of stdout.

    The program runs in its own process group, so a timeout, the byte cap or Ctrl+C
    stops it and anything it started.
    """
    result = CommandResult(list(argv))
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=env,
        )
    except OSError as exc:
        result.error = f"{argv[0]} could not start: {exc.strerror or exc}"
        return result
    chunks: list[bytes] = []
    errors: list[bytes] = []

    def read_stdout() -> None:
        size = 0
        while True:
            chunk = proc.stdout.read1(65536)  # type: ignore[union-attr]
            if not chunk:
                return
            if max_bytes is not None and size + len(chunk) > max_bytes:
                chunks.append(chunk[: max_bytes - size])
                result.truncated = True
                _kill(proc)
                return
            chunks.append(chunk)
            size += len(chunk)

    def read_stderr() -> None:
        errors.append(proc.stderr.read(65536))  # type: ignore[union-attr]
        while proc.stderr.read(65536):  # type: ignore[union-attr]
            pass

    readers = [threading.Thread(target=f, daemon=True) for f in (read_stdout, read_stderr)]
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        result.timed_out = True
        _kill(proc)
    except KeyboardInterrupt:
        _kill(proc)
        raise
    finally:
        for reader in readers:
            reader.join(5)
    result.stdout = b"".join(chunks)
    result.stderr = b"".join(errors).decode("utf-8", errors="replace")
    result.returncode = proc.returncode
    return result


class Pacer:
    """Keeps a fixed gap between requests to the target."""

    def __init__(self, gap: float) -> None:
        self.gap = gap
        self.last: float | None = None

    def wait(self) -> None:
        if self.last is not None:
            remaining = self.gap - (time.monotonic() - self.last)
            if remaining > 0:
                time.sleep(remaining)

    def done(self) -> None:
        self.last = time.monotonic()


@dataclass
class Runner:
    settings: Settings
    pacer: Pacer = field(init=False)
    requests: int = 0

    def __post_init__(self) -> None:
        self.pacer = Pacer(self.settings.request_gap)

    def curl(self, argv: list[str], max_bytes: int | None = None) -> CommandResult:
        self.pacer.wait()
        try:
            return run_command(argv, self.settings.curl_timeout, max_bytes)
        finally:
            self.requests += 1
            self.pacer.done()

    def tool(self, argv: list[str], timeout: float) -> CommandResult:
        """nmap, netexec or smbclient, with colour and paging turned off."""
        env = dict(os.environ, NO_COLOR="1", TERM="dumb")
        self.pacer.wait()
        try:
            return run_command(argv, timeout, self.settings.max_page, env)
        finally:
            self.pacer.done()

    def testssl(self, argv: list[str]) -> CommandResult:
        self.pacer.wait()
        try:
            return run_command(argv, self.settings.testssl_timeout)
        finally:
            self.pacer.done()


def testssl_argv(name: str, flags: tuple[str, ...], url: str, ip: str | None) -> list[str]:
    """testssl with plain output, no prompts, no banner, and only the flags given."""
    argv = [name, "--color", "0", "--warnings", "batch", "--quiet", *flags]
    if ip:
        argv += ["--ip", ip]
    return [*argv, url]


def curl_argv(
    options: list[str], url: str, target: Target, settings: Settings, insecure: bool = False
) -> list[str]:
    """The curl command for one request: options, then scope and auth, then the URL.

    --resolve pins the request to the address ProbeGoblin used when the run was pinned;
    -k is only added after curl refused the certificate, as ProbeGoblin never verified it.
    """
    argv = list(options)
    extras: list[str] = []
    if insecure:
        extras.append("-k")
    if target.pinned_ip:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        extras += ["--resolve", f"{parts.hostname}:{port}:{target.pinned_ip}"]
    if settings.cookie:
        extras += ["-H", f"Cookie: {settings.cookie}"]
    for name, value in settings.headers.items():
        extras += ["-H", f"{name}: {value}"]
    return [*argv, *extras, url]


def display(argv: list[str]) -> tuple[str, list[tuple[int, int]]]:
    """Shell-quoted command text and the span of each argument (quotes included) in it."""
    text = ""
    spans: list[tuple[int, int]] = []
    for index, part in enumerate(argv):
        if index:
            text += " "
        quoted = shlex.quote(part)
        spans.append((len(text), len(text) + len(quoted)))
        text += quoted
    return text, spans


def grep_fixed(text: str, literal: str, ignore_case: bool = False) -> list[str]:
    """Lines containing literal, numbered from 1, the same as `grep -n -F` (with -i)."""
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    needle = literal.lower() if ignore_case else literal
    out = []
    for number, line in enumerate(lines, start=1):
        haystack = line.lower() if ignore_case else line
        if needle in haystack:
            out.append(f"{number}:{line}")
    return out


def grep_command(literal: str, ignore_case: bool = False) -> list[str]:
    return ["grep", "-n", *(["-i"] if ignore_case else []), "-F", literal]
