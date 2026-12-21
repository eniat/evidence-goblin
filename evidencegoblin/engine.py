"""Plans captures from parsed findings, runs them one at a time and records each outcome."""

from __future__ import annotations

import base64
import hashlib
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import mmh3

from evidencegoblin.browser import Browser, BrowserFailed
from evidencegoblin.capture import (
    CERT_ERRORS,
    CommandResult,
    Runner,
    curl_argv,
    display,
    grep_command,
    grep_fixed,
    testssl_argv,
)
from evidencegoblin.config import Settings
from evidencegoblin.models import (
    EVIDENCED,
    SEVERITIES,
    Finding,
    Outcome,
    ParseResult,
    Result,
    Target,
)
from evidencegoblin.render import GAP, Line, blur_spans, merge, render
from evidencegoblin.rules import (
    MANUAL,
    SKIP,
    Box,
    Rule,
    Unsupported,
    base_values,
    fill,
    find_rule,
    find_tool,
)
from evidencegoblin.rules.technology import FAVICON_PIPE

STATUS_LINE = re.compile(r"^HTTP/\S+ (\d{3})")
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
AUTH_PLACEHOLDER = re.compile(r"-H '([^:']+): <(?:cookie|value)>'")
SECONDS_PER_REQUEST = 1.5
Sections = list[tuple[Line, list[Line]]]


class CaptureFailed(Exception):  # noqa: N818 (an outcome, not a crash)
    pass


class NotFound(CaptureFailed):
    """A required box matched nothing, or an absent pattern matched."""


@dataclass
class Capture:
    rule: Rule
    target: Target
    findings: list[Finding]
    values: dict
    finding_values: dict[int, dict] = field(default_factory=dict)  # id(finding) -> values
    path: Path = Path()
    part: str = ""  # one of several images for one finding, such as one library or URL

    @property
    def id_label(self) -> str:
        first, last = self.findings[0].finding_id, self.findings[-1].finding_id
        if first == last:
            return first
        return f"{first}-{last.rsplit('-', 1)[-1]}" if first[:-3] == last[:-3] else first

    @property
    def title(self) -> str:
        if len(self.findings) > 1 and self.rule.group_title:
            return fill(self.rule.group_title, self.values)
        if self.part:
            return f"{self.findings[0].title}: {self.part}"
        return self.findings[0].title

    @property
    def ips(self) -> list[str | None]:
        """Addresses testssl runs against, one run each."""
        if self.target.pinned_ip:
            return [self.target.pinned_ip]
        return list(self.target.ips) or [None]

    @property
    def requests(self) -> int:
        if self.rule.runner in ("browser", "exec"):
            return 1
        if self.rule.runner != "curl":
            return 0
        if self.rule.urls:
            return len(self.values.get(self.rule.urls, []))
        return 2 if self.rule.follow else 1

    @property
    def seconds(self) -> float:
        if self.rule.runner == "testssl":
            per_ip = max(v.get("seconds", 30) for v in self.finding_values.values())
            return per_ip * len(self.ips)
        if self.rule.runner == "exec":
            return self.rule.seconds or 20
        return 0

    def ip_path(self, ip: str | None) -> Path:
        tag = re.sub(r"[^A-Za-z0-9.]", "_", ip or "default")
        return self.path.with_name(f"{self.path.stem}_{tag}.png")

    @property
    def paths(self) -> list[Path]:
        """Every file this capture could write."""
        if self.rule.runner == "testssl" and len(self.ips) > 1:
            return [self.path, *(self.ip_path(ip) for ip in self.ips)]
        return [self.path]


@dataclass
class Produced:
    files: list[Path]
    note: str = ""
    missing: dict[int, str] = field(default_factory=dict)  # id(finding) -> reason


@dataclass
class Plan:
    captures: list[Capture] = field(default_factory=list)
    outcomes: list[Outcome] = field(default_factory=list)
    ignored: int = 0  # OK, NOT ASSESSED and filtered out

    @property
    def targets(self) -> list[Target]:
        seen: list[Target] = []
        for item in [*(c.target for c in self.captures), *(o.target for o in self.outcomes)]:
            if item not in seen:
                seen.append(item)
        return seen

    def estimate(self, settings: Settings) -> float:
        requests = sum(c.requests for c in self.captures if c.rule.runner != "exec")
        tools = sum(c.seconds + settings.request_gap * len(c.ips) for c in self.tls)
        tools += sum(c.seconds + settings.request_gap for c in self.tools)
        return requests * (settings.request_gap + SECONDS_PER_REQUEST) + tools

    @property
    def tools(self) -> list[Capture]:
        return [c for c in self.captures if c.rule.runner == "exec"]

    @property
    def tls(self) -> list[Capture]:
        return [c for c in self.captures if c.rule.runner == "testssl"]


# Selection and planning


def selected(finding: Finding, target: Target, settings: Settings) -> bool:
    if finding.status not in EVIDENCED:
        return False
    if settings.issues_only and finding.status not in SEVERITIES:
        return False
    fid = finding.finding_id.upper()
    if settings.only:
        wanted = {o.upper() for o in settings.only}
        if fid not in wanted and f"{target.host.upper()}:{fid}" not in wanted:
            return False
    for skip in settings.skip:
        token = skip.upper()
        if fid == token or finding.prefix.upper() == token:
            return False
        if token == f"{target.host.upper()}:{fid}":
            return False
    return True


def nmap_options(argv: list[str], values: dict, max_rate: int | None) -> list[str]:
    """What PortGoblin's own nmap run had: the SNI name it sent (its tls.servername script
    argument) and its --max-rate. Its timing template and min-rate are not copied."""
    argv = list(argv)
    extra = values.get("script_args")
    if extra and "--script-args" in argv:
        at = argv.index("--script-args") + 1
        argv[at] = f"{argv[at]},{extra}"
    elif extra and "--script" in argv:
        at = argv.index("--script") + 2
        argv[at:at] = ["--script-args", extra]
    if max_rate:
        at = argv.index("-p") if "-p" in argv else len(argv) - 1  # before the address
        argv[at:at] = ["--max-rate", str(max_rate)]
    return argv


def in_scope(url: str, target: Target) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return bool(host) and host in target.addresses


def missing_auth(finding: Finding, settings: Settings) -> str | None:
    """ProbeGoblin printed placeholders for a cookie or header it was given."""
    for step in finding.reproduce:
        for name in AUTH_PLACEHOLDER.findall(step):
            if name.lower() == "cookie" and not settings.cookie:
                return "ProbeGoblin ran with a cookie; give it with --cookie"
            if name.lower() != "cookie" and name.lower() not in {
                h.lower() for h in settings.headers
            }:
                return f"ProbeGoblin ran with a {name} header; give it with --header"
    return None


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60].rstrip("-") or "finding"


def plan(parsed: list[ParseResult], settings: Settings) -> Plan:
    result = Plan()
    groups: dict[tuple, Capture] = {}
    hosts: dict[tuple[str, str], int] = {}  # (prefix, title): IDs are numbered per report
    for parse in parsed:
        for target in parse.targets:
            if target.skipped_reason:
                continue
            for finding in target.findings:
                if not selected(finding, target, settings):
                    result.ignored += 1
                    continue
                if finding.tool == "portgoblin" and settings.max_hosts is not None:
                    key = (finding.prefix, finding.title)
                    hosts[key] = hosts.get(key, 0) + 1
                    if hosts[key] > settings.max_hosts:
                        reason = f"over --max-hosts {settings.max_hosts}"
                        result.outcomes.append(Outcome(finding, target, Result.SKIPPED, reason))
                        continue
                result.outcomes += _plan_one(finding, target, settings, groups)
    result.captures = list(groups.values())
    used: set[Path] = set()
    for capture in result.captures:
        folder = settings.out_dir / re.sub(r"[^A-Za-z0-9._-]", "_", capture.target.host)
        stem = f"{capture.id_label}_{slug(capture.findings[0].title)}"
        if len(capture.findings) > 1 and capture.rule.group_title:
            stem = f"{capture.id_label}_{slug(capture.title)}"
        if capture.part:
            stem += f"_{slug(capture.part)[:40].rstrip('-')}"
        path = folder / f"{stem}.png"
        number = 2
        while path in used:
            path = folder / f"{stem}-{number}.png"
            number += 1
        used.add(path)
        capture.path = path
    return result


def _plan_one(
    finding: Finding, target: Target, settings: Settings, groups: dict[tuple, Capture]
) -> list[Outcome]:
    found = find_rule(finding)
    if found is None:
        return [Outcome(finding, target, Result.SKIPPED, "no capture rule for this finding yet")]
    rule, match = found
    if rule.kind == MANUAL:
        return [Outcome(finding, target, Result.MANUAL, rule.reason)]
    if rule.kind == SKIP:
        return [Outcome(finding, target, Result.SKIPPED, rule.reason)]
    values = base_values(finding, target, match)
    try:
        if rule.values:
            values.update(rule.values(finding, target))
    except Unsupported as exc:
        return [Outcome(finding, target, exc.result, exc.reason)]
    if "parts" not in values:
        outcome = _admit(rule, finding, target, settings, values, groups)
        return [outcome] if outcome else []
    # One finding, several images: each part names its own rule and values.
    outcomes = []
    for part in values["parts"]:
        label = part["part"]
        if part["rule"].kind in (MANUAL, SKIP):
            result = Result.MANUAL if part["rule"].kind == MANUAL else Result.SKIPPED
            reason = part["values"].get("reason") or part["rule"].reason
            outcomes.append(Outcome(finding, target, result, f"{label}: {reason}"))
            continue
        local = {**values, **part["values"], "part": label}
        local.pop("parts")
        outcome = _admit(part["rule"], finding, target, settings, local, groups, label)
        if outcome:
            outcome.reason = f"{label}: {outcome.reason}"
            outcomes.append(outcome)
    return outcomes


def _admit(
    rule: Rule,
    finding: Finding,
    target: Target,
    settings: Settings,
    values: dict,
    groups: dict[tuple, Capture],
    part: str = "",
) -> Outcome | None:
    """Queue the capture, or the outcome that says why it cannot run."""
    if rule.urls:
        urls = [u for u in values.get(rule.urls, []) if in_scope(u, target)]
        if not urls:
            return Outcome(finding, target, Result.MANUAL, "off-host: no listed URL is in scope")
        values[rule.urls] = urls
        values["url"] = urls[0]
    url = fill(rule.url, values)
    if not in_scope(url, target):
        host = urlsplit(url).hostname or url
        return Outcome(finding, target, Result.MANUAL, f"off-host: {host} is not in the input")
    auth = missing_auth(finding, settings)
    if auth:
        return Outcome(finding, target, Result.FAILED, auth)
    for tool in rule.tools:
        if find_tool(tool) is None:
            return Outcome(finding, target, Result.FAILED, f"{tool} not installed")
    if rule.root and os.geteuid() != 0:
        reason = "UDP scan needs root; run evidencegoblin with sudo"
        return Outcome(finding, target, Result.FAILED, reason)
    if part:
        key: tuple = (id(finding), part)
    else:
        key = (id(target), fill(rule.group, values)) if rule.group else (id(finding),)
    if key not in groups:
        groups[key] = Capture(rule, target, [], values, part=part)
    groups[key].findings.append(finding)
    groups[key].finding_values[id(finding)] = values
    return None


# Running


def _last_status(lines: list[str]) -> int | None:
    """Index of the last HTTP status line."""
    found = None
    for index, line in enumerate(lines):
        if STATUS_LINE.match(line):
            found = index
    return found


def _location(lines: list[str]) -> tuple[int | None, str | None]:
    start = _last_status(lines)
    if start is None:
        return None, None
    status = int(STATUS_LINE.match(lines[start]).group(1))
    for line in lines[start + 1 :]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "location" and value.strip():
            return status, value.strip()
    return status, None


def _split(text: str) -> list[str]:
    lines = text.split("\n")
    while lines and not lines[-1].strip():
        lines.pop()
    while lines and not lines[0].strip():
        lines.pop(0)
    return lines


XXD_BYTES = 64


def xxd(data: bytes) -> list[str]:
    """The same lines `xxd` prints: offset, 16 bytes in pairs, then printable ASCII."""
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset : offset + 16]
        pairs = [chunk[i : i + 2].hex() for i in range(0, len(chunk), 2)]
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{offset:08x}: {' '.join(pairs):<39}  {text}")
    return lines


def cut_body(output: list[Line], keep: int) -> list[Line]:
    """Headers, the first `keep` body lines, then only boxed body lines (gaps shown)."""
    blank = next((i for i, line in enumerate(output) if not line.text.strip()), None)
    if blank is None:
        return output
    head, body = output[: blank + 1], output[blank + 1 :]
    if len(body) <= keep:
        return output
    out = head + body[:keep]
    for line in body[keep:]:
        if line.boxes or line.kind == "caption":
            if out[-1].text != GAP:
                out.append(Line(GAP, kind="gap"))
            out.append(line)
    if out[-1].text != GAP and len(out) < len(output):
        out.append(Line(GAP, kind="gap"))
    out.append(Line(f"# body shown to {keep} lines, plus boxed lines", kind="caption"))
    return out


def _mark(line: Line, regex: re.Pattern, box: Box, long_line: int | None = None) -> bool:
    """Box what regex matches in line. True if anything was boxed. A whole-line box on a line
    longer than long_line (minified JS or HTML) boxes only the match, so the image is cut
    around it instead of showing the start of the line."""
    if box.whole_line and long_line is not None and len(line.text) > long_line:
        box = replace(box, whole_line=False, line_fallback=True)
    if box.whole_line:
        if regex.search(line.text):
            line.boxes = merge([*line.boxes, (0, len(line.text))])
            return True
        return False
    marked = False
    for found in regex.finditer(line.text):
        group = 1 if regex.groups else 0
        start, end = found.span(group)
        if start != -1 and end > start:
            line.boxes = merge([*line.boxes, (start, end)])
            marked = True
        elif box.line_fallback:
            line.boxes = merge([*line.boxes, (0, len(line.text))])
            marked = True
    return marked


@dataclass
class Executor:
    settings: Settings
    runner: Runner
    browser: Browser | None = None

    def run(self, capture: Capture) -> Produced:
        if capture.rule.runner == "testssl":
            return self.run_testssl(capture)
        if capture.rule.runner == "browser":
            return self.run_browser(capture)
        if capture.rule.runner == "exec":
            return self.run_exec(capture)
        try:
            sections, missing, _ = self.curl_sections(capture)
        except NotFound:
            if capture.rule.fallback is None:
                raise
            capture = replace(capture, rule=capture.rule.fallback)
            sections, missing, _ = self.curl_sections(capture)
        title = f"{capture.id_label}  {capture.title}"
        note = fill(capture.rule.note, capture.values) if capture.rule.note else ""
        return Produced([render(title, sections, capture.path, self.settings)], note, missing)

    # curl

    def _request(self, capture: Capture, options: list[str], url: str) -> CommandResult:
        limit = capture.rule.max_bytes or self.settings.max_page
        argv = curl_argv(options, url, capture.target, self.settings)
        result = self.runner.curl(argv, limit)
        if result.returncode in CERT_ERRORS and not result.timed_out:
            argv = curl_argv(options, url, capture.target, self.settings, insecure=True)
            result = self.runner.curl(argv, limit)
        failure = result.failure()
        if failure:
            raise CaptureFailed(failure)
        return result

    def responses(self, capture: Capture) -> list[CommandResult]:
        rule, values = capture.rule, capture.values
        options = [fill(part, values) for part in rule.command]
        if rule.urls:
            return [self._request(capture, options, u) for u in values[rule.urls]]
        url = fill(rule.url, values)
        results = [self._request(capture, options, url)]
        if not rule.follow:
            return results
        seen = {url}
        for _ in range(self.settings.max_redirects):
            status, location = _location(_split(results[-1].text))
            if status is None or not 300 <= status < 400 or not location:
                break
            following = urljoin(url, location)
            if not in_scope(following, capture.target):
                host = urlsplit(following).hostname
                raise CaptureFailed(f"redirect to {host}, which is not in the input")
            if following in seen:
                break  # a loop: every hop up to the repeat is shown
            seen.add(following)
            url = following
            results.append(self._request(capture, options, url))
        return results

    def _blur(self, capture: Capture) -> list[re.Pattern]:
        extra = [re.compile(p) for p in capture.rule.blur]
        extra += [re.compile(p) for p in capture.values.get("blur", [])]  # secrets from Observed
        extra += [re.compile(f"({re.escape(v)})") for v in self.settings.headers.values() if v]
        return extra

    def _output(self, capture: Capture, lines: list[str]) -> list[Line]:
        extra = self._blur(capture)
        keep = [re.compile(k) for k in capture.rule.keep]
        return [
            Line(text, blurs=blur_spans(text, extra), keep=any(k.search(text) for k in keep))
            for text in lines
        ]

    def curl_sections(self, capture: Capture) -> tuple[Sections, dict[int, str], list[str]]:
        rule, values = capture.rule, capture.values
        sections: Sections = []
        for result in self.responses(capture):
            command, spans = display(result.argv)
            boxes = [spans[-1]]
            for wanted in rule.arg_boxes:
                filled = fill(wanted, values)
                boxes += [spans[i] for i, part in enumerate(result.argv) if part == filled]
            literal = fill(rule.grep, values) if rule.grep else ""
            if literal:
                lines = grep_fixed(result.text, literal, rule.grep_ignore_case)
                command += " | " + display(grep_command(literal, rule.grep_ignore_case))[0]
                if not lines:
                    reason = fill(rule.grep_reason, values) if rule.grep_reason else ""
                    raise CaptureFailed(reason or f"no line contains {literal!r}")
            elif rule.pipe == "favicon":
                lines = [str(mmh3.hash(base64.encodebytes(result.stdout)))]
                command += " | " + FAVICON_PIPE
            elif rule.pipe == "sha1sum":
                if result.truncated:
                    size = len(result.stdout)
                    raise CaptureFailed(f"file cut at {size} bytes, so its SHA-1 cannot be checked")
                lines = [f"{hashlib.sha1(result.stdout, usedforsecurity=False).hexdigest()}  -"]
                command += " | sha1sum"
            elif rule.pipe == "xxd":
                lines = xxd(result.stdout[:XXD_BYTES])
                command += f" | xxd -l {XXD_BYTES}"
            else:
                lines = _split(result.text)
            output = self._output(capture, lines)
            if result.truncated:
                output.append(Line(f"# output cut at {len(result.stdout)} bytes", kind="caption"))
            blurs = blur_spans(command, self._blur(capture))
            sections.append((Line(command, merge(boxes), blurs, kind="command"), output))
        missing, signature = self.check(capture, sections)
        for text in values.get("captions", []):
            sections[-1][1].append(Line(f"# {text}", kind="caption"))
        if rule.body_lines is not None:
            head, output = sections[-1]
            sections[-1] = (head, cut_body(output, rule.body_lines))
        return sections, missing, signature

    # nmap, netexec, smbclient

    def run_exec(self, capture: Capture) -> Produced:
        rule, values = capture.rule, capture.values
        argv = list(values["argv"]) if "argv" in values else [fill(p, values) for p in rule.command]
        if argv[0] == "nmap":
            argv = nmap_options(argv, values, capture.target.max_rate)
        argv[0] = find_tool(argv[0]) or argv[0]
        if argv[0] == "nmap" and ":" in values["host"]:
            argv.insert(1, "-6")
        timeout = self.settings.nmap_timeout if argv[0] == "nmap" else self.settings.tool_timeout
        result = self.runner.tool(argv, timeout)
        failure = result.failure()
        if failure:
            raise CaptureFailed(failure)
        text = ANSI.sub("", result.text)
        if rule.merge_stderr:
            text += "\n" + ANSI.sub("", result.stderr)
        command, spans = display(argv)
        boxes = [spans[i] for i, part in enumerate(argv) if values["host"] in part]
        if rule.merge_stderr:
            command += " 2>&1"
        output = self._output(capture, _split(text))
        if not output:
            raise CaptureFailed(f"{argv[0]} printed nothing")
        sections = [(Line(command, merge(boxes), kind="command"), output)]
        missing, _ = self.check(capture, sections)
        title = f"{capture.id_label}  {capture.title}"
        return Produced([render(title, sections, capture.path, self.settings)], "", missing)

    # browser

    def run_browser(self, capture: Capture) -> Produced:
        if self.browser is None:
            self.browser = Browser(self.settings)
        url = fill(capture.rule.url, capture.values)
        self.runner.pacer.wait()
        try:
            if capture.rule.browser == "clickjack":
                path = self.browser.clickjack(capture.target, url, capture.path)
                return Produced([path], f"PoC page saved as {path.stem}_poc.html")
            messages = self.browser.console(capture.target, url)
        except BrowserFailed as exc:
            raise CaptureFailed(str(exc)) from exc
        finally:
            self.runner.pacer.done()
        header = f"Chromium {self.browser.version} console, {url}"
        start = header.rindex(url)
        lines = [f"[{kind}] {text}" for kind, text in messages if "Mixed Content" in text]
        if not lines:
            raise NotFound("no mixed content messages in the console")
        sections = [
            (Line(header, [(start, start + len(url))], kind="header"), self._output(capture, lines))
        ]
        missing, _ = self.check(capture, sections)
        title = f"{capture.id_label}  {capture.title}"
        return Produced([render(title, sections, capture.path, self.settings)], "", missing)

    # testssl

    def run_testssl(self, capture: Capture) -> Produced:
        """One run per IP. Identical boxed lines give one image, otherwise one per IP."""
        name = find_tool("testssl") or "testssl"
        flags = tuple(capture.values["flags"])
        good: list[tuple[str | None, Sections, dict[int, str], list[str]]] = []
        problems: list[str] = []
        for ip in capture.ips:
            argv = testssl_argv(name, flags, capture.target.url, ip)
            result = self.runner.testssl(argv)
            failure = result.failure()
            if failure is None and not _split(result.text):
                failure = "testssl printed nothing"
            if failure:
                problems.append(f"{ip or capture.target.host}: {failure}")
                continue
            command, spans = display(argv)
            head = Line(command, [spans[-1]], kind="command")
            sections = [(head, self._output(capture, _split(result.text)))]
            try:
                missing, signature = self.check(capture, sections)
            except NotFound as exc:
                problems.append(f"{ip or capture.target.host}: {exc}")
                continue
            good.append((ip, sections, missing, signature))
        if not good:
            raise CaptureFailed("; ".join(problems))
        title = f"{capture.id_label}  {capture.title}"
        signatures = {tuple(item[3]) for item in good}
        if len(signatures) == 1:
            ip, sections, missing, _ = good[0]
            note = f"same on all {len(good)} IPs" if len(good) > 1 else ""
            note = "; ".join(filter(None, [note, *problems]))
            return Produced([render(title, sections, capture.path, self.settings)], note, missing)
        files = []
        for ip, sections, _missing, _ in good:
            path = capture.ip_path(ip)
            files.append(render(f"{title}  ({ip})", sections, path, self.settings))
        missing = {}
        for finding in capture.findings:
            seen_on = [ip for ip, _, gaps, _ in good if id(finding) not in gaps]
            if not seen_on:
                missing[id(finding)] = good[0][2][id(finding)]
        note = "; ".join(["differs per IP, one image each", *problems])
        return Produced(files, note, missing)

    # boxes

    def check(self, capture: Capture, sections: Sections) -> tuple[dict[int, str], list[str]]:
        """Place every box and return (findings not found, text of every boxed line).

        A required box that matches nothing raises NotFound. With per_finding boxes, a
        finding whose own pattern matches nothing is returned as missing instead, unless
        none of them matched.
        """
        rule, values = capture.rule, capture.values
        long_line = self.settings.long_line
        last = sections[-1][1]
        start = _last_status([line.text for line in last]) or 0
        if rule.http and _last_status([line.text for line in last]) is None:
            raise CaptureFailed("no HTTP response in the output")
        last_lines = [line for line in last[start:] if line.kind == "output"]
        every = [line for _, output in sections for line in output if line.kind == "output"]
        for pattern, label in rule.absent:
            regex = re.compile(fill(pattern, values, escape=True))
            if any(regex.search(line.text) for line in (every if rule.absent_all else last_lines)):
                raise NotFound(fill(label, values))
        missing: dict[int, str] = {}
        for box in rule.boxes:
            lines = last_lines if box.scope == "last" else every
            if box.per_finding:
                reasons = {}
                refute = re.compile(box.refute) if box.refute else None
                for finding in capture.findings:
                    local = capture.finding_values.get(id(finding), values)
                    regex = re.compile(fill(box.pattern, local, escape=not box.raw))
                    matched = [line for line in lines if regex.search(line.text)]
                    if refute and matched and all(refute.search(m.text) for m in matched):
                        shown = " ".join(matched[0].text.split())[:120]
                        reasons[id(finding)] = f"no longer reported: {shown}"
                        continue
                    hits = [_mark(line, regex, box, long_line) for line in matched]
                    if not any(hits):
                        reasons[id(finding)] = f"not in the output: {fill(box.label, local)}"
                if box.required and len(reasons) == len(capture.findings):
                    raise NotFound(next(iter(reasons.values())))
                missing.update(reasons)
                continue
            items = values.get(box.each, []) if box.each else [None]
            matched = False
            for item in items:
                local = {**values, "item": item} if item is not None else values
                regex = re.compile(fill(box.pattern, local, escape=not box.raw))
                hits = [_mark(line, regex, box, long_line) for line in lines]
                matched = matched or any(hits)
            if box.required and not matched:
                raise NotFound(f"not in the response: {fill(box.label, values)}")
        if rule.verify:
            reason = rule.verify(every, values)
            if reason:
                raise NotFound(reason)
        if rule.need_any and not any(line.boxes for line in every):
            labels = ", ".join(fill(box.label, values) for box in rule.boxes)
            raise NotFound(f"none of these in the output: {labels}")
        if rule.blur_boxes:
            for line in every:
                line.blurs = merge(line.blurs + line.boxes)
        signature = [
            " ".join(line.text[s:e] for s, e in line.boxes) for line in every if line.boxes
        ]
        return missing, [" ".join(text.split()) for text in signature]


def run(
    plan_: Plan,
    settings: Settings,
    runner: Runner | None = None,
    progress: Callable[[Capture], None] | None = None,
) -> tuple[list[Outcome], bool]:
    """Run every capture in order. Ctrl+C stops cleanly; finished images are kept."""
    executor = Executor(settings, runner or Runner(settings))
    try:
        return _run_all(plan_, executor, progress)
    finally:
        if executor.browser is not None:
            executor.browser.close()


def _run_all(
    plan_: Plan, executor: Executor, progress: Callable[[Capture], None] | None
) -> tuple[list[Outcome], bool]:
    outcomes = list(plan_.outcomes)
    interrupted = False
    for index, capture in enumerate(plan_.captures):
        if progress:
            progress(capture)
        try:
            produced = executor.run(capture)
        except CaptureFailed as exc:
            reason = f"{capture.part}: {exc}" if capture.part else str(exc)
            outcomes += [
                Outcome(f, capture.target, Result.FAILED, reason) for f in capture.findings
            ]
            continue
        except OSError as exc:  # font missing or image not writable
            reason = f"could not write the image: {exc}"
            outcomes += [
                Outcome(f, capture.target, Result.FAILED, reason) for f in capture.findings
            ]
            continue
        except KeyboardInterrupt:
            interrupted = True
            for rest in plan_.captures[index:]:
                outcomes += [
                    Outcome(f, rest.target, Result.SKIPPED, "interrupted") for f in rest.findings
                ]
            break
        for finding in capture.findings:
            if id(finding) in produced.missing:
                reason = produced.missing[id(finding)]
                reason = f"{capture.part}: {reason}" if capture.part else reason
                outcomes.append(Outcome(finding, capture.target, Result.FAILED, reason))
            else:
                outcomes.append(
                    Outcome(
                        finding,
                        capture.target,
                        Result.CAPTURED,
                        "; ".join(filter(None, [capture.part, produced.note])),
                        produced.files[0],
                        produced.files[1:],
                    )
                )
    return outcomes, interrupted
