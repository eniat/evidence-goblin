"""Plans captures from parsed findings, runs them one at a time and records each outcome."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import mmh3

from evidencegoblin import config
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
from evidencegoblin.coverage import limit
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
MAX_SECTIONS = 6  # commands drawn in one image; more go into a second one
# Long output is trimmed harder when an image holds several commands.
COMPACT = {"trim_after": 16, "trim_head": 3, "trim_context": 1}
NMAP_KEEP = re.compile(r"^(?:PORT\s+STATE\s|\d+/(?:tcp|udp)\s)")
CLOSED = re.compile(r"^(\d+/(?:tcp|udp))\s+(closed|filtered)\s", re.M)
# nmap asks for a service it did not know to be sent in, with the raw answer: nothing to report
FINGERPRINT = re.compile(
    r"^(?:\d+ services? unrecognized despite|SF[-:]|=+NEXT SERVICE|\| fingerprint-strings:)"
)
Sections = list[tuple[Line, list[Line]]]


class CaptureFailed(Exception):  # noqa: N818 (an outcome, not a crash)
    pass


class NotFound(CaptureFailed):
    """A required box matched nothing, or an absent pattern matched."""


def why_not(exc: Exception) -> str:
    text = str(exc)
    if isinstance(exc, OSError):
        return f"could not write the image: {text}"
    if isinstance(exc, NotFound) and not re.search(r"\bnow\b|no longer|only ", text):
        return f"no longer there: {text}"
    return text


@dataclass
class Capture:
    rule: Rule
    target: Target
    findings: list[Finding]
    values: dict
    finding_values: dict[int, dict] = field(default_factory=dict)  # id(finding) -> values
    path: Path = Path()
    part: str = ""  # one of several commands for one finding, such as one library or URL
    more: list[Capture] = field(default_factory=list)  # drawn in the same image
    guests: list[Capture] = field(default_factory=list)  # shown by this command's output too

    @property
    def units(self) -> list[Capture]:
        return [self, *self.more]

    @property
    def shown(self) -> list[Finding]:
        """Every finding this image is about, without the guests."""
        found = {id(f): f for unit in self.units for f in unit.findings}
        return list(found.values())

    @property
    def all_findings(self) -> list[Finding]:
        guests = [f for unit in self.units for guest in unit.guests for f in guest.findings]
        return [*self.shown, *guests]

    @property
    def runs(self) -> list[Capture]:
        """One unit per command that is really run."""
        return [units[0] for units in shared_commands(self.units)]

    @property
    def id_label(self) -> str:
        return label_for(self.shown)

    @property
    def title(self) -> str:
        return self.title_for(self.shown)

    def title_for(self, findings: list[Finding]) -> str:
        if len({f.title for f in findings}) > 1:
            if self.rule.group_title and not self.more:
                return fill(self.rule.group_title, self.values)
            return CLUMP_TITLES.get(findings[0].prefix, findings[0].title)
        if self.part not in ("", "/") and not self.more:
            return f"{findings[0].title}: {config.hide_tokens(self.part)}"
        return findings[0].title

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


ONE_PER_URL = {"COR"}  # several probes of one URL are one image, a section each
CLUMP_TITLES = {
    "COR": "CORS",
    "HDR": "security headers",
    "COO": "cookies",
    "TEC": "technology headers",
    "CCH": "caching headers",
    "LEK": "names in client code",
    "RED": "plain HTTP",
    "TLS": "TLS configuration",
    "SMB": "SMB configuration",
    "MAIL": "mail server commands",
}


def label_for(findings: list[Finding]) -> str:
    """'HDR-001', or 'HDR-001-004' for the findings of one image."""
    ids = [f.finding_id for f in findings if f.prefix == findings[0].prefix]
    first, last = min(ids), max(ids)
    return first if first == last else f"{first}-{last.rsplit('-', 1)[-1]}"


@dataclass
class Produced:
    files: list[Path]
    note: str = ""
    missing: dict[int, str] = field(default_factory=dict)  # id(finding) -> reason
    notes: dict[int, list[str]] = field(default_factory=dict)  # id(finding) -> its own notes
    lost: list[tuple[Finding, str]] = field(default_factory=list)  # parts that did not show
    own: dict[int, Path] = field(default_factory=dict)  # a guest's own image, when it needed one


@dataclass
class Plan:
    captures: list[Capture] = field(default_factory=list)
    outcomes: list[Outcome] = field(default_factory=list)
    ignored: int = 0  # OK, NOT ASSESSED and filtered out
    notes: list[str] = field(default_factory=list)

    @property
    def targets(self) -> list[Target]:
        seen: list[Target] = []
        for item in [*(c.target for c in self.captures), *(o.target for o in self.outcomes)]:
            if item not in seen:
                seen.append(item)
        return seen

    def estimate(self, settings: Settings) -> float:
        requests = sum(c.requests for c in self.runs if c.rule.runner != "exec")
        tools = sum(c.seconds + settings.request_gap * len(c.ips) for c in self.tls)
        tools += sum(c.seconds + settings.request_gap for c in self.tools)
        return requests * (settings.request_gap + SECONDS_PER_REQUEST) + tools

    @property
    def runs(self) -> list[Capture]:
        return [unit for c in self.captures for unit in c.runs]

    @property
    def tools(self) -> list[Capture]:
        return [c for c in self.runs if c.rule.runner == "exec"]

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
    wanted: list[tuple[Finding, Target]] = []
    for parse in parsed:
        for target in parse.targets:
            if target.skipped_reason:
                continue
            for finding in target.findings:
                if selected(finding, target, settings):
                    wanted.append((finding, target))
                else:
                    result.ignored += 1
    left_out: dict[int, str] = {}
    if settings.max_hosts is not None:
        ports = [(f, t) for f, t in wanted if f.tool == "portgoblin" and _captured(f)]
        limited = limit(ports, settings.max_hosts)
        left_out, result.notes = limited.left_out, limited.notes
    for finding, target in wanted:
        if id(finding) not in left_out:
            result.outcomes += _plan_one(finding, target, settings, groups)
    open_ports = {_place(c) for c in groups.values() if c.findings[0].tool == "portgoblin"}
    for finding, target in wanted:
        if id(finding) not in left_out:
            continue
        parts = urlsplit(finding.url)
        shown = (id(target), str(parts.port), parts.scheme) in open_ports
        if shown and find_rule(finding)[0].port_only:  # another image shows this port anyway
            result.outcomes += _plan_one(finding, target, settings, groups)
            continue
        reason = left_out[id(finding)]
        result.outcomes.append(Outcome(finding, target, Result.SKIPPED, reason))
    result.captures = clump(list(groups.values()))
    used: set[Path] = set()
    for capture in result.captures:
        capture.path = _name(capture, settings, used)
        for unit in capture.units:
            for guest in unit.guests:  # only written when the image it is in cannot be made
                guest.path = _name(guest, settings, used)
    return result


def _captured(finding: Finding) -> bool:
    found = find_rule(finding)
    return found is not None and found[0].kind not in (MANUAL, SKIP)


def _name(capture: Capture, settings: Settings, used: set[Path]) -> Path:
    folder = settings.out_dir / re.sub(r"[^A-Za-z0-9._-]", "_", capture.target.host)
    title = capture.title if len(capture.shown) > 1 else capture.shown[0].title
    stem = f"{capture.id_label}_{slug(title)}"
    if capture.part not in ("", "/") and not capture.more:
        stem += f"_{slug(config.hide_tokens(capture.part))[:40].rstrip('-')}"
    path = folder / f"{stem}.png"
    number = 2
    while path in used:
        path = folder / f"{stem}-{number}.png"
        number += 1
    used.add(path)
    return path


# Clumping: one image for what belongs together instead of one per finding, URL or port.


def command_key(capture: Capture) -> tuple:
    """What a capture runs: captures with the same key share one run."""
    rule, values = capture.rule, capture.values
    if rule.runner in ("testssl", "browser"):
        return (id(capture),)
    if "argv" in values:
        return ("exec", *values["argv"])
    command = tuple(fill(part, values) for part in rule.command)
    if rule.runner == "exec":
        return ("exec", *command, values.get("script_args"))
    urls = tuple(values[rule.urls]) if rule.urls else (fill(rule.url, values),)
    grep = fill(rule.grep, values) if rule.grep else ""
    return ("curl", *command, urls, rule.follow, grep, rule.grep_ignore_case, rule.pipe)


def shared_commands(units: list[Capture]) -> list[list[Capture]]:
    found: dict[tuple, list[Capture]] = {}
    for unit in units:
        found.setdefault(command_key(unit), []).append(unit)
    return list(found.values())


def _place(capture: Capture) -> tuple:
    """The host, port and protocol an nmap capture shows as open."""
    scheme = capture.findings[0].url.split("://", 1)[0]
    return id(capture.target), str(capture.values.get("port")), scheme


def clump(captures: list[Capture]) -> list[Capture]:
    """One image for: every part of one finding (JavaScript libraries, URLs); findings of one
    module that the same command shows; and one title on several URLs or ports of a target. A
    finding that only needs its port shown open goes into another image of that port."""
    clumps: list[list[Capture]] = []
    where: dict[tuple, int] = {}  # what joins captures -> index in clumps
    plain = [c for c in captures if c.rule.port_only]
    for capture in captures:
        if capture.rule.runner in ("testssl", "browser"):
            clumps.append([capture])
            continue
        if capture.rule.port_only:
            continue
        first = capture.findings[0]
        keys = [
            ("finding", id(first)),
            ("command", id(capture.target), first.prefix, command_key(capture)),
            ("title", id(capture.target), first.prefix, first.title, id(capture.rule)),
        ]
        if capture.part:
            keys = keys[:2]
        elif first.prefix in ONE_PER_URL:
            keys.append(("url", id(capture.target), first.prefix, first.url))
        joined = sorted({where[key] for key in keys if key in where})
        home = joined[0] if joined else len(clumps)
        if not joined:
            clumps.append([])
        for index in joined[1:]:
            clumps[home] += clumps[index]
            clumps[index] = []
            where = {key: home if at == index else at for key, at in where.items()}
        clumps[home].append(capture)
        where |= dict.fromkeys(keys, home)
    ports: dict[tuple, Capture] = {}
    for capture in captures:
        if capture.rule.shows_port:
            ports.setdefault(_place(capture), capture)
    order = {prefix: at for at, prefix in enumerate(("VER", "EOL", "CLEAR", "EXPOSE"))}
    titles: dict[tuple, list[Capture]] = {}
    for capture in sorted(plain, key=lambda c: order.get(c.findings[0].prefix, 9)):
        host = ports.setdefault(_place(capture), capture)
        if host is not capture:
            host.guests.append(capture)
            continue
        first = capture.findings[0]
        key = (id(capture.target), first.prefix, first.title)
        if key not in titles:
            titles[key] = []
            clumps.append(titles[key])
        titles[key].append(capture)
    out: list[Capture] = []
    for members in clumps:
        runs = shared_commands(members)
        for start in range(0, len(runs), MAX_SECTIONS):
            first, *rest = [c for units in runs[start : start + MAX_SECTIONS] for c in units]
            first.more = rest
            out.append(first)
    position = {id(c): at for at, c in enumerate(captures)}
    return sorted(out, key=lambda c: position[id(c)])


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


HIDDEN = "xxxxxxxx"  # drawn blurred in place of a value, so no value reaches the image


def blurred_json(data: bytes, fields: set[str]) -> list[Line]:
    """What python3 -m json.tool prints, with every value replaced before it is drawn. A key
    that ProbeGoblin did not list as a field can be data itself (a map by email address), so it
    is hidden too."""
    try:
        document = json.loads(data)
    except (ValueError, RecursionError):
        raise CaptureFailed(
            "the response is not JSON now, so its values cannot be blurred for certain"
        ) from None
    lines: list[Line] = []

    def add(text: str, hidden: list[tuple[int, int]]) -> None:
        lines.append(Line(text, blurs=hidden))

    def walk(value, indent: int, key: str | None, last: bool) -> None:
        text, hidden = " " * indent, []
        if key is not None:
            name = key if key in fields else HIDDEN
            if name == HIDDEN:
                hidden.append((indent + 1, indent + 1 + len(HIDDEN)))
            text += f'"{name}": '
        comma = "" if last else ","
        if isinstance(value, dict | list) and value:
            opening, closing = "{}" if isinstance(value, dict) else "[]"
            add(text + opening, hidden)
            items = list(value.items()) if isinstance(value, dict) else [(None, v) for v in value]
            for at, (inner, item) in enumerate(items):
                walk(item, indent + 4, inner, at == len(items) - 1)
            add(" " * indent + closing + comma, [])
        else:
            hidden.append((len(text), len(text) + len(HIDDEN)))
            add(text + HIDDEN + comma, hidden)

    walk(document, 0, None, True)
    return lines


def cut_fingerprints(lines: list[str]) -> list[str]:
    """nmap's output without the raw answers of services it did not recognise."""
    out: list[str] = []
    strings = False  # inside fingerprint-strings, until the next script or the end of the table
    for text in lines:
        if strings and re.match(r"\|(?:_ ?\s{2,}|\s{2,})", text):
            strings = not text.startswith("|_")
            continue
        strings = text.startswith("| fingerprint-strings:")
        if not FINGERPRINT.match(text):
            out.append(text)
    return out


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
        return self.run_units(capture)

    def run_units(self, capture: Capture) -> Produced:
        """curl and nmap captures: each command once, each finding judged on its own. Whatever
        no longer shows is left out of the image and reported with its reason."""
        produced = Produced([])
        drawn: Sections = []
        shown: list[Finding] = []
        failed: dict[int, str] = {}
        kept: list[Capture] = []
        for units in shared_commands(capture.units):
            sections, good = self._run_shared(units, produced, failed)
            for unit in units:
                self._run_guests(unit, sections if unit in good else None, produced, failed)
            for unit in good:
                # a part proves its finding even when an earlier part of it failed
                proven = [f for f in unit.findings if unit.part or id(f) not in failed]
                shown += [f for f in proven if f not in shown]
            kept += good
            if good:
                if units[0].part and len(capture.units) > 1:
                    heading = ", ".join(dict.fromkeys(unit.part for unit in good))
                    sections[0][0].heading = config.hide_tokens(f"# {heading}")
                drawn += sections
        shown_ids = {id(f) for f in shown}
        for unit in capture.units:
            for finding in unit.findings:
                if id(finding) in shown_ids:
                    continue
                produced.missing[id(finding)] = failed.get(id(finding), "not in the output")
        produced.lost = [(f, why) for f, why in produced.lost if id(f) in shown_ids]
        for finding in shown:
            parts = [unit.part for unit in kept if unit.part and finding in unit.findings]
            if parts:
                produced.notes.setdefault(id(finding), []).insert(0, ", ".join(parts))
        if not drawn:
            return produced
        settings = replace(self.settings, **COMPACT) if len(drawn) > 2 else self.settings
        title = f"{label_for(shown)}  {capture.title_for(shown)}"
        produced.files = [render(title, drawn, capture.path, settings)]
        return produced

    def _run_shared(
        self, units: list[Capture], produced: Produced, failed: dict[int, str]
    ) -> tuple[Sections, list[Capture]]:
        """One command, and the units whose proof is in its output."""
        good: list[Capture] = []
        try:
            sections = self.fetch(units[0], units)
        except CaptureFailed as exc:
            for unit in units:
                self._fail(unit, exc, produced, failed)
            return [], good
        captions: list[str] = []
        extra: Sections = []  # from fallback commands
        direct = False
        for unit in units:
            use = unit
            try:
                missing = self._judge(unit, sections)
                direct = True
                captions += [c for c in unit.values.get("captions", []) if c not in captions]
            except CaptureFailed as exc:
                if not isinstance(exc, NotFound) or unit.rule.fallback is None:
                    self._fail(unit, exc, produced, failed)
                    continue
                use = replace(unit, rule=unit.rule.fallback)
                try:
                    second = self.fetch(use, [use])
                    missing = self._judge(use, second)
                except CaptureFailed as again:
                    self._fail(unit, again, produced, failed)
                    continue
                extra += second
            failed.update(missing)
            good.append(unit)
            self._notes(use, produced)
        if not direct:
            return extra, good
        self.finish(sections, captions, units)
        return [*sections, *extra], good

    @staticmethod
    def finish(sections: Sections, captions: list[str], units: list[Capture]) -> None:
        for text in captions:
            sections[-1][1].append(Line(f"# {text}", kind="caption"))
        limits = [u.rule.body_lines for u in units if u.rule.body_lines is not None]
        if limits:
            head, output = sections[-1]
            sections[-1] = (head, cut_body(output, max(limits)))

    def _judge(self, unit: Capture, sections: Sections) -> dict[int, str]:
        """check(), with the boxes put back as they were when the proof is not there."""
        lines = [line for head, output in sections for line in (head, *output)]
        before = [(line, list(line.boxes), list(line.blurs)) for line in lines]
        try:
            return self.check(unit, sections)[0]
        except CaptureFailed:
            for line, boxes, blurs in before:
                line.boxes, line.blurs = boxes, blurs
            raise

    def _notes(self, unit: Capture, produced: Produced) -> None:
        notes = [fill(unit.rule.note, unit.values)] if unit.rule.note else []
        gone = unit.values.get("gone") or []
        if gone:
            notes.append(f"no longer there: {', '.join(gone)}")
        for finding in unit.findings:
            for text in filter(None, notes):
                own = produced.notes.setdefault(id(finding), [])
                own.append(f"{unit.part}: {text}" if unit.part else text)

    def _fail(self, unit: Capture, exc: Exception, produced: Produced, failed: dict) -> None:
        reason = why_not(exc)
        for finding in unit.findings:
            if unit.part:
                produced.lost.append((finding, f"{unit.part}: {reason}"))
                before = failed.get(id(finding))
                reason_all = f"{unit.part}: {reason}"
                failed[id(finding)] = f"{before}; {reason_all}" if before else reason_all
            else:
                failed[id(finding)] = reason

    def _run_guests(
        self, unit: Capture, sections: Sections | None, produced: Produced, failed: dict
    ) -> None:
        """Findings that only need this port shown open: boxed in the same output, or in an
        image of their own when that output could not be used."""
        for guest in unit.guests:
            if sections is not None:
                try:
                    self._judge(guest, sections)
                    for finding in guest.findings:
                        note = f"shown in the {label_for(unit.findings)} image"
                        produced.notes.setdefault(id(finding), []).append(note)
                    continue
                except CaptureFailed:
                    pass
            alone = self.run_units(replace(guest, guests=[], more=[]))
            produced.missing.update(alone.missing)
            for key, notes in alone.notes.items():
                produced.notes.setdefault(key, []).extend(notes)
            for finding in guest.findings:
                if alone.files:
                    produced.own[id(finding)] = alone.files[0]

    def fetch(self, unit: Capture, units: list[Capture]) -> Sections:
        """Run the units' one command and return its output, blurred for all of them."""
        sections = self.exec_output(unit) if unit.rule.runner == "exec" else self.curl_output(unit)
        for other in [*units, *(g for u in units for g in u.guests)]:
            if other is unit:
                continue
            extra = self._blur(other)
            for head, output in sections:
                for line in (head, *output):
                    line.blurs = merge([*line.blurs, *blur_spans(line.text, extra)])
        return sections

    # curl

    def _request(self, capture: Capture, options: list[str], url: str) -> CommandResult:
        limit = capture.rule.max_bytes or self.settings.max_page
        settings = self.settings
        if capture.rule.no_auth:
            settings = replace(settings, cookie=None, headers={})
        argv = curl_argv(options, url, capture.target, settings)
        result = self.runner.curl(argv, limit)
        if result.returncode in CERT_ERRORS and not result.timed_out:
            argv = curl_argv(options, url, capture.target, settings, insecure=True)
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

    def _blur(self, capture: Capture, output: bool = True) -> list[re.Pattern]:
        """Blur patterns; a rule's own are for what the tool printed, not for the command."""
        extra = [re.compile(p) for p in capture.rule.blur] if output else []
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

    def curl_output(self, capture: Capture) -> Sections:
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
            elif rule.pipe == "json":
                if result.truncated:
                    size = len(result.stdout)
                    raise CaptureFailed(f"cut at {size} bytes, so its values cannot be blurred")
                rows = blurred_json(result.stdout, set(values["fields"]))
                command += " | python3 -m json.tool"
                blurs = blur_spans(command, self._blur(capture, output=False))
                sections.append((Line(command, merge(boxes), blurs, kind="command"), rows))
                continue
            elif rule.pipe == "xxd":
                lines = xxd(result.stdout[:XXD_BYTES])
                command += f" | xxd -l {XXD_BYTES}"
            else:
                lines = _split(result.text)
            output = self._output(capture, lines)
            if result.truncated:
                output.append(Line(f"# output cut at {len(result.stdout)} bytes", kind="caption"))
            blurs = blur_spans(command, self._blur(capture, output=False))
            sections.append((Line(command, merge(boxes), blurs, kind="command"), output))
        return sections

    # nmap, netexec, smbclient

    def exec_output(self, capture: Capture) -> Sections:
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
        shut = CLOSED.search(text) if argv[0] == "nmap" else None
        if shut:
            raise CaptureFailed(f"no longer there: port {shut.group(1)} is {shut.group(2)} now")
        if rule.merge_stderr:
            text += "\n" + ANSI.sub("", result.stderr)
        command, spans = display(argv)
        boxes = [spans[i] for i, part in enumerate(argv) if values["host"] in part]
        if rule.merge_stderr:
            command += " 2>&1"
        lines = _split(text)
        if argv[0] == "nmap":
            lines = cut_fingerprints(lines)
        output = self._output(capture, lines)
        if not output:
            raise CaptureFailed(f"{argv[0]} printed nothing")
        if argv[0] == "nmap":
            for line in output:
                line.keep = line.keep or bool(NMAP_KEEP.match(line.text))
        return [(Line(command, merge(boxes), kind="command"), output)]

    # browser

    def run_browser(self, capture: Capture) -> Produced:
        if self.browser is None:
            self.browser = Browser(self.settings)
        url = fill(capture.rule.url, capture.values)
        self.runner.pacer.wait()
        try:
            if capture.rule.browser == "clickjack":
                return self._clickjack(capture)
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

    def _clickjack(self, capture: Capture) -> Produced:
        """The first page that is framed: --login, a login page from the file, the finding's."""
        target, listed = capture.target, capture.values["pages"]
        given = [urljoin(target.url, login) for login in self.settings.login]
        tried = []
        for url in dict.fromkeys([*given, *listed]):
            if not in_scope(url, target):
                tried.append(f"{url}: not a host in the input")
                continue
            try:
                # a login page that answers 404 is not one; the finding's own page is as it was
                path = self.browser.clickjack(target, url, capture.path, url != listed[-1])
            except BrowserFailed as exc:
                tried.append(f"{url}: {exc}")
                continue
            note = f"framed {url}, PoC page saved as {path.stem}_poc.html"
            return Produced([path], "; ".join([note, *(f"not used: {t}" for t in tried)]))
        raise CaptureFailed("; ".join(tried))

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
            if gone := capture.values.get("gone"):
                where = f"{ip}: " if len(capture.ips) > 1 else ""
                problems.append(f"{where}no longer there: {', '.join(gone)}")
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
        values["gone"] = []  # listed problems the output no longer has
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
            names = dict(zip(items, values.get("names", []), strict=False)) if box.each else {}
            for item in items:
                local = {**values, "item": item} if item is not None else values
                regex = re.compile(fill(box.pattern, local, escape=not box.raw))
                hits = [_mark(line, regex, box, long_line) for line in lines]
                matched = matched or any(hits)
                if not any(hits) and item in names:
                    values["gone"].append(names[item])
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
        except (CaptureFailed, OSError) as exc:
            # OSError: font missing or image not writable
            reason = why_not(exc)
            outcomes += [
                Outcome(f, capture.target, Result.FAILED, reason) for f in capture.all_findings
            ]
            continue
        except KeyboardInterrupt:
            interrupted = True
            for rest in plan_.captures[index:]:
                outcomes += [
                    Outcome(f, rest.target, Result.SKIPPED, "interrupted")
                    for f in rest.all_findings
                ]
            break
        for finding in capture.all_findings:
            key = id(finding)
            if key in produced.missing:
                reason = produced.missing[key]
                outcomes.append(Outcome(finding, capture.target, Result.FAILED, reason))
                continue
            files = [produced.own[key]] if key in produced.own else produced.files
            notes = [produced.note, *produced.notes.get(key, [])]
            outcomes.append(
                Outcome(
                    finding,
                    capture.target,
                    Result.CAPTURED,
                    "; ".join(filter(None, notes)),
                    files[0],
                    files[1:],
                )
            )
        for finding, reason in produced.lost:
            outcomes.append(Outcome(finding, capture.target, Result.FAILED, reason))
    return outcomes, interrupted
