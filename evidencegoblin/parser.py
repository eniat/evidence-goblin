"""Reads saved Goblin output (`--save`) back into targets and findings.

ProbeGoblin saves rich's text export at the width of the terminal it ran in, so every line
is padded to that width and long values continue on following lines at the value column.
A value that rich folded (a word longer than the column, such as a URL) fills its line to
the full width with that one word, so it is rejoined without a space; anything else
(including a line of several words that happened to fill the width) is rejoined with one.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from evidencegoblin.models import Field, Finding, ParseProblem, ParseResult, Status, Target

PROBE_BANNER = re.compile(r"\bProbeGoblin \d+\.\d+\.\d+\S* \| ")
PORT_BANNER = re.compile(r"\bPortGoblin \d+\.\d+\.\d+\S* \| ")

MODULE = re.compile(r"^([A-Za-z]+Goblin)(?: {3}(.*?))? ─{3,}$")
# Status labels as printed. ISSUE only appears in output saved before the severity levels.
LABEL = "CRITICAL|HIGH|MEDIUM|LOW|INFO|MANUAL CHECK|OBSERVATION|NOT ASSESSED|OK|ISSUE"
STATUS = re.compile(rf"^ {{3}}({LABEL}) {{3}}(\S+) {{2}}(\S.*)$")
FINDING_ID = re.compile(r"^[A-Z]{2,5}-\d{3}$")
LABELS = ("URL", "Observed", "Expected", "Why", "Fix", "Reproduce", "Manual", "Ref")
VALUE_COLUMN = 16  # 4 spaces of padding, a 10 character label column, 2 spaces
NEW_REPRODUCE = (
    "curl ",
    "testssl ",
    "Save as ",
    "Open ",
    "nmap ",
    "sudo ",
    "dig ",
    "whois ",
    "openssl ",
)
NUMBERED = re.compile(r"^(\d+)\. (.*)$")
# Where a new Observed line starts in a wrapped value: ProbeGoblin's JS library lines
# (detection, the text matched, the second check), advisory lines and BEAST cipher lines.
OBSERVED_START = re.compile(
    r"^(?:Detected |Matched in |Unconfirmed: |Confirmed: |Not confirmed: |testssl [A-Z]+: "
    r"|CBC ciphers on |and \d+ more(?:$| \(see )|No CVE \(RetireJS\) "
    r"|(?:CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}|[A-Z]+-\d{4}-[\w.-]+)(?: {2}|$))"
)
STATUS_BY_LABEL = {status.label: status for status in Status}
IP_TOKEN = re.compile(r"^[0-9a-fA-F:.]+$")
# Multi-target saves (two or more targets scanned): one rule per section, findings first.
PROBE_ACROSS = re.compile(r"^Findings across \d+ targets? ─{3,}$")
PROBE_SECTION = re.compile(r"^(?:Overview|Shared infrastructure|Targets) ─{3,}$")
PROBE_TAIL = re.compile(r"^(.*?) +\d+ of \d+ targets?(?:, same result)?$")
PROBE_NAME = re.compile(rf"^ {{4}}(\S+)(?: {{3}}({LABEL}))?$")
PROBE_SKIPPED = re.compile(r"^  Skipped  (\S+): (.+)$")
INSTANCE_COLUMN = 18  # a target's own fields, 2 further in
PROBE_MODULES = {
    "API": "APIGoblin",
    "CCH": "CacheGoblin",
    "CLK": "ClickjackGoblin",
    "CMP": "CompressionGoblin",
    "COO": "CookieGoblin",
    "COR": "CORSGoblin",
    "DIP": "IPGoblin",
    "DSC": "DisclosureGoblin",
    "HDR": "HeaderGoblin",
    "HST": "HostGoblin",
    "JS": "JSGoblin",
    "LEK": "LeakGoblin",
    "MTH": "MethodsGoblin",
    "RED": "RedirectGoblin",
    "ROB": "RobotsGoblin",
    "TEC": "TechnologyGoblin",
    "TLS": "TLSGoblin",
    "WAF": "WAFGoblin",
}


def detect_tool(text: str) -> str | None:
    head = text[:20000]
    if PROBE_BANNER.search(head):
        return "probegoblin"
    if PORT_BANNER.search(head):
        return "portgoblin"
    return None


def parse_file(path: Path) -> ParseResult:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        result = ParseResult(tool="unknown")
        result.problems.append(ParseProblem(str(path), 0, f"cannot read file: {exc.strerror}"))
        return result
    return parse_text(text, str(path))


def parse_text(text: str, source: str = "<text>") -> ParseResult:
    if text.lstrip().startswith("{"):
        try:
            document = json.loads(text)
        except ValueError:
            document = None
        if document is not None:
            return _parse_json(document, source)
    tool = detect_tool(text)
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]
    if tool == "portgoblin":
        return _PortParser(lines, source).parse()
    if tool is None and not any(STATUS.match(line) for line in lines):
        result = ParseResult(tool="unknown")
        result.problems.append(
            ParseProblem(source, 1, "not ProbeGoblin or PortGoblin saved output (no banner)")
        )
        return result
    return _ProbeParser(lines, source).parse()


# ProbeGoblin --json (schema 1): the same results as the save, one document for the run.
JSON_FIELDS = {"expected": "expected", "why_it_matters": "why", "remediation": "fix"}
STATUS_BY_VALUE = {status.value: status for status in Status}


def _parse_json(document, source: str) -> ParseResult:
    tool = document.get("tool") if isinstance(document, dict) else None
    if tool == "PortGoblin":
        return _parse_port_json(document, source)
    if tool != "ProbeGoblin":
        result = ParseResult(tool="unknown")
        message = "JSON that is not ProbeGoblin or PortGoblin --json"
        result.problems.append(ParseProblem(source, 1, message))
        return result
    result = ParseResult(tool="probegoblin")
    if document.get("schema") != 1:
        message = f"ProbeGoblin JSON schema {document.get('schema')!r} (read as schema 1)"
        result.problems.append(ParseProblem(source, 1, message))
    for number, item in enumerate(document.get("targets") or [], start=1):
        try:
            result.targets.append(_json_target(item, source))
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            result.problems.append(ParseProblem(source, 1, f"target {number}: {exc!r}"))
    if not result.targets and not result.problems:
        result.problems.append(ParseProblem(source, 1, "no targets in the JSON"))
    return result


def _strings(value) -> list[str]:
    return [str(item) for item in value or []]


def _json_target(item: dict, source: str) -> Target:
    url = str(item["target"])
    host = str(item.get("host") or urlsplit(url).hostname or url)
    target = Target(url=url, host=host, ips=_strings(item.get("ips")), source=source)
    target.cdn = item.get("cdn") or None
    target.pinned_ip = item.get("pinned_ip") or None
    target.skipped_reason = item.get("skipped_reason") or None
    for module in item.get("modules") or []:
        for data in module.get("findings") or []:
            status = STATUS_BY_VALUE.get(str(data.get("status")))
            if status is None:
                raise ValueError(f"unknown status {data.get('status')!r}")
            observed = str(data.get("observed") or "").splitlines()
            entries = [line.strip() for line in observed if line.strip()]
            finding = Finding(
                tool="probegoblin",
                module=str(data.get("module") or module.get("module") or ""),
                finding_id=str(data.get("finding_id") or ""),
                title=str(data["title"]),
                status=status,
                line=1,
                url=str(data.get("affected_url") or ""),
                observed=Field(observed, " ".join(observed), entries=entries),
                reproduce=_strings(data.get("reproduce")),
                manual=_strings(data.get("manual_steps")),
                refs=_strings(data.get("references")),
                source=source,
            )
            for key, attr in JSON_FIELDS.items():
                setattr(finding, attr, str(data.get(key) or ""))
            target.findings.append(finding)
    return target


# PortGoblin --json (0.1.1 and later, schema 1): ProbeGoblin's layout, one target per host and
# one finding per host:port, with that host's own Observed lines and Reproduce commands.


def _parse_port_json(document: dict, source: str) -> ParseResult:
    """The same targets and findings as the PortGoblin text parser gives for the same run. Hosts
    with no findings, skipped hosts (down or excluded) and run-wide findings that name no host
    are left out, as the --save text has none of them."""
    result = ParseResult(tool="portgoblin")
    if document.get("schema") != 1:
        message = f"PortGoblin JSON schema {document.get('schema')!r} (read as schema 1)"
        result.problems.append(ParseProblem(source, 1, message))
    rate = document.get("max_rate")
    max_rate = rate if type(rate) is int and rate > 0 else None
    for number, item in enumerate(document.get("targets") or [], start=1):
        try:
            target = _port_json_target(item, source, max_rate)
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            result.problems.append(ParseProblem(source, 1, f"target {number}: {exc!r}"))
            continue
        if target is not None and target.findings:
            result.targets.append(target)
    result.targets.sort(key=lambda t: _address_key(t.host))  # address order, as the text
    if not result.targets and not result.problems:
        result.problems.append(ParseProblem(source, 1, "no PortGoblin findings in the JSON"))
    return result


def _port_json_target(item: dict, source: str, max_rate: int | None) -> Target | None:
    if item.get("skipped_reason"):
        return None
    address = str(item["host"]).strip("[]")
    target = Target(url=address, host=address, ips=[address], source=source, max_rate=max_rate)
    for module in item.get("modules") or []:
        for data in module.get("findings") or []:
            target.findings.append(_port_json_finding(data, address, source))
    return target


def _port_json_finding(data: dict, address: str, source: str) -> Finding:
    status = STATUS_BY_VALUE.get(str(data.get("status")))
    if status is None:
        raise ValueError(f"unknown status {data.get('status')!r}")
    port = data.get("port")
    if port is not None and (type(port) is not int or not 0 < port < 65536):
        raise ValueError(f"port {port!r}")
    scheme = "udp" if data.get("protocol") == "udp" else "tcp"
    host = f"[{address}]" if ":" in address else address
    observed = [line.strip() for line in str(data.get("observed") or "").splitlines()]
    observed = [line for line in observed if line]
    return Finding(
        tool="portgoblin",
        module="PortGoblin",
        finding_id=str(data.get("finding_id") or ""),
        title=str(data["title"]),
        status=status,
        line=1,
        url=f"{scheme}://{host}:{port}" if port else f"{scheme}://{host}",
        observed=Field(observed, " ".join(observed)),  # never cut: the JSON has every line
        why=str(data.get("why_it_matters") or ""),
        fix=str(data.get("remediation") or ""),
        reproduce=_strings(data.get("reproduce")),
        manual=_strings(data.get("manual_steps")),
        refs=_strings(data.get("references")),
        source=source,
    )


def _width(lines: list[str]) -> int:
    """The console width the file was saved at, from the full-width rules and panels."""
    widths = [len(line) for line in lines if MODULE.match(line) or line.startswith("╭")]
    return max(widths) if widths else max((len(line) for line in lines), default=80)


def _join(parts: list[str], raw: list[str], width: int, value_column: int) -> str:
    """Join wrapped value lines. A line that reached the full width was folded mid-word."""
    text = ""
    for index, part in enumerate(parts):
        if index == 0:
            text = part
            continue
        previous = parts[index - 1]
        # rich starts a word too long for the column on its own line, then folds it. A row past
        # the width is a whole link the Goblins print unfolded, so nothing continues it.
        folded = (
            len(raw[index - 1]) == width
            and value_column + len(previous) == width
            and " " not in previous
        )
        text += part if folded else " " + part
    return text


def _label_at(line: str, indent: int, column: int) -> str | None:
    """The field label of a row printed at this indent, if the line is one."""
    if len(line) <= column or line[:indent].strip() or line[indent] == " ":
        return None
    label = line[indent:column].strip()
    return label if label in LABELS and line[column] != " " else None


def _new_reproduce(part: str) -> bool:
    return part.startswith(NEW_REPRODUCE)


def _target_names(targets: list[Target]) -> dict[str, Target]:
    """ProbeGoblin's short names: the host, or host plus port and path where hosts repeat."""
    hosts = [t.host for t in targets]
    names: dict[str, Target] = {}
    for target in targets:
        if hosts.count(target.host) == 1:
            names[target.host] = target
            continue
        parts = urlsplit(target.url)
        names[(parts.netloc + parts.path).rstrip("/") or target.url] = target
    return names


class _ProbeParser:
    def __init__(self, lines: list[str], source: str) -> None:
        self.lines = lines
        self.source = source
        self.width = _width(lines)
        self.result = ParseResult(tool="probegoblin")
        self.target: Target | None = None
        self.module = ""

    def problem(self, index: int, message: str) -> None:
        self.result.problems.append(ParseProblem(self.source, index + 1, message))

    def parse(self) -> ParseResult:
        across = next((i for i, line in enumerate(self.lines) if PROBE_ACROSS.match(line)), None)
        if across is not None:
            return self._estate(across)
        index = 0
        while index < len(self.lines):
            line = self.lines[index]
            if line.startswith("╭"):
                index = self._panel(index)
                continue
            module = MODULE.match(line)
            if module:
                self.module = module.group(1)
                index += 1
                continue
            if STATUS.match(line) or re.match(rf"^ {{3}}({LABEL}) ", line):
                index = self._finding(index)
                continue
            index += 1
        if not self.result.targets and not self.result.problems:
            self.problem(0, "no target sections found")
        return self.result

    # Target panels

    def _panel(self, start: int) -> int:
        title = self.lines[start].strip("╭╮─ ").strip()
        rows: list[tuple[str, str]] = []
        raw: list[str] = []
        index = start + 1
        while index < len(self.lines) and not self.lines[index].startswith("╰"):
            line = self.lines[index]
            if line.startswith("│"):
                content = line[1:].rstrip()
                content = content[:-1] if content.endswith("│") else content
                raw.append(content.rstrip())
            index += 1
        end = index + 1
        if title == "Pre-flight":
            return end
        if title == "Skipped":
            body = [r.strip() for r in raw if r.strip()]
            url = body[0] if body else ""
            target = Target(url=url, host=urlsplit(url).hostname or url, line=start + 1)
            target.skipped_reason = " ".join(body[1:]) or "skipped by ProbeGoblin"
            target.source = self.source
            self.result.targets.append(target)
            self.target = None
            return end
        for content in raw:
            body = content[1:] if content.startswith(" ") else content
            if not body.strip():
                continue
            if body[0] != " ":
                label, _, value = body.partition(" ")
                rows.append((label, value.strip()))
            elif rows:
                label, value = rows[-1]
                rows[-1] = (label, f"{value} {body.strip()}".strip())
        fields = dict(rows)
        url = fields.get("Target", "").replace(" ", "")
        if not url:
            self.problem(start, f"panel {title!r} has no Target line")
            return end
        host = title.removesuffix("(interrupted)").strip()
        target = Target(url=url, host=host, line=start + 1, source=self.source)
        if not urlsplit(url).hostname:
            self.problem(start, f"Target is not a URL: {url}")
        elif (urlsplit(url).hostname or "").lower() != host.lower():
            target.host = (urlsplit(url).hostname or host).lower()
        addresses = fields.get("Pinned") or fields.get("Resolved") or ""
        cdn = re.search(r"\(([^)]+)\)\s*$", addresses)
        if cdn:
            target.cdn = cdn.group(1)
            addresses = addresses[: cdn.start()]
        ips = [a.strip() for a in addresses.split(",") if IP_TOKEN.match(a.strip())]
        target.ips = ips
        if "Pinned" in fields and ips:
            target.pinned_ip = ips[0]
        self.result.targets.append(target)
        self.target = target
        self.module = ""
        return end

    # Finding blocks

    def _finding(self, start: int) -> int:
        match = STATUS.match(self.lines[start])
        if not match or not FINDING_ID.match(match.group(2)):
            self.problem(start, "status line without a finding ID")
            return self._skip_block(start + 1)
        label, finding_id, title = match.groups()
        index = start + 1
        while index < len(self.lines) and re.match(r"^  \S", self.lines[index]):
            title += " " + self.lines[index].strip()
            index += 1
        fields: list[tuple[str, list[str], list[str]]] = []  # label, parts, raw lines
        while index < len(self.lines):
            line = self.lines[index]
            if not line.strip():
                break
            if STATUS.match(line) or MODULE.match(line) or line.startswith("╭"):
                break
            head = line[4:VALUE_COLUMN].strip()
            if line.startswith("    ") and head in LABELS and line[VALUE_COLUMN:].strip():
                fields.append((head, [line[VALUE_COLUMN:].strip()], [line]))
            elif line.startswith(" " * VALUE_COLUMN) and fields:
                fields[-1][1].append(line.strip())
                fields[-1][2].append(line)
            else:
                self.problem(index, f"{finding_id}: unexpected line in finding block")
                return self._skip_block(index)
            index += 1
        if self.target is None:
            self.problem(start, f"{finding_id}: finding outside a target section")
            return index
        finding = Finding(
            tool="probegoblin",
            module=self.module,
            finding_id=finding_id,
            title=title.strip(),
            status=STATUS_BY_LABEL[label],
            line=start + 1,
            source=self.source,
        )
        for name, parts, raw in fields:
            self._apply(finding, name, parts, raw)
        if not finding.url:
            self.problem(start, f"{finding_id}: finding has no URL line")
            return index
        self.target.findings.append(finding)
        return index

    def _skip_block(self, index: int) -> int:
        while index < len(self.lines) and self.lines[index].strip():
            if STATUS.match(self.lines[index]) or MODULE.match(self.lines[index]):
                break
            index += 1
        return index

    def _apply(
        self,
        finding: Finding,
        name: str,
        parts: list[str],
        raw: list[str],
        column: int = VALUE_COLUMN,
    ) -> None:
        if name == "URL":
            finding.url = "".join(parts)
        elif name == "Observed":
            entries = self._observed_entries(parts, raw, column)
            finding.observed = Field(parts, _join(parts, raw, self.width, column), entries=entries)
        elif name in ("Expected", "Why", "Fix"):
            text = _join(parts, raw, self.width, column)
            setattr(finding, {"Expected": "expected", "Why": "why", "Fix": "fix"}[name], text)
        elif name == "Reproduce":
            finding.reproduce = self._entries(parts, raw, _new_reproduce, column)
        elif name == "Manual":
            steps = self._entries(parts, raw, lambda p: bool(NUMBERED.match(p)), column)
            finding.manual = [NUMBERED.sub(r"\2", step) for step in steps]
        elif name == "Ref":
            finding.refs = self._entries(parts, raw, lambda p: p.startswith("http"), column)

    def _entries(
        self, parts: list[str], raw: list[str], starts_entry, column: int = VALUE_COLUMN
    ) -> list[str]:
        entries: list[tuple[list[str], list[str]]] = []
        for index, part in enumerate(parts):
            if not entries or starts_entry(part):
                entries.append(([part], [raw[index]]))
            else:
                entries[-1][0].append(part)
                entries[-1][1].append(raw[index])
        return [_join(p, r, self.width, column) for p, r in entries]

    def _observed_entries(self, parts: list[str], raw: list[str], column: int) -> list[str]:
        """ProbeGoblin's own Observed lines, rejoined from their wrapped rows. A row starts a
        new line when it is indented in the cell, starts like a known line, or its first word
        would have fitted on the row before: rich only moves a word that does not fit."""
        cell = self.width - column
        entries: list[tuple[list[str], list[str]]] = []
        for index, part in enumerate(parts):
            new = not entries or bool(OBSERVED_START.match(part))
            if not new:
                indented = raw[index][column : column + 1] == " "
                before = len(raw[index - 1][column:].rstrip())
                new = indented or before + 1 + len(part.split(" ", 1)[0]) <= cell
            if new:
                entries.append(([part], [raw[index]]))
            else:
                entries[-1][0].append(part)
                entries[-1][1].append(raw[index])
        return [_join(p, r, self.width, column) for p, r in entries]

    # Multi-target saves: Overview, Findings across N targets, Shared infrastructure, Targets

    def _estate(self, across: int) -> ParseResult:
        end = next(
            (i for i in range(across + 1, len(self.lines)) if PROBE_SECTION.match(self.lines[i])),
            len(self.lines),
        )
        skipped_targets: list[Target] = []
        index = 0
        while index < len(self.lines):
            line = self.lines[index]
            if across <= index < end:
                index = end
                continue
            title = line.strip("╭╮─ ").strip() if line.startswith("╭") else ""
            if line.startswith("╭") and not title.startswith("Shared by "):
                index = self._panel(index)
                continue
            skipped = PROBE_SKIPPED.match(line) if index < across else None
            if skipped:
                name, reason = skipped.groups()
                host = urlsplit(name if "//" in name else f"//{name}").hostname or name
                target = Target(url=name, host=host, line=index + 1, source=self.source)
                target.skipped_reason = reason
                skipped_targets.append(target)
            index += 1
        scanned = list(self.result.targets)
        self.result.targets += skipped_targets  # listed after the scanned ones, as in --json
        names = _target_names(scanned)
        index = across + 1
        while index < end:
            if STATUS.match(self.lines[index]):
                index = self._estate_group(index, end, names)
            else:
                index += 1
        if not scanned and not self.result.problems:
            self.problem(across, "no target panels in the Targets section")
        return self.result

    def _estate_group(self, start: int, end: int, names: dict[str, Target]) -> int:
        label, finding_id, head = STATUS.match(self.lines[start]).groups()
        index = start + 1
        while index < end and re.match(r"^  \S", self.lines[index]):
            head += " " + self.lines[index].strip()
            index += 1
        tail = PROBE_TAIL.match(head)
        title = (tail.group(1) if tail else head).strip()
        shared: list[tuple[str, list[str], list[str]]] = []  # above and below the targets
        instances: list[tuple[str, str | None, int, list]] = []  # name, level, line, fields
        fields = shared
        column = VALUE_COLUMN
        while index < end:
            line = self.lines[index]
            if not line.strip() or STATUS.match(line):
                break
            named = PROBE_NAME.match(line)
            shared_label = _label_at(line, 4, VALUE_COLUMN)
            own_label = _label_at(line, 6, INSTANCE_COLUMN) if instances else None
            if shared_label or own_label:
                if shared_label:
                    fields, column = shared, VALUE_COLUMN
                else:
                    fields, column = instances[-1][3], INSTANCE_COLUMN
                fields.append((shared_label or own_label, [line[column:].strip()], [line]))
                index += 1
                continue
            if line.startswith(" " * column) and fields:
                fields[-1][1].append(line.strip())
                fields[-1][2].append(line)
            elif named:
                instances.append((named.group(1), named.group(2), index, []))
                fields = instances[-1][3]
            else:
                self.problem(index, f"{finding_id}: unexpected line in finding block")
                break
            index += 1
        if not instances:
            self.problem(start, f"{finding_id}: no targets under the finding")
        for name, level, line_index, own in instances:
            target = names.get(name)
            if target is None:
                self.problem(line_index, f"{finding_id}: target {name!r} has no Targets panel")
                continue
            finding = Finding(
                tool="probegoblin",
                module=PROBE_MODULES.get(finding_id.split("-", 1)[0], ""),
                finding_id=finding_id,
                title=title,
                status=STATUS_BY_LABEL[level or label],
                line=start + 1,
                source=self.source,
            )
            for field_name, parts, raw in shared:
                self._apply(finding, field_name, parts, raw)
            for field_name, parts, raw in own:
                self._apply(finding, field_name, parts, raw, INSTANCE_COLUMN)
            if not finding.url:
                self.problem(line_index, f"{finding_id}: {name} has no URL line")
                continue
            target.findings.append(finding)
        return index


# PortGoblin

# Current saves pad the label like ProbeGoblin (3 spaces each side); older ones used 2 spaces
# and the labels ISSUE, CHECK and NOTE.
PORT_HEAD = re.compile(rf"^ {{2,3}}({LABEL}|CHECK|NOTE) {{2,3}}([A-Z0-9]+-\d{{3}})  (.+)$")
HOST_COUNT = re.compile(r"^(.*) \((\d+ hosts?(?:, \d+ services?)?)\)$")
PORT_LABELS = ("Hosts", "Observed", "Why", "Fix", "Reproduce", "Manual", "References")
PORT_STATUS = {
    **STATUS_BY_LABEL,
    "CHECK": Status.MANUAL_CHECK,
    "NOTE": Status.OBSERVATION,
}
PORT_WIDTH = 120  # PortGoblin always saves at 120 columns
NEW_COMMAND = (
    "nmap ",
    "sudo ",
    "netexec ",
    "smbclient ",
    "curl ",
    "ftp ",
    "ssh ",
    "showmount ",
    "searchsploit ",
    "xdpyinfo ",
    "ldapsearch ",
    "redis-cli ",
    "rsync ",
    "snmpget ",
    "dig ",
    "openssl ",
    "ike-scan ",
)
HOST_PREFIX = re.compile(r"^\[?[0-9A-Za-z:.%-]+\]?:\d+(?:/udp)?: ")
CUT = re.compile(r"^\(\+\d+ more, --verbose shows all\)$")
MAX_RATE = re.compile(r"\bMax rate +(\d+) packets per second\b")


def _own_lines(observed: list[str], entry: str, entries: list[str]) -> tuple[list[str], bool]:
    """This host's Observed lines plus the lines that continue them; never another host's, and
    never the TCP lines of a port that is also open on UDP. Also whether PortGoblin's cut left
    out some of this host's lines (so its numbered problems may not all be known)."""
    plain = entry.removesuffix("/udp")
    prefix = entry
    named = any(line.startswith(entry + ": ") for line in observed)
    if entry != plain and plain not in entries and not named:
        prefix = plain  # older saves name the protocol in Hosts only
    own: list[str] = []
    taking = cut = False
    for line in observed:
        if HOST_PREFIX.match(line) or line.startswith(prefix + ": "):
            taking = line.startswith(prefix + ": ")
        elif CUT.match(line):
            cut = cut or taking or not own
            taking = False
        if taking:
            own.append(line)
    return own, cut


UDP_SCAN = re.compile(r"\bnmap\b.* -sU\b.* -p (\S+) ")


def _entry_url(entry: str, entries: list[str], reproduce: list[str]) -> str | None:
    """The host:port URL of a Hosts entry. PortGoblin's text names SNMP and IPMI ports without
    /udp, so a port that is only scanned with -sU, and has no UDP entry of its own, is UDP."""
    url = host_url(entry)
    if url is None or entry.endswith(("/udp", "/tcp")) or f"{entry}/udp" in entries:
        return url
    port = entry.rsplit(":", 1)[-1]
    scans = [step for step in reproduce if step.startswith(("nmap ", "sudo nmap "))]
    udp = [m for step in scans if (m := UDP_SCAN.search(step)) and port in m.group(1).split(",")]
    return url.replace("tcp://", "udp://", 1) if udp and len(udp) == len(scans) else url


# 192.0.2.5:445, 192.0.2.5:161/udp, or a bare address (SCOPE findings name no port). Multi-host
# saves add /tcp. In Hosts a level follows the port when the ports of one finding differ.
HOST_LEVEL = re.compile(rf"^(\S+) \(({LABEL})\)$")
HOST_ENTRY = re.compile(r"^(\[?[0-9A-Za-z:.%-]+?\]?)(?::(\d+)(?:/(tcp|udp))?)?$")


def host_url(entry: str) -> str | None:
    """'192.0.2.5:445' gives 'tcp://192.0.2.5:445'; '/udp' entries give udp://, and a bare
    address 'tcp://192.0.2.5'."""
    match = HOST_ENTRY.match(entry.strip())
    if not match:
        return None
    address, port, protocol = match.groups()
    address = address.strip("[]")
    if ":" in address:
        address = f"[{address}]"
    scheme = "udp" if protocol == "udp" else "tcp"
    return f"{scheme}://{address}:{port}" if port else f"{scheme}://{address}"


def host_address(entry: str) -> str:
    match = HOST_ENTRY.match(entry.strip())
    return (match.group(1) if match else entry).strip("[]")


def _address_key(address: str) -> tuple:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return (2, 0, address)
    return (ip.version, int(ip), address)


def _observed(lines: list[str]) -> Field:
    """Observed as printed for one host: PortGoblin's cut line becomes Field.cut."""
    kept = [line for line in lines if not CUT.match(line)]
    return Field(kept, " ".join(kept), len(kept) != len(lines))


class _PortParser:
    """One Target per host address; each finding is copied to every host:port it lists.

    Saves of two or more hosts with open ports have a "Findings across N hosts" section: each
    finding once, numbered across the run, with its hosts below it. Only that section is read
    (the Hosts section repeats the IDs as a summary).
    """

    def __init__(self, lines: list[str], source: str) -> None:
        self.lines = lines
        self.source = source
        self.result = ParseResult(tool="portgoblin")
        self.targets: dict[str, Target] = {}
        self.max_rate: int | None = None

    def problem(self, index: int, message: str) -> None:
        self.result.problems.append(ParseProblem(self.source, index + 1, message))

    def parse(self) -> ParseResult:
        across = next((i for i, line in enumerate(self.lines) if ACROSS_HOSTS.match(line)), None)
        head = self.lines[: across if across is not None else len(self.lines)]
        rate = next((MAX_RATE.search(line) for line in head if MAX_RATE.search(line)), None)
        self.max_rate = int(rate.group(1)) if rate else None
        if across is not None:
            self._estate(across + 1)
        elif not any(ESTATE_OVERVIEW.match(line) for line in self.lines):
            index = 0
            while index < len(self.lines):
                if self.lines[index] == COMPARED:
                    index = self._after_comparison(index)
                elif PORT_HEAD.match(self.lines[index]):
                    index = self._block(index)
                else:
                    index += 1
        self.result.targets = list(self.targets.values())
        if across is not None:  # in address order, as PortGoblin lists hosts
            self.result.targets.sort(key=lambda t: _address_key(t.host))
        if not self.result.targets and not self.result.problems:
            self.problem(0, "no PortGoblin findings found")
        return self.result

    def _after_comparison(self, start: int) -> int:
        """The section after "Compared with an earlier scan". That one lists what changed, fixed
        findings included, so nothing in it is a finding of this scan."""
        for index in range(start + 1, len(self.lines)):
            if PORT_SECTION.match(self.lines[index]):
                return index
        return len(self.lines)

    def _target(self, entry: str, line: int) -> Target:
        address = host_address(entry)
        target = self.targets.get(address)
        if target is None:
            target = Target(url=address, host=address, ips=[address], source=self.source)
            target.line = line + 1
            target.max_rate = self.max_rate
            self.targets[address] = target
        return target

    # Single-host saves (and every save before 0.2.0)

    def _block(self, start: int) -> int:
        status, finding_id, head = PORT_HEAD.match(self.lines[start]).groups()
        index = start + 1
        while not HOST_COUNT.match(head) and index < len(self.lines) and self.lines[index]:
            if self.lines[index].startswith("    "):
                break
            head += " " + self.lines[index].strip()  # a long head line wrapped at column 0
            index += 1
        counted = HOST_COUNT.match(head)
        title = counted.group(1) if counted else head
        fields: list[tuple[str, list[str], list[str]]] = []
        column = None
        while index < len(self.lines) and self.lines[index].strip():
            line = self.lines[index]
            label = line[4:].split("  ", 1)[0] if line.startswith("    ") else ""
            if label in PORT_LABELS and line[4 + len(label) :].strip():
                column = len(line) - len(line[4 + len(label) :].lstrip())
                fields.append((label, [line[column:].strip()], [line]))
            elif column and line.startswith(" " * column) and fields:
                fields[-1][1].append(line.strip())
                fields[-1][2].append(line)
            else:
                self.problem(index, f"{finding_id}: unexpected line in finding block")
                break
            index += 1
        values = {name: (parts, raw) for name, parts, raw in fields}
        if "Hosts" not in values:
            self.problem(start, f"{finding_id}: finding has no Hosts line")
            return index
        hosts_text = _join(*values["Hosts"], PORT_WIDTH, column or 0)
        observed = values.get("Observed", ([], []))[0]
        reproduce = _commands(values.get("Reproduce"), column)
        commands_cut = any(CUT.match(part) for part in values.get("Reproduce", ([], []))[0])
        manual = values.get("Manual", ([], []))[0]
        refs = values.get("References", ([], []))[0]
        hosts: list[tuple[str, str]] = []  # entry, level
        for entry in [h.strip() for h in hosts_text.split(",") if h.strip()]:
            leveled = HOST_LEVEL.match(entry)
            hosts.append((leveled.group(1), leveled.group(2)) if leveled else (entry, status))
        entries = [entry for entry, _ in hosts]
        for entry, level in hosts:
            url = _entry_url(entry, entries, reproduce)
            if url is None:
                self.problem(start, f"{finding_id}: host entry not understood: {entry}")
                continue
            lines, cut = _own_lines(observed, entry, entries)
            self._target(entry, start).findings.append(
                Finding(
                    tool="portgoblin",
                    module="PortGoblin",
                    finding_id=finding_id,
                    title=title.strip(),
                    status=PORT_STATUS[level],
                    line=start + 1,
                    url=url,
                    observed=Field(lines, " ".join(lines), cut),
                    why=_join(*values.get("Why", ([], [])), PORT_WIDTH, column or 0),
                    fix=_join(*values.get("Fix", ([], [])), PORT_WIDTH, column or 0),
                    reproduce=reproduce,
                    reproduce_cut=commands_cut,
                    manual=list(manual),
                    refs=list(refs),
                    source=self.source,
                )
            )
        return index

    # Multi-host saves (PortGoblin 0.2.0 on two or more hosts)

    def _estate(self, index: int) -> None:
        while index < len(self.lines):
            line = self.lines[index]
            if PORT_HEAD.match(line):
                index = self._estate_block(index)
            elif line and not line.startswith(" "):
                return  # the next section: Vulnerable versions, Shared infrastructure, Hosts
            else:
                index += 1

    def _estate_block(self, start: int) -> int:
        status, finding_id, head = PORT_HEAD.match(self.lines[start]).groups()
        index = start + 1
        while not ESTATE_TAIL.match(head) and index < len(self.lines):
            line = self.lines[index]
            if not line or line.startswith(" "):
                break
            head += " " + line.strip()  # a long head line wrapped at column 0
            index += 1
        tail = ESTATE_TAIL.match(head)
        if tail is None:
            self.problem(start, f"{finding_id}: head line has no host count")
        title = (tail.group(1) if tail else head).strip()
        body: list[tuple[int, str]] = []
        while index < len(self.lines):
            line = self.lines[index]
            if PORT_HEAD.match(line) or (line and not line.startswith(" ")):
                break
            if line.strip():
                body.append((index, line))
            index += 1
        top = _Group()
        groups = self._estate_groups(finding_id, body, top)
        entries: list[tuple[str, str | None, list[str], _Group]] = []
        for group in [top, *groups]:
            if group.heading:
                commands = _commands(group.part("Reproduce"), group.column("Reproduce"))
                entries.append((group.heading, group.level, commands, group))
            for row in group.rows:
                commands = _commands((row.parts, row.raw), row.column)
                address = host_address(row.label)
                for step in _commands(group.part("Template"), group.column("Template")):
                    commands.append(step.replace("<host>", address))
                entries.append((row.label, row.level or group.level, commands, group))
        if not entries:
            self.problem(start, f"{finding_id}: no hosts under the finding")
        for label, level, commands, group in entries:
            url = host_url(label)
            if url is None:
                self.problem(start, f"{finding_id}: host entry not understood: {label}")
                continue

            def value(name: str, group: _Group = group) -> tuple[list[str], list[str], int]:
                return group.fields.get(name) or top.fields.get(name) or ([], [], 0)

            def text(name: str, value=value) -> str:
                parts, raw, column = value(name)
                return _join(parts, raw, PORT_WIDTH, column)

            self._target(label, start).findings.append(
                Finding(
                    tool="portgoblin",
                    module="PortGoblin",
                    finding_id=finding_id,
                    title=title,
                    status=PORT_STATUS[level or status],
                    line=start + 1,
                    url=url,
                    observed=_observed(value("Observed")[0]),
                    why=text("Why"),
                    fix=text("Fix"),
                    reproduce=commands,
                    manual=list(value("Manual")[0]),
                    refs=list(value("References")[0]),
                    source=self.source,
                )
            )
        return index

    def _estate_groups(self, finding_id: str, body: list[tuple[int, str]], top: _Group):
        """Read a finding's lines into the shared fields (top) and its groups of hosts: one
        host with its own fields, or "N hosts, same result" with host rows. The ports of one
        host can form a group too: "1 host, 4 services at LOW, same result"."""
        groups: list[_Group] = []
        group = top
        current: _Group | _Row | None = None
        name = ""
        for position, (index, line) in enumerate(body):
            indent = len(line) - len(line.lstrip())
            cluster = CLUSTER.match(line)
            if cluster:
                group = _Group(level=cluster.group(1))
                groups.append(group)
                current = None
                continue
            field = _estate_field(line, indent)
            if field:
                owner = top if indent == 4 else group
                name, text, column = field
                if name == "Reproduce" and owner.rows:
                    name = "Template"  # commands after each row's first, with <host>
                owner.fields[name] = ([text], [line], column)
                current = owner
                continue
            if isinstance(current, _Group) and line.startswith(" " * current.fields[name][2]):
                current.fields[name][0].append(line.strip())
                current.fields[name][1].append(line)
                continue
            if (
                isinstance(current, _Row)
                and current.column
                and line.startswith(" " * current.column)
            ):
                current.parts.append(line.strip())
                current.raw.append(line)
                continue
            row = ESTATE_ROW.match(line.strip()) if indent in (4, 6) else None
            if row and HOST_ENTRY.match(row.group(1)):
                label, level, command = row.groups()
                following = body[position + 1][1] if position + 1 < len(body) else ""
                if indent == 4 and not command and _estate_field(following, 6):
                    group = _Group(level=level, heading=label)
                    groups.append(group)
                    current = None
                    continue
                current = _Row(label, level)
                if command:
                    current.column = len(line) - len(command)
                    current.parts.append(command)
                    current.raw.append(line)
                (top if indent == 4 else group).rows.append(current)
                continue
            self.problem(index, f"{finding_id}: unexpected line in finding block")
            current = None
        return groups


ACROSS_HOSTS = re.compile(r"^Findings across \d+ hosts?(?: {3}|$)")
ESTATE_OVERVIEW = re.compile(r"^Overview {3}\d+ hosts? with open ports\b")
ESTATE_TAIL = re.compile(r"^(.*?) {3}\d+ of \d+ hosts?(?:, same result)?$")
CLUSTER = re.compile(rf"^ {{4}}\d+ hosts?(?:, \d+ services?)?(?: at ({LABEL}))?, same result$")
COMPARED = "Compared with an earlier scan"
PORT_SECTION = re.compile(
    r"^(?:Results by host|Quick wins|Observations|Vulnerable versions|Passed checks|Not assessed"
    r"|Hosts|Services|Overview {3}|Findings across )"
)
ESTATE_FIELDS = ("Observed", "Why", "Fix", "Reproduce", "Manual", "References")
ESTATE_LABEL_WIDTH = 13  # an 11 character label column and 2 spaces
ESTATE_ROW = re.compile(rf"^(\S+)(?: {{2,}}({LABEL})(?= {{2}}|$))?(?: {{2,}}(\S.*))?$")


def _estate_field(line: str, indent: int) -> tuple[str, str, int] | None:
    """(label, value, value column) for a field line at this indent."""
    if indent not in (4, 6) or len(line) <= indent + ESTATE_LABEL_WIDTH:
        return None
    column = indent + ESTATE_LABEL_WIDTH
    name = line[indent:column].rstrip()
    if name in ESTATE_FIELDS and line[column] != " ":
        return name, line[column:].strip(), column
    return None


class _Group:
    """Hosts that share fields: the finding itself, one host, or "N hosts, same result"."""

    def __init__(self, level: str | None = None, heading: str = "") -> None:
        self.level = level
        self.heading = heading  # a single host:port with its own fields below it
        self.fields: dict[str, tuple[list[str], list[str], int]] = {}
        self.rows: list[_Row] = []

    def part(self, name: str) -> tuple[list[str], list[str]] | None:
        field = self.fields.get(name)
        return (field[0], field[1]) if field else None

    def column(self, name: str) -> int:
        return self.fields[name][2] if name in self.fields else 0


class _Row:
    """One host:port line under a group, with its level (when lower) and command(s)."""

    def __init__(self, label: str, level: str | None) -> None:
        self.label = label
        self.level = level
        self.column = 0
        self.parts: list[str] = []
        self.raw: list[str] = []


def _commands(field: tuple[list[str], list[str]] | None, column: int | None) -> list[str]:
    """Commands from wrapped lines: a line that starts a known command starts a new one."""
    if not field:
        return []
    parts, raw = field
    entries: list[tuple[list[str], list[str]]] = []
    for part, line in zip(parts, raw, strict=True):
        if CUT.match(part):
            continue
        if not entries or part.startswith(NEW_COMMAND):
            entries.append(([part], [line]))
        else:
            entries[-1][0].append(part)
            entries[-1][1].append(line)
    return [_join(p, r, PORT_WIDTH, column or 0) for p, r in entries]
