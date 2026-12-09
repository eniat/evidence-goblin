"""Reads saved Goblin output (`--save`) back into targets and findings.

ProbeGoblin saves rich's text export at the width of the terminal it ran in, so every line
is padded to that width and long values continue on following lines at the value column.
A value that rich folded (a word longer than the column, such as a URL) fills its line to
the full width, so it is rejoined without a space; anything else is rejoined with one.
"""

from __future__ import annotations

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
NEW_REPRODUCE = ("curl ", "testssl ", "Save as ", "Open ", "nmap ", "sudo ")
NUMBERED = re.compile(r"^(\d+)\. (.*)$")
STATUS_BY_LABEL = {status.label: status for status in Status}
IP_TOKEN = re.compile(r"^[0-9a-fA-F:.]+$")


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
        folded = len(raw[index - 1]) >= width and value_column + len(parts[index - 1]) >= width
        text += part if folded else " " + part
    return text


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

    def _apply(self, finding: Finding, name: str, parts: list[str], raw: list[str]) -> None:
        if name == "URL":
            finding.url = "".join(parts)
        elif name == "Observed":
            finding.observed = Field(parts, _join(parts, raw, self.width, VALUE_COLUMN))
        elif name in ("Expected", "Why", "Fix"):
            text = _join(parts, raw, self.width, VALUE_COLUMN)
            setattr(finding, {"Expected": "expected", "Why": "why", "Fix": "fix"}[name], text)
        elif name == "Reproduce":
            finding.reproduce = self._entries(parts, raw, lambda p: p.startswith(NEW_REPRODUCE))
        elif name == "Manual":
            steps = self._entries(parts, raw, lambda p: bool(NUMBERED.match(p)))
            finding.manual = [NUMBERED.sub(r"\2", step) for step in steps]
        elif name == "Ref":
            finding.refs = self._entries(parts, raw, lambda p: p.startswith("http"))

    def _entries(self, parts: list[str], raw: list[str], starts_entry) -> list[str]:
        entries: list[tuple[list[str], list[str]]] = []
        for index, part in enumerate(parts):
            if not entries or starts_entry(part):
                entries.append(([part], [raw[index]]))
            else:
                entries[-1][0].append(part)
                entries[-1][1].append(raw[index])
        return [_join(p, r, self.width, VALUE_COLUMN) for p, r in entries]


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
)
HOST_PREFIX = re.compile(r"^\[?[0-9A-Za-z:.%-]+\]?:\d+(?:/udp)?: ")


def _own_lines(observed: list[str], entry: str) -> tuple[list[str], bool]:
    """This host's Observed lines plus the lines that continue them; never another host's.
    Also whether PortGoblin's cut came while this host's lines were printing (so a group's
    numbered lines may be missing some of its problems)."""
    prefix = entry.removesuffix("/udp")
    own: list[str] = []
    taking = cut = False
    for line in observed:
        if HOST_PREFIX.match(line):
            taking = line.startswith(prefix + ":") or line.startswith(entry + ":")
        elif line.startswith("(+") and line.endswith("--verbose shows all)"):
            cut = cut or taking
            taking = False
        if taking:
            own.append(line)
    return own, cut


HOST_ENTRY = re.compile(r"^(\[?[0-9A-Za-z:.%-]+?\]?):(\d+)(/udp)?$")


def host_url(entry: str) -> str | None:
    """'192.0.2.5:445' gives 'tcp://192.0.2.5:445'; '/udp' entries give udp://."""
    match = HOST_ENTRY.match(entry.strip())
    if not match:
        return None
    address, port, udp = match.groups()
    address = address.strip("[]")
    if ":" in address:
        address = f"[{address}]"
    return f"{'udp' if udp else 'tcp'}://{address}:{port}"


class _PortParser:
    """One Target per host address; each finding is copied to every host:port it lists."""

    def __init__(self, lines: list[str], source: str) -> None:
        self.lines = lines
        self.source = source
        self.result = ParseResult(tool="portgoblin")
        self.targets: dict[str, Target] = {}

    def problem(self, index: int, message: str) -> None:
        self.result.problems.append(ParseProblem(self.source, index + 1, message))

    def parse(self) -> ParseResult:
        index = 0
        while index < len(self.lines):
            if PORT_HEAD.match(self.lines[index]):
                index = self._block(index)
            else:
                index += 1
        self.result.targets = list(self.targets.values())
        if not self.result.targets and not self.result.problems:
            self.problem(0, "no PortGoblin findings found")
        return self.result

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
        reproduce = self._entries(values.get("Reproduce"), column)
        manual = values.get("Manual", ([], []))[0]
        refs = values.get("References", ([], []))[0]
        for entry in [h.strip() for h in hosts_text.split(",") if h.strip()]:
            url = host_url(entry)
            if url is None:
                self.problem(start, f"{finding_id}: host entry not understood: {entry}")
                continue
            address = entry.rsplit(":", 1)[0].strip("[]")
            target = self.targets.get(address)
            if target is None:
                target = Target(url=address, host=address, ips=[address], source=self.source)
                target.line = start + 1
                self.targets[address] = target
            lines, cut = _own_lines(observed, entry)
            target.findings.append(
                Finding(
                    tool="portgoblin",
                    module="PortGoblin",
                    finding_id=finding_id,
                    title=title.strip(),
                    status=PORT_STATUS[status],
                    line=start + 1,
                    url=url,
                    observed=Field(lines, " ".join(lines), cut),
                    why=_join(*values.get("Why", ([], [])), PORT_WIDTH, column or 0),
                    fix=_join(*values.get("Fix", ([], [])), PORT_WIDTH, column or 0),
                    reproduce=reproduce,
                    manual=list(manual),
                    refs=list(refs),
                    source=self.source,
                )
            )
        return index

    @staticmethod
    def _entries(field: tuple[list[str], list[str]] | None, column: int | None) -> list[str]:
        if not field:
            return []
        parts, raw = field
        entries: list[tuple[list[str], list[str]]] = []
        for part, line in zip(parts, raw, strict=True):
            if not entries or part.startswith(NEW_COMMAND):
                entries.append(([part], [line]))
            else:
                entries[-1][0].append(part)
                entries[-1][1].append(line)
        return [_join(p, r, PORT_WIDTH, column or 0) for p, r in entries]
