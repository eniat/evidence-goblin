"""Findings read from Goblin output, and what EvidenceGoblin did with each one."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit


class Status(str, Enum):
    """The Goblins' levels, worst first. ISSUE is kept for output saved before the severities."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    ISSUE = "issue"
    MANUAL_CHECK = "manual_check"
    OBSERVATION = "observation"
    NOT_ASSESSED = "not_assessed"
    OK = "ok"

    @property
    def label(self) -> str:
        return self.value.replace("_", " ").upper()


# Reportable levels (--issues-only), as ProbeGoblin and PortGoblin define them, plus old ISSUE.
SEVERITIES = (Status.CRITICAL, Status.HIGH, Status.MEDIUM, Status.LOW, Status.INFO, Status.ISSUE)
EVIDENCED = (*SEVERITIES, Status.MANUAL_CHECK, Status.OBSERVATION)


@dataclass
class Field:
    """A labelled value. `lines` keeps the text as printed; `text` joins wrapped lines."""

    lines: list[str] = field(default_factory=list)
    text: str = ""
    cut: bool = False  # PortGoblin cut it ("(+N more, --verbose shows all)") inside these lines
    # ProbeGoblin's lines rejoined from their wrapped rows, split where a known line starts
    # (parser.OBSERVED_START); every line as it is in --json saves; empty for PortGoblin
    entries: list[str] = field(default_factory=list)


@dataclass
class Finding:
    tool: str  # "probegoblin" or "portgoblin"
    module: str
    finding_id: str
    title: str
    status: Status
    line: int
    url: str = ""
    observed: Field = field(default_factory=Field)
    expected: str = ""
    why: str = ""
    fix: str = ""
    reproduce: list[str] = field(default_factory=list)
    reproduce_cut: bool = False  # PortGoblin left some commands out of the text
    manual: list[str] = field(default_factory=list)
    refs: list[str] = field(default_factory=list)
    source: str = ""

    @property
    def prefix(self) -> str:
        return self.finding_id.split("-", 1)[0]


@dataclass
class Target:
    url: str
    host: str
    ips: list[str] = field(default_factory=list)
    pinned_ip: str | None = None
    cdn: str | None = None
    skipped_reason: str | None = None
    findings: list[Finding] = field(default_factory=list)
    source: str = ""
    line: int = 0
    max_rate: int | None = None  # PortGoblin's --max-rate, kept on every nmap rerun

    @property
    def scheme(self) -> str:
        return urlsplit(self.url).scheme.lower()

    @property
    def port(self) -> int:
        try:
            port = urlsplit(self.url).port
        except ValueError:
            port = None
        return port or (443 if self.scheme == "https" else 80)

    @property
    def addresses(self) -> set[str]:
        """Every address EvidenceGoblin may contact for this target."""
        found = {self.host.lower(), *self.ips}
        if self.pinned_ip:
            found.add(self.pinned_ip)
        return found


@dataclass
class ParseProblem:
    source: str
    line: int
    message: str


@dataclass
class ParseResult:
    tool: str
    targets: list[Target] = field(default_factory=list)
    problems: list[ParseProblem] = field(default_factory=list)


class Result(str, Enum):
    CAPTURED = "captured"
    MANUAL = "manual"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclass
class Outcome:
    """What happened to one finding."""

    finding: Finding
    target: Target
    result: Result
    reason: str = ""
    file: Path | None = None
    extra_files: list[Path] = field(default_factory=list)  # one image per IP when they differ
