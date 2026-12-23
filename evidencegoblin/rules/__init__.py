"""Capture rules: one module per Goblin module, each a list of Rule.

A rule is matched on the finding's tool, ID prefix and a title pattern (IDs are numbered per
target, so the number itself means nothing). It says which command to build, what to box
and blur, and which findings share an image. Commands are only ever built from these
templates; text from the input file (Reproduce in particular) never reaches a command line,
apart from values checked first: a DNS name (is_dns_name) or a number such as --max-rate.

Templates use <<name>> placeholders. In commands they are replaced as they are; in box
patterns the value is regex-escaped first.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target

TERMINAL = "terminal"
BROWSER = "browser"
MANUAL = "manual"
SKIP = "skip"
PLACEHOLDER = re.compile(r"<<(\w+)>>")


class Unsupported(Exception):  # noqa: N818 (a signal, not an error)
    """Raised by a rule's values hook when this finding cannot be captured."""

    def __init__(self, result: Result, reason: str) -> None:
        super().__init__(reason)
        self.result = result
        self.reason = reason


@dataclass(frozen=True)
class Box:
    """What to box in the output.

    pattern: regex template. whole_line boxes every line it matches; otherwise only the
    match (group 1 if the pattern has one). each: name of a list value; the pattern is
    tried once per item with <<item>> set, and at least one item must match. required:
    a miss fails the capture. scope: "last" searches only the last response (after the
    last HTTP status line of the last command), "all" searches everything.

    per_finding: in a grouped image, the pattern is filled with each finding's own values
    and every finding must match; a finding that does not is failed on its own. raw: the
    values are regex already and are inserted unescaped. line_fallback: box the whole line
    when group 1 did not take part in the match. refute: a pattern that, when every line a
    finding matched also matches it, means the tool now reports the opposite (for
    example "not vulnerable (OK)"); that finding fails instead of being boxed.
    """

    pattern: str
    label: str = ""
    whole_line: bool = True
    required: bool = True
    each: str | None = None
    scope: str = "last"
    per_finding: bool = False
    raw: bool = False
    line_fallback: bool = False
    refute: str | None = None


@dataclass(frozen=True)
class Rule:
    prefix: str
    title: str
    describe: str
    kind: str = TERMINAL
    command: tuple[str, ...] = ()  # program and options; the request URL goes last
    url: str = "<<url>>"
    boxes: tuple[Box, ...] = ()
    absent: tuple[tuple[str, str], ...] = ()  # (pattern, label) that must not match
    arg_boxes: tuple[str, ...] = ()
    grep: str | None = None
    grep_ignore_case: bool = False
    grep_reason: str = ""  # why the capture failed when no line has the grep text
    follow: bool = False
    http: bool = True  # expects an HTTP response in the output
    blur: tuple[str, ...] = ()
    group: str | None = None
    group_title: str | None = None
    reason: str = ""
    when: Callable[[Finding], bool] | None = None
    values: Callable[[Finding, Target], dict] | None = None
    tool: str = "probegoblin"
    tools: tuple[str, ...] = ("curl",)
    pipe: str | None = None  # a computed step drawn as a pipeline: "favicon", "xxd", "sha1sum"
    note: str = ""  # template logged with a captured image, such as why it was still taken
    fallback: Rule | None = None  # tried when a box is not found
    max_bytes: int | None = None
    runner: str = "curl"  # "curl", "testssl" or "browser"
    browser: str | None = None  # browser PoC: "clickjack" or "console"
    urls: str | None = None  # name of a list value: request each URL, one section each
    absent_all: bool = False  # check absent patterns in every section, not only the last
    body_lines: int | None = None  # show only this many body lines (plus boxed ones)
    blur_boxes: bool = False  # blur whatever is boxed (secrets)
    need_any: bool = False  # optional boxes, but at least one of them must match
    root: bool = False  # needs root (nmap UDP scans)
    merge_stderr: bool = False  # show stderr after stdout (drawn as 2>&1)
    # Called with the output lines and the rule's values: checks the output still shows the
    # problem, and may add or drop boxes; returns why not, which fails the capture.
    verify: Callable[[list, dict], str | None] | None = None
    keep: tuple[str, ...] = ()  # output lines always kept when trimming (headings)
    seconds: float = 0  # rough run time per IP, for testssl estimates
    no_auth: bool = False  # leave out --cookie and --header: the finding is about no login
    port_only: bool = False  # the open port line is all the evidence there is

    @property
    def shows_port(self) -> bool:
        """An nmap run whose output has the port's own line, besides its proof."""
        return self.command[:3] == ("nmap", "-Pn", "-sV") and not self.port_only

    def matches(self, finding: Finding) -> re.Match | None:
        if finding.tool != self.tool or finding.prefix != self.prefix:
            return None
        match = re.fullmatch(self.title, finding.title)
        if match and (self.when is None or self.when(finding)):
            return match
        return None


def fill(template: str, values: dict, escape: bool = False) -> str:
    def swap(match: re.Match) -> str:
        value = values.get(match.group(1))
        if value is None:
            raise KeyError(f"rule template needs {match.group(1)!r}")
        return re.escape(str(value)) if escape else str(value)

    return PLACEHOLDER.sub(swap, template)


def base_values(finding: Finding, target: Target, match: re.Match) -> dict:
    parts = urlsplit(finding.url)
    values = {
        "url": finding.url,
        "host": parts.hostname or target.host,
        "scheme": parts.scheme or target.scheme,
        "target": target.url,
        "target_host": target.host,
    }
    try:
        if parts.port:
            values["port"] = str(parts.port)
    except ValueError:
        pass
    values.update({k: v for k, v in match.groupdict().items() if v is not None})
    return values


@lru_cache(maxsize=1)
def all_rules() -> tuple[Rule, ...]:
    from evidencegoblin import rules as package

    found: list[Rule] = []
    for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
        if info.name.startswith("_"):
            continue
        module = importlib.import_module(f"{package.__name__}.{info.name}")
        found.extend(getattr(module, "RULES", ()))
    return tuple(found)


TOOL_NAMES = {"testssl": ("testssl", "testssl.sh"), "netexec": ("netexec", "nxc")}


def find_tool(tool: str) -> str | None:
    """The installed name of a tool (Kali calls testssl.sh plain testssl)."""
    if tool == "playwright":
        import importlib.util

        return "playwright" if importlib.util.find_spec("playwright") else None
    for name in TOOL_NAMES.get(tool, (tool,)):
        if shutil.which(name):
            return name
    return None


def find_rule(finding: Finding) -> tuple[Rule, re.Match] | None:
    for rule in all_rules():
        match = rule.matches(finding)
        if match:
            return rule, match
    return None


# Shared command templates. Each mirrors the request ProbeGoblin made: a GET with the
# response headers printed and the body discarded, unless the body is the evidence.

HEADERS = ("curl", "-s", "-o", "/dev/null", "-D", "-")
BODY = ("curl", "-s")


def header_line(name: str) -> str:
    """Pattern for a header line, case-insensitive (HTTP/2 lower-cases names)."""
    return rf"(?i)^{name}:"


DNS_NAME = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*$"
)


def is_dns_name(text: str) -> bool:
    """A plain DNS name: letters, digits, hyphens and dots, never starting with a hyphen, so
    it cannot be read as a command option."""
    return bool(DNS_NAME.match(text))


def observed_lines(finding: Finding) -> list[str]:
    return [line.strip() for line in finding.observed.lines if line.strip()]


def observed_text(finding: Finding) -> str:
    """Observed on one line, so a value that wrapped in the saved text reads the same as JSON."""
    return " ".join(finding.observed.text.split())


PER_URL = re.compile(r"(?:^|(?<=\s))(https?://\S+?): ")


def per_url(finding: Finding) -> list[tuple[str, str]]:
    """[(url, result)] from an Observed with a line per URL ("https://x/a: 401 ..."), as in one
    finding per site; the finding's own URL when there is one result for all."""
    text = observed_text(finding)
    if not re.match(r"https?://\S+?: ", text):
        return [(finding.url, text)]
    pieces = PER_URL.split(text)
    return [(pieces[i], pieces[i + 1].strip()) for i in range(1, len(pieces) - 1, 2)]


def listed_urls(finding: Finding, _target: Target) -> dict:
    """Up to 3 URLs of a finding that covers a site with a line per URL."""
    return {"urls": [url for url, _ in per_url(finding)][:3]}


def observed_entries(finding: Finding) -> list[str]:
    """Observed as ProbeGoblin wrote it, one entry per line it printed (wrapped rows joined).
    Falls back to the rows as printed when the parser did not split them."""
    return finding.observed.entries or observed_lines(finding)
