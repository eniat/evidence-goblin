"""Capture rules: one module per Goblin module, each a list of Rule.

A rule is matched on the finding's tool, ID prefix and a title pattern (IDs are numbered per
target, so the number itself means nothing). It says which command to build, what to box
and blur, and which findings share an image. Commands are only ever built from these
templates; text from the input file (Reproduce in particular) never reaches a command line.

Templates use <<name>> placeholders. In commands they are replaced as they are; in box
patterns the value is regex-escaped first.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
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
    """

    pattern: str
    label: str = ""
    whole_line: bool = True
    required: bool = True
    each: str | None = None
    scope: str = "last"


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
    pipe: str | None = None  # a computed step drawn as a pipeline, such as "favicon"
    fallback: Rule | None = None  # tried when a box is not found
    max_bytes: int | None = None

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


def observed_lines(finding: Finding) -> list[str]:
    return [line.strip() for line in finding.observed.lines if line.strip()]
