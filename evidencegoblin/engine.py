"""Plans captures from parsed findings, runs them one at a time and records each outcome."""

from __future__ import annotations

import base64
import re
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import mmh3

from evidencegoblin.capture import (
    CERT_ERRORS,
    CommandResult,
    Runner,
    curl_argv,
    display,
    grep_command,
    grep_fixed,
)
from evidencegoblin.config import Settings
from evidencegoblin.models import EVIDENCED, Finding, Outcome, ParseResult, Result, Status, Target
from evidencegoblin.render import Line, blur_spans, merge, render
from evidencegoblin.rules import (
    BROWSER,
    MANUAL,
    SKIP,
    Rule,
    Unsupported,
    base_values,
    fill,
    find_rule,
)
from evidencegoblin.rules.technology import FAVICON_PIPE

STATUS_LINE = re.compile(r"^HTTP/\S+ (\d{3})")
AUTH_PLACEHOLDER = re.compile(r"-H '([^:']+): <(?:cookie|value)>'")
SECONDS_PER_REQUEST = 1.5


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
    path: Path = Path()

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
        return self.findings[0].title

    @property
    def requests(self) -> int:
        return 2 if self.rule.follow else 1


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
        requests = sum(c.requests for c in self.captures)
        return requests * (settings.request_gap + SECONDS_PER_REQUEST)


# Selection and planning


def selected(finding: Finding, target: Target, settings: Settings) -> bool:
    if finding.status not in EVIDENCED:
        return False
    if settings.issues_only and finding.status != Status.ISSUE:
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
    for parse in parsed:
        for target in parse.targets:
            if target.skipped_reason:
                continue
            for finding in target.findings:
                if not selected(finding, target, settings):
                    result.ignored += 1
                    continue
                outcome = _plan_one(finding, target, settings, groups)
                if outcome:
                    result.outcomes.append(outcome)
    result.captures = list(groups.values())
    used: set[Path] = set()
    for capture in result.captures:
        folder = settings.out_dir / re.sub(r"[^A-Za-z0-9._-]", "_", capture.target.host)
        stem = f"{capture.id_label}_{slug(capture.title)}"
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
) -> Outcome | None:
    found = find_rule(finding)
    if found is None:
        return Outcome(finding, target, Result.SKIPPED, "no capture rule for this finding yet")
    rule, match = found
    if rule.kind == MANUAL:
        return Outcome(finding, target, Result.MANUAL, rule.reason)
    if rule.kind == SKIP:
        return Outcome(finding, target, Result.SKIPPED, rule.reason)
    if rule.kind == BROWSER:
        return Outcome(finding, target, Result.SKIPPED, "browser captures are not built yet")
    values = base_values(finding, target, match)
    try:
        if rule.values:
            values.update(rule.values(finding, target))
    except Unsupported as exc:
        return Outcome(finding, target, exc.result, exc.reason)
    url = fill(rule.url, values)
    if not in_scope(url, target):
        host = urlsplit(url).hostname or url
        return Outcome(finding, target, Result.MANUAL, f"off-host: {host} is not in the input")
    auth = missing_auth(finding, settings)
    if auth:
        return Outcome(finding, target, Result.FAILED, auth)
    for tool in rule.tools:
        if shutil.which(tool) is None:
            return Outcome(finding, target, Result.FAILED, f"{tool} not installed")
    key = (id(target), fill(rule.group, values)) if rule.group else (id(finding),)
    if key in groups:
        groups[key].findings.append(finding)
    else:
        groups[key] = Capture(rule, target, [finding], values)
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
    if lines and lines[-1] == "":
        lines.pop()
    return lines


@dataclass
class Executor:
    settings: Settings
    runner: Runner

    def run(self, capture: Capture) -> Path:
        try:
            sections = self.sections(capture)
        except NotFound:
            if capture.rule.fallback is None:
                raise
            capture = replace(capture, rule=capture.rule.fallback)
            sections = self.sections(capture)
        title = f"{capture.id_label}  {capture.title}"
        return render(title, sections, capture.path, self.settings)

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

    def sections(self, capture: Capture) -> list[tuple[Line, list[Line]]]:
        rule, values = capture.rule, capture.values
        extra = [re.compile(p) for p in rule.blur]
        extra += [re.compile(f"({re.escape(v)})") for v in self.settings.headers.values() if v]
        sections: list[tuple[Line, list[Line]]] = []
        for result in self.responses(capture):
            command, spans = display(result.argv)
            boxes = [spans[-1]]
            for wanted in rule.arg_boxes:
                filled = fill(wanted, values)
                boxes += [spans[i] for i, part in enumerate(result.argv) if part == filled]
            if rule.grep:
                literal = fill(rule.grep, values)
                lines = grep_fixed(result.text, literal, rule.grep_ignore_case)
                command += " | " + display(grep_command(literal, rule.grep_ignore_case))[0]
                if not lines:
                    raise CaptureFailed(f"no line contains {literal!r}")
            elif rule.pipe == "favicon":
                lines = [str(mmh3.hash(base64.encodebytes(result.stdout)))]
                command += " | " + FAVICON_PIPE
            else:
                lines = _split(result.text)
            output = [Line(text, blurs=blur_spans(text, extra)) for text in lines]
            if result.truncated:
                output.append(Line(f"# output cut at {len(result.stdout)} bytes", kind="caption"))
            head = Line(
                command, boxes=merge(boxes), blurs=blur_spans(command, extra), kind="command"
            )
            sections.append((head, output))
        self.check(capture, sections)
        return sections

    def check(self, capture: Capture, sections: list[tuple[Line, list[Line]]]) -> None:
        """Place every box. A required box that matches nothing fails the capture."""
        rule, values = capture.rule, capture.values
        last = sections[-1][1]
        start = _last_status([line.text for line in last]) or 0
        if rule.http and _last_status([line.text for line in last]) is None:
            raise CaptureFailed("no HTTP response in the output")
        last_lines = last[start:]
        every = [line for _, output in sections for line in output if line.kind == "output"]
        for pattern, label in rule.absent:
            regex = re.compile(fill(pattern, values, escape=True))
            if any(regex.search(line.text) for line in last_lines):
                raise NotFound(fill(label, values))
        for box in rule.boxes:
            lines = last_lines if box.scope == "last" else every
            items = values.get(box.each, []) if box.each else [None]
            matched = False
            for item in items:
                local = {**values, "item": item} if item is not None else values
                regex = re.compile(fill(box.pattern, local, escape=True))
                for line in lines:
                    if line.kind != "output":
                        continue
                    if box.whole_line:
                        if regex.search(line.text):
                            line.boxes = merge([*line.boxes, (0, len(line.text))])
                            matched = True
                        continue
                    for found in regex.finditer(line.text):
                        group = 1 if regex.groups else 0
                        if found.end(group) > found.start(group):
                            line.boxes = merge([*line.boxes, found.span(group)])
                            matched = True
            if box.required and not matched:
                raise NotFound(f"not in the response: {fill(box.label, values)}")


def run(
    plan_: Plan,
    settings: Settings,
    runner: Runner | None = None,
    progress: Callable[[Capture], None] | None = None,
) -> tuple[list[Outcome], bool]:
    """Run every capture in order. Ctrl+C stops cleanly; finished images are kept."""
    executor = Executor(settings, runner or Runner(settings))
    outcomes = list(plan_.outcomes)
    interrupted = False
    for index, capture in enumerate(plan_.captures):
        if progress:
            progress(capture)
        try:
            path = executor.run(capture)
            outcomes += [
                Outcome(f, capture.target, Result.CAPTURED, "", path) for f in capture.findings
            ]
        except CaptureFailed as exc:
            outcomes += [
                Outcome(f, capture.target, Result.FAILED, str(exc)) for f in capture.findings
            ]
        except OSError as exc:  # font missing or image not writable
            reason = f"could not write the image: {exc}"
            outcomes += [
                Outcome(f, capture.target, Result.FAILED, reason) for f in capture.findings
            ]
        except KeyboardInterrupt:
            interrupted = True
            for rest in plan_.captures[index:]:
                outcomes += [
                    Outcome(f, rest.target, Result.SKIPPED, "interrupted") for f in rest.findings
                ]
            break
    return outcomes, interrupted
