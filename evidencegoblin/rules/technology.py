"""TechnologyGoblin: version and debug headers, version-based CVE checks, favicon hash."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, HEADERS, SKIP, Box, Rule, Unsupported, header_line

FAVICON_PIPE = (
    'python3 -c "import sys,base64,mmh3;'
    'print(mmh3.hash(base64.encodebytes(sys.stdin.buffer.read())))"'
)


def _version(finding: Finding, _target: Target) -> dict:
    label = finding.title.rsplit(":", 1)[0]
    version = label.rsplit(" ", 1)[-1] if " " in label else ""
    if not re.search(r"\d", version):
        raise Unsupported(Result.FAILED, f"no version in {label!r}")
    return {"version": version}


def _hash(finding: Finding, _target: Target) -> dict:
    match = re.search(r"mmh3 (-?\d+)", finding.observed.text)
    if not match:
        raise Unsupported(Result.FAILED, "no mmh3 hash in Observed")
    return {"hash": match.group(1)}


TIMING_NAMES = ("Server-Timing", "X-Runtime", "X-Envoy-Upstream-Service-Time")


def _timing_headers(finding: Finding, _target: Target) -> dict:
    """Header names from lines such as 'X-Runtime (server processing time) on 1 response, e.g.
    X-Runtime: 0.0123'. Values change between requests, so only the names are used."""
    names = []
    pattern = rf"(?i)(?:^|\s)({'|'.join(map(re.escape, TIMING_NAMES))}) \("
    for name in re.findall(pattern, finding.observed.text):
        if name not in names:
            names.append(name)
    if not names:
        raise Unsupported(Result.FAILED, "no timing header named in Observed")
    return {"items": names}


DISCLOSED = re.compile(r"\|\s*grep -iE '\^\(([\w|-]+)\):'")


def _software(finding: Finding, _target: Target) -> dict:
    """One part per URL: ProbeGoblin prints a Reproduce command for each, with the header names
    it shows, so every header listed is on one of the pages."""
    pages: dict[str, list[str]] = {}
    for step in finding.reproduce:
        found, url = DISCLOSED.search(step), re.search(r"https?://[^\s'\"]+", step)
        if found and url:
            pages.setdefault(url.group(0), []).extend(found.group(1).split("|"))
    if not pages:
        raise Unsupported(Result.FAILED, "no Reproduce command names the headers")
    parts = []
    for url, names in pages.items():
        values = {"url": url, "items": names, "names": names}
        parts.append({"part": urlsplit(url).path or "/", "rule": SOFTWARE_PART, "values": values})
    return {"parts": parts}


SOFTWARE_PART = Rule(
    "TEC",
    "",
    "one page's software headers",
    command=HEADERS,
    boxes=(Box(header_line("<<item>>"), "software header", each="items"),),
)

RULES = [
    Rule(
        "TEC",
        "Software disclosed in response headers",
        "curl each URL in Reproduce; box every header line named there",
        values=_software,
    ),
    Rule(
        "TEC",
        r"(?:Version disclosed in )?(?P<name>[A-Za-z0-9-]+) header"
        r"(?: present| discloses .+| names the .+)?",
        "curl the URL; box the header line named in the title",
        command=HEADERS,
        boxes=(Box(header_line("<<name>>"), "<<name>> header"),),
    ),
    Rule(
        "TEC",
        "Timing headers disclose server processing time",
        "curl the first URL; box every timing header line still returned (names, not values)",
        command=HEADERS,
        values=_timing_headers,
        boxes=(Box(header_line("<<item>>"), "timing header", each="items"),),
    ),
    Rule(
        "TEC",
        r"(?P<label>.+): \d+ CVEs by version \(unconfirmed\)",
        "curl the landing page; box the header line carrying the version",
        command=HEADERS,
        values=_version,
        boxes=(Box(r"(?i)^[\w-]+:.*<<version>>", "a header with version <<version>>"),),
    ),
    Rule(
        "TEC",
        "Favicon hash",
        "skipped: a value to search for, not a problem",
        kind=SKIP,
        reason="a value to search for, not a problem",
    ),
    Rule(
        "TEC",
        "Favicon matches the default .+ favicon",
        "curl the favicon | python3 mmh3 hash (computed in Python); box the hash",
        command=BODY,
        pipe="favicon",
        http=False,
        values=_hash,
        max_bytes=1_000_000,
        boxes=(Box(r"^<<hash>>$", "mmh3 <<hash>>"),),
    ),
]
