"""TechnologyGoblin: version and debug headers, version-based CVE checks, favicon hash."""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, HEADERS, Box, Rule, Unsupported, header_line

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


RULES = [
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
        r"(?P<label>.+): \d+ CVEs by version \(unconfirmed\)",
        "curl the landing page; box the header line carrying the version",
        command=HEADERS,
        values=_version,
        boxes=(Box(r"(?i)^[\w-]+:.*<<version>>", "a header with version <<version>>"),),
    ),
    Rule(
        "TEC",
        r"Favicon hash|Favicon matches the default .+ favicon",
        "curl the favicon | python3 mmh3 hash (computed in Python); box the hash",
        command=BODY,
        pipe="favicon",
        http=False,
        values=_hash,
        max_bytes=1_000_000,
        boxes=(Box(r"^<<hash>>$", "mmh3 <<hash>>"),),
    ),
]
