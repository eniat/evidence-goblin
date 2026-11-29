"""LeakGoblin: secrets, buckets, internal hosts and emails in content ProbeGoblin read.

ProbeGoblin only printed a secret's first 4 characters and its length, so the box goes on
the value with exactly that start and length, and the whole value is blurred.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, HEADERS, MANUAL, Box, Rule, Unsupported, observed_lines

KINDS = (
    "AWS access key ID|AWS secret access key|Google API key|Stripe secret key|"
    "Stripe restricted key|Stripe publishable key|Stripe test secret key|Slack token|"
    "Slack webhook|GitHub token|Private key|JWT|Generic secret assignment"
)
SOURCES = "JavaScript|third-party JavaScript|HTML|response"
MASK = re.compile(r"(\S{4})\.\.\.\((\d+) chars\)")


def _secret(finding: Finding, _target: Target) -> dict:
    match = MASK.search(finding.observed.text)
    if not match:
        raise Unsupported(Result.FAILED, "the secret is too short to locate (shown as ****)")
    prefix, length = match.group(1), int(match.group(2))
    if finding.title.startswith("Private key"):
        value = r"(-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----)"
    else:
        value = rf"(?<![\w-])({re.escape(prefix)}[^\s'\"<>,;`]{{{length - 4}}})(?![\w-])"
    return {"prefix": prefix, "value": value}


def _items(finding: Finding, _target: Target) -> dict:
    """Names from lines such as 'S3 bucket: name (in https://x/app.js)' for this URL."""
    items = []
    for line in observed_lines(finding):
        name, _, where = line.rpartition(" (in ")
        if not name or where.rstrip(")") != finding.url:
            continue
        name = name.split(": ", 1)[-1] if ": " in name else name.rsplit(" ", 1)[-1]
        if name not in items:
            items.append(name)
    if not items:
        raise Unsupported(Result.FAILED, f"nothing in Observed is listed for {finding.url}")
    return {"items": items}


RULES = [
    Rule(
        "LEK",
        rf"(?P<kind>{KINDS}) in (?P<source>{SOURCES})",
        "curl the file | grep -n -F the first 4 characters; box and blur the whole value",
        command=BODY,
        grep="<<prefix>>",
        http=False,
        values=_secret,
        blur_boxes=True,
        boxes=(Box("<<value>>", "the secret", whole_line=False, scope="all", raw=True),),
    ),
    Rule(
        "LEK",
        rf"(?P<kind>{KINDS}) in headers",
        "curl the response headers; box and blur the value",
        command=HEADERS,
        values=_secret,
        blur_boxes=True,
        boxes=(Box("<<value>>", "the secret", whole_line=False, raw=True),),
    ),
    Rule(
        "LEK",
        r"\d+ endpoints referenced in client code",
        "manual: a test list of endpoints, see the table in ProbeGoblin's output",
        kind=MANUAL,
        reason="a list of endpoints to test by hand",
    ),
    Rule(
        "LEK",
        "Cloud storage references|Internal hostnames or private addresses|Email addresses",
        "curl the file ProbeGoblin read; box each name it listed for that file",
        command=BODY,
        http=False,
        values=_items,
        boxes=(Box("<<item>>", "listed name", whole_line=False, scope="all", each="items"),),
    ),
]
