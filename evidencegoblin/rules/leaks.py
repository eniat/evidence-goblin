"""LeakGoblin: secrets, buckets, internal hosts and emails in content ProbeGoblin read.

ProbeGoblin only printed a secret's first 4 characters and its length, so the box goes on
the value with exactly that start and length, and the whole value is blurred.

From ProbeGoblin 0.1.2 one finding covers every value of a kind in one place, one Observed
line per value: "<Kind> <first 4>...(N chars) in <line N | Header-Name header> on <url>".
Each listed URL (up to 3) gets its own image from the same command.
"""

from __future__ import annotations

import re
from dataclasses import replace
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import (
    BODY,
    HEADERS,
    MANUAL,
    SKIP,
    Box,
    Rule,
    Unsupported,
    observed_text,
)
from evidencegoblin.rules.api import RULES as API
from evidencegoblin.rules.disclosure import ERROR_TITLES
from evidencegoblin.rules.disclosure import RULES as DISCLOSURE

KINDS = (
    "AWS access key ID|AWS secret access key|Google API key|Stripe secret key|"
    "Stripe restricted key|Stripe publishable key|Stripe test secret key|Slack token|"
    "Slack webhook|GitHub token|Private key|JWT|Generic secret assignment"
)
SOURCES = "JavaScript|third-party JavaScript|HTML|response"
MASK = re.compile(r"(\S{4})\.\.\.\((\d+) chars\)")
GROUPED = re.compile(
    rf"(?:{KINDS}) (?P<prefix>\S{{4}})\.\.\.\((?P<length>\d+) chars\) in "
    r"(?P<where>line \d+|(?P<header>[A-Za-z0-9-]+) header) on (?P<url>https?://\S+)"
)
MORE = re.compile(r"\band (\d+) more on other URLs\b")
MAX_URLS = 3
VALUE = r"[^\s'\"<>,;`]"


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
    for name, where in re.findall(r"(\S.*?) \(in (https?://\S+)\)", observed_text(finding)):
        if where != finding.url:
            continue
        name = name.split(": ", 1)[-1] if ": " in name else name.rsplit(" ", 1)[-1]
        if name not in items:
            items.append(name)
    if not items:
        raise Unsupported(Result.FAILED, f"nothing in Observed is listed for {finding.url}")
    return {"items": items}


def _grouped(finding: Finding) -> bool:
    return bool(GROUPED.search(finding.observed.text))


def _value(prefix: str, length: int) -> str:
    return rf"(?<![\w-])({re.escape(prefix)}{VALUE}{{{max(length - 4, 0)}}})(?![\w-])"


def _per_url(finding: Finding, _target: Target) -> dict:
    """One part per listed URL, with the values listed for it."""
    listed: dict[str, list[dict]] = {}
    for match in GROUPED.finditer(finding.observed.text):
        listed.setdefault(match.group("url"), []).append(match.groupdict())
    in_headers = finding.title.endswith(" in headers")
    parts = []
    for url, found in list(listed.items())[:MAX_URLS]:
        if in_headers:
            items = [
                rf"(?i)^{re.escape(f['header'] or '[A-Za-z0-9-]+')}:.*?"
                + _value(f["prefix"], int(f["length"]))
                for f in found
            ]
            values = {"url": url, "items": items}
            rule = HEADER_PART
        else:
            prefixes = list(dict.fromkeys(f["prefix"] for f in found))
            items = [_value(f["prefix"], int(f["length"])) for f in found]
            # grep one prefix; several values with different starts show the trimmed body
            values = {"url": url, "items": items, "grep": prefixes[0] if len(prefixes) == 1 else ""}
            rule = BODY_PART
        path = urlsplit(url).path or "/"
        parts.append({"part": path, "rule": rule, "values": values})
    more = len(listed) - len(parts)
    more += sum(int(n) for n in MORE.findall(finding.observed.text))
    if more:
        reason = f"{more} more URL{'s' if more > 1 else ''} not captured (first {MAX_URLS} shown)"
        parts.append({"part": "other URLs", "rule": MORE_URLS, "values": {"reason": reason}})
    return {"parts": parts}


BODY_PART = Rule(
    "LEK",
    "",
    "curl the file | grep -n -F the first 4 characters; box and blur each value",
    command=BODY,
    grep="<<grep>>",
    http=False,
    blur_boxes=True,
    boxes=(Box("<<item>>", "the secret", whole_line=False, scope="all", raw=True, each="items"),),
)
HEADER_PART = Rule(
    "LEK",
    "",
    "curl the response headers; box and blur each value in its header",
    command=HEADERS,
    blur_boxes=True,
    boxes=(Box("<<item>>", "the secret", whole_line=False, raw=True, each="items"),),
)
MORE_URLS = Rule("LEK", "", "skipped: over the 3 URLs shown per finding", kind=SKIP)


# --endpoints: "https://x/api/users: 2 records  Sensitive: email, role  Fields: id, email, ..."
ENDPOINT = re.compile(
    r"(?P<url>https?://\S+): (?:\d+ records?|1 object)\s"
    r"(?:\s*Sensitive: (?P<sensitive>.*?)\s)?\s*Fields: (?P<fields>.*?)(?=\shttps?://\S+: |$)"
)


def _names(listed: str | None) -> list[str]:
    """'id, address.line1 and 3 more' as the keys printed: id, address and line1."""
    names = re.sub(r"\s+and \d+ more$", "", (listed or "").strip()).split(", ")
    return [name.strip() for name in names if name.strip()]


def _endpoints(finding: Finding, _target: Target) -> dict:
    """One part per endpoint: the names ProbeGoblin listed are shown, and every value is
    replaced before it is drawn."""
    parts = []
    found = list(ENDPOINT.finditer(observed_text(finding)))
    for match in found[:MAX_URLS]:
        url, fields = match.group("url"), _names(match.group("fields"))
        shown = _names(match.group("sensitive")) or fields
        items = list(dict.fromkeys(name.rsplit(".", 1)[-1] for name in shown))
        keys = {part for name in [*fields, *shown] for part in name.split(".")}
        values = {"url": url, "items": items, "names": items, "fields": sorted(keys)}
        path = urlsplit(url).path or "/"
        parts.append({"part": path, "rule": ENDPOINT_PART, "values": values})
    if not parts:
        raise Unsupported(Result.FAILED, "no endpoints listed in Observed")
    more = [match.group("url") for match in found[MAX_URLS:]]
    if more:
        reason = f"not captured, the first {MAX_URLS} are shown: {', '.join(more)}"
        parts.append({"part": "other endpoints", "rule": MORE_URLS, "values": {"reason": reason}})
    return {"parts": parts}


ENDPOINT_PART = Rule(
    "LEK",
    "",
    "one endpoint's JSON, values replaced",
    command=BODY,
    http=False,
    no_auth=True,
    pipe="json",
    boxes=(Box(r"^\s*(\"<<item>>\"):", "field name", whole_line=False, each="items"),),
)

RULES = [
    Rule(
        "LEK",
        "(?:Data|Sensitive fields) returned without logging in",
        "curl each listed endpoint (up to 3) with no cookie or login | python3 -m json.tool; box "
        "the field names, blur every value; no image if the response is not whole JSON",
        values=_endpoints,
    ),
    # what the same requests found besides records: DisclosureGoblin's and APIGoblin's titles
    *(
        replace(rule, prefix="LEK", no_auth=True)
        for rule in (*DISCLOSURE, *API)
        if rule.title in (ERROR_TITLES, "Verbose API error body")
    ),
    Rule(
        "LEK",
        rf"(?P<kind>{KINDS}) in (?P<source>{SOURCES}|headers)",
        "one image per listed URL (up to 3): the value's line or header, boxed and blurred",
        when=_grouped,
        values=_per_url,
    ),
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
