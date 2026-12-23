"""RedirectGoblin: plain HTTP, downgrades, loops and chains, mixed content in the source.

The browser-only mixed content findings get their own rules with the browser PoCs.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import (
    BODY,
    BROWSER,
    HEADERS,
    MANUAL,
    SKIP,
    Box,
    Rule,
    Unsupported,
    header_line,
    observed_lines,
)

STATUS_LINE = r"^HTTP/\S+ \d{3}"
MAX_URLS = 3


def _challenged(finding: Finding, _target: Target) -> dict:
    """URLs from '401 with WWW-Authenticate: Basic on <url>, <url>, and N more'."""
    urls = list(dict.fromkeys(re.findall(r"https?://[^\s,]+", finding.observed.text)))
    if not urls:
        urls = [finding.url]
    return {"urls": urls[:MAX_URLS]}


def _every_url_challenges(lines, values) -> str | None:
    """Each URL shown must still answer with the challenge."""
    found = sum(1 for line in lines if line.boxes and re.match(r"(?i)www-authenticate:", line.text))
    if found >= len(values["urls"]):
        return None
    return f"only {found} of {len(values['urls'])} URLs still ask for {values['auth']} credentials"


LOCATION = header_line("location")


def _resources(finding: Finding, _target: Target) -> dict:
    """URLs from Observed lines such as 'script: http://cdn.example.com/a.js'."""
    items = []
    for line in observed_lines(finding):
        if line.startswith("Also on: "):  # pages with the same resources, not resources
            break
        match = re.search(r"(http://\S+)", line)
        if match and match.group(1) not in items:
            items.append(match.group(1))
    if not items:
        raise Unsupported(Result.FAILED, "no http:// resources listed in Observed")
    return {"items": items}


def _first_redirect(finding: Finding, _target: Target) -> dict:
    """The first 'source -> destination' pair in Observed."""
    for line in observed_lines(finding):
        source, arrow, destination = line.partition(" -> ")
        if arrow and source.startswith("http"):
            host = urlsplit(destination.strip()).hostname
            if host:
                return {"url": source.strip(), "destination": host}
    raise Unsupported(Result.FAILED, "no 'source -> destination' line in Observed")


RULES = [
    Rule(
        "RED",
        "Target scanned over plain HTTP",
        "skipped: the target URL itself is http://, nothing further to show",
        kind=SKIP,
        reason="the target URL itself uses http://",
    ),
    Rule(
        "RED",
        "Site served over plain HTTP without redirect",
        "curl http://host/; box the URL and the status line, no Location expected",
        command=HEADERS,
        boxes=(Box(STATUS_LINE, "status line"),),
        absent=((LOCATION, "the response redirects now"),),
        group="plain http <<url>>",
        group_title="plain HTTP",
    ),
    Rule(
        "RED",
        r"HTTP does not redirect to HTTPS|HTTP redirects elsewhere before HTTPS|"
        r"HTTP redirects to HTTPS on another host|HTTP to HTTPS redirect is not permanent",
        "curl http://host/; box the URL, the status line and the Location line",
        command=HEADERS,
        boxes=(Box(STATUS_LINE, "status line"), Box(LOCATION, "Location")),
        group="plain http <<url>>",
        group_title="plain HTTP",
    ),
    Rule(
        "RED",
        "HTTPS redirects to plain HTTP",
        "curl the HTTPS URL; box the Location line pointing to http://",
        command=HEADERS,
        boxes=(Box(r"(?i)^location:\s*http://", "Location to http://"),),
    ),
    Rule(
        "RED",
        "Redirect loop|Long redirect chain",
        "curl each hop (in scope only); box every status and Location line",
        command=HEADERS,
        follow=True,
        boxes=(
            Box(STATUS_LINE, "status line", scope="all"),
            Box(LOCATION, "Location", scope="all"),
        ),
    ),
    Rule(
        "RED",
        r"Redirects to another hostname of the same site|"
        r"Redirects to other hosts \(recorded, not followed\)",
        "curl the first source URL (not the destination); box its Location line",
        command=HEADERS,
        values=_first_redirect,
        boxes=(Box(r"(?i)^location:.*<<destination>>", "Location to <<destination>>"),),
    ),
    Rule(
        "RED",
        "Active mixed content|Passive mixed content",
        "Chromium loads the page when only the browser saw it; box each listed URL in its Mixed "
        "Content console messages",
        kind=BROWSER,
        runner="browser",
        browser="console",
        tools=("playwright",),
        http=False,
        when=lambda f: any(step.startswith("Open ") for step in f.reproduce),
        values=_resources,
        boxes=(Box("<<item>>", "listed http:// resource", whole_line=False, each="items"),),
    ),
    Rule(
        "RED",
        "Active mixed content|Passive mixed content|Form submits over plain HTTP",
        "curl the page body | grep -n -F 'http://'; box each listed http:// resource",
        command=BODY,
        grep="http://",
        http=False,
        values=_resources,
        boxes=(Box("<<item>>", "listed http:// resource", whole_line=False, each="items"),),
    ),
    Rule(
        "RED",
        "Active mixed content seen by the browser|Passive mixed content seen by the browser",
        "Chromium loads the page; its Mixed Content console messages, each listed URL boxed",
        kind=BROWSER,
        runner="browser",
        browser="console",
        tools=("playwright",),
        http=False,
        values=_resources,
        boxes=(Box("<<item>>", "listed http:// resource", whole_line=False, each="items"),),
    ),
    Rule(
        "RED",
        r"Redirect-style parameter '(?P<param>[^']+)'",
        "manual: open redirects need a manual test, follow ProbeGoblin's manual steps",
        kind=MANUAL,
        reason="needs a manual open redirect test; follow the manual steps",
    ),
    Rule(
        "RED",
        r"(?P<auth>Basic|Digest) authentication over unencrypted HTTP",
        "curl the headers of each listed URL (up to 3); box the WWW-Authenticate line",
        command=HEADERS,
        urls="urls",
        values=_challenged,
        boxes=(
            Box(r"(?i)^www-authenticate:\s*<<auth>>\b", "WWW-Authenticate: <<auth>>", scope="all"),
        ),
        verify=_every_url_challenges,
    ),
]
