"""CacheGoblin: caching headers on sensitive pages and API responses.

With no login, account, password reset or API page, ProbeGoblin checks the landing page
instead; those findings differ only in title and share the sensitive-page rules.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import HEADERS, MANUAL, Box, Rule, Unsupported, header_line

CACHE_HEADERS = r"(?i)^(?:cache-control|pragma|expires|vary):"


def _listed_urls(finding: Finding, _target: Target) -> dict:
    """URLs at the start of Observed lines such as 'https://x/login: Cache-Control: ...'."""
    urls = []
    for line in finding.observed.lines:
        match = re.match(r"\s*(https?://\S+?):\s", line)
        if match and match.group(1) not in urls:
            urls.append(match.group(1))
    if not urls:
        raise Unsupported(Result.FAILED, "no URLs listed in Observed")
    return {"urls": urls[:4]}


RULES = [
    Rule(
        "CCH",
        "No Cache-Control on (?:sensitive|landing) page",
        "curl the page; box the URL (no Cache-Control) and any Pragma or Expires line",
        command=HEADERS,
        boxes=(Box(r"(?i)^(?:pragma|expires):", "Pragma or Expires", required=False),),
        absent=((header_line("cache-control"), "Cache-Control is set now"),),
        group="cache <<url>>",
        group_title="caching headers",
    ),
    Rule(
        "CCH",
        r"Conflicting Cache-Control directives|no-cache used without no-store|"
        r"Only Pragma: no-cache set|"
        r"(?:Sensitive|Landing) page cacheable by shared caches|"
        r"(?:Sensitive|Landing) page cacheable for a long time|"
        r"(?:Sensitive|Landing) page without no-store",
        "curl the page; box the caching header lines",
        command=HEADERS,
        boxes=(Box(CACHE_HEADERS, "caching headers"),),
        group="cache <<url>>",
        group_title="caching headers",
    ),
    Rule(
        "CCH",
        r"Inconsistent caching policy across sensitive pages|"
        r"Caching on static resources \(for comparison\)",
        "curl each listed URL (up to 4); box the caching header lines of each",
        command=HEADERS,
        urls="urls",
        values=_listed_urls,
        boxes=(Box(CACHE_HEADERS, "caching headers", scope="all", required=False),),
    ),
    Rule(
        "CCH",
        r"Same response with and without the supplied session|"
        r"Caching differs between authenticated and anonymous responses",
        "manual: compares responses with and without your session",
        kind=MANUAL,
        reason="compares with and without your session; check in Burp",
    ),
]
