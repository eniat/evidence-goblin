"""CacheGoblin: caching headers on sensitive pages and API responses.

With no login, account, password reset or API page, ProbeGoblin checks the landing page
instead; those findings differ only in title and share the sensitive-page rules.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import (
    HEADERS,
    MANUAL,
    SKIP,
    Box,
    Rule,
    Unsupported,
    header_line,
    observed_text,
)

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


WEAK = re.compile(r"\d+\. (?:[A-Z ]+ )?(?P<title>[^:]+): (?P<url>https?://[^\s,]+)")
MAX_PAGES = 4


def _weak_pages(finding: Finding, _target: Target) -> dict:
    """The pages on the numbered lines, "1. LOW Sensitive page cacheable by shared caches:
    https://x/account, Cache-Control: public", so every listed problem has its page shown."""
    problems: dict[str, list[str]] = {}
    for match in WEAK.finditer(observed_text(finding)):
        problems.setdefault(match.group("title"), []).append(match.group("url"))
    if not problems:
        raise Unsupported(Result.FAILED, "no pages listed in Observed")
    first = [urls[0] for urls in problems.values()]
    urls = list(dict.fromkeys(first))  # one page for each problem, then the others
    for url in dict.fromkeys(url for listed in problems.values() for url in listed):
        if url not in urls and len(urls) < MAX_PAGES:
            urls.append(url)
    return {"urls": urls}


def _still_weak(lines, _values) -> str | None:
    """A page with no-store now is no longer a caching weakness."""
    pages, headers = 0, []
    for line in lines:
        if re.match(r"HTTP/\S+ \d{3}", line.text):
            pages += 1
        elif re.match(r"(?i)cache-control:.*\bno-store\b", line.text):
            headers.append(line.text)
    if pages and len(headers) >= pages and not any("public" in h.lower() for h in headers):
        return "every page listed sends Cache-Control: no-store now"
    return None


RULES = [
    Rule(
        "CCH",
        "Caching weaknesses on (?:sensitive pages|landing page)",
        "curl a page for each problem listed (up to 4, more if needed); box the caching headers",
        command=HEADERS,
        urls="urls",
        values=_weak_pages,
        boxes=(Box(CACHE_HEADERS, "caching headers", scope="all", required=False),),
        verify=_still_weak,
    ),
    Rule(
        "CCH",
        "No Cache-Control on (?:sensitive|landing) page",
        "curl the page; box the URL (no Cache-Control) and any Pragma or Expires line",
        command=HEADERS,
        boxes=(Box(r"(?i)^(?:pragma|expires):", "Pragma or Expires", required=False),),
        absent=((header_line("cache-control"), "Cache-Control is set now"),),
        values=lambda _f, _t: {"captions": ["Cache-Control: not set"]},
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
        "Inconsistent caching policy across sensitive pages",
        "curl each listed URL (up to 4); box the caching header lines of each",
        command=HEADERS,
        urls="urls",
        values=_listed_urls,
        boxes=(Box(CACHE_HEADERS, "caching headers", scope="all", required=False),),
    ),
    Rule(
        "CCH",
        r"Caching on static resources \(for comparison\)",
        "skipped: a comparison for the caching findings, not a problem",
        kind=SKIP,
        reason="only a comparison for the caching findings",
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
