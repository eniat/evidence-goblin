"""ClickjackGoblin: a real Chromium screenshot of a page framed on a PoC page.

One PoC is enough for a site, and a login page shows the risk best. The pages tried, until one
is framed: --login if it was given, a login page ProbeGoblin says can be framed, then the page
of the finding. The PoC page is saved next to the image as <name>_poc.html for the report.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import BROWSER, HEADERS, Box, Rule, header_line, observed_text

LOGIN = re.compile(r"(?i)/(?:log-?in|sign-?in|log-?on|sso|wp-login)(?:[/._-]|$)")
FRAMING = (
    "Page can be framed (no clickjacking protection)",
    "Framing confirmed in Chromium",
)


def _frames(finding: Finding, target: Target) -> dict:
    """The pages to frame, best first: login pages from every framing finding, then this one."""
    confirmed, listed = [], []
    for other in target.findings:
        if other.prefix != "CLK" or other.title not in FRAMING:
            continue
        text = observed_text(other).split("Broke out of the iframe by script:", 1)[0]
        headers, _, framed = text.partition("Confirmed in Chromium")
        confirmed += re.findall(r"https?://[^\s,;]+", framed)
        listed += [other.url, *re.findall(r"https?://[^\s,;]+", headers)]
    seen = [re.sub(r";[^/?#]*", "", url) for url in [*confirmed, *listed]]  # no ;jsessionid=
    logins = [url for url in seen if LOGIN.search(urlsplit(url).path)]
    return {"pages": list(dict.fromkeys([*logins, finding.url]))}


RULES = [
    Rule(
        "CLK",
        r"Page can be framed \(no clickjacking protection\)|Framing confirmed in Chromium",
        "Chromium loads a PoC page that frames --login, else a login page the file lists, else "
        "the finding's own page (one PoC per target); box the URL text and the frame",
        kind=BROWSER,
        runner="browser",
        browser="clickjack",
        tools=("playwright",),
        http=False,
        values=_frames,
        group="clickjack <<target>>",
        group_title="page can be framed",
    ),
    Rule(
        "CLK",
        "Framing headers conflict",
        "curl the page; box the X-Frame-Options and CSP lines",
        command=HEADERS,
        boxes=(
            Box(header_line("x-frame-options"), "X-Frame-Options"),
            Box(header_line("content-security-policy"), "CSP", required=False),
        ),
    ),
]
