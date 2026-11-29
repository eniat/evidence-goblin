"""ClickjackGoblin: a real Chromium screenshot of the page framed on a PoC page.

"Page can be framed" and "Framing confirmed in Chromium" for the same URL share one image.
The PoC page is saved next to the image as <name>_poc.html for the report.
"""

from __future__ import annotations

from evidencegoblin.rules import BROWSER, HEADERS, Box, Rule, header_line

RULES = [
    Rule(
        "CLK",
        r"Page can be framed \(no clickjacking protection\)|Framing confirmed in Chromium",
        "Chromium loads a PoC page that frames the URL; box the URL text and the frame",
        kind=BROWSER,
        runner="browser",
        browser="clickjack",
        tools=("playwright",),
        http=False,
        group="clickjack <<url>>",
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
