"""IPGoblin: the application answering on a bare IP (prefix DIP).

-k is added automatically after curl rejects the certificate, which it will for an IP.
"""

from __future__ import annotations

from evidencegoblin.rules import Box, Rule

RULES = [
    Rule(
        "DIP",
        "Direct IP access possible, serves the same application",
        "curl -s -i the IP URL (first 15 body lines); box the URL, status line and <title>",
        command=("curl", "-s", "-i"),
        body_lines=15,
        boxes=(
            Box(r"^HTTP/\S+ \d{3}", "status line"),
            Box(r"(?i)<title>[^<]*</title>", "page title", whole_line=False, required=False),
        ),
    ),
]
