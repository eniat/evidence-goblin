"""IPGoblin: the application answering on a bare IP (prefix DIP).

-k is added automatically after curl rejects the certificate, which it will for an IP.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import Box, Rule, observed_text, per_url

STATUS = re.compile(r"^Status (\d{3})\b")
ALSO_ON = re.compile(r"\bAlso on: ((?:https?://[^\s,]+(?:, )?)+)")


def _addresses(finding: Finding, _target: Target) -> dict:
    """One URL per IP (up to 3), HTTPS before HTTP, and the status seen. The HTTP address often
    only redirects to the hostname; that has another status, so it is never boxed as proof."""
    listed = per_url(finding)
    also = ALSO_ON.search(observed_text(finding))
    more = re.findall(r"https?://[^\s,]+", also.group(1)) if also else []
    found = STATUS.match(listed[0][1])
    urls: dict[str, str] = {}
    for url in [*(url for url, _ in listed), *more]:
        host = urlsplit(url).netloc
        if host not in urls or url.startswith("https:"):
            urls[host] = url
    return {
        "urls": list(urls.values())[:3],
        "status": found.group(1) if found else r"\d{3}",
    }


RULES = [
    Rule(
        "DIP",
        "Direct IP access possible, serves the same application",
        "curl -s -i the IP URL (first 15 body lines); box the URL, the status seen and <title>",
        command=("curl", "-s", "-i"),
        body_lines=15,
        urls="urls",
        values=_addresses,
        boxes=(
            Box(r"^HTTP/\S+ <<status>>", "status <<status>>", raw=True, scope="all"),
            Box(
                r"(?i)<title>[^<]*</title>",
                "page title",
                whole_line=False,
                required=False,
                scope="all",
            ),
        ),
    ),
]
