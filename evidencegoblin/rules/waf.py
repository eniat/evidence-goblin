"""WAFGoblin: CDN and WAF headers and cookies. wafw00f itself is never run."""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import HEADERS, SKIP, Box, Rule

# The same signs WAFGoblin corroborates with (probegoblin/modules/waf.py).
SIGNS = (
    r"(?i)^(?:cf-ray|x-amz-cf-id|x-amz-cf-pop|akamai-grn|x-akamai-transformed|"
    r"x-akamai-request-id|x-iinfo|x-sucuri-id|x-sucuri-cache|x-fastly-request-id|"
    r"x-azure-ref):|"
    r"^server:\s*cloudflare|^via:.*cloudfront|^x-cdn:.*(?:incapsula|imperva)|"
    r"^x-served-by:.*cache-|"
    r"^set-cookie:\s*(?:__cf_bm|cf_clearance|awsalb|awsalbcors|ak_bmsc|_abck|incap_ses_|"
    r"visid_incap_|bigipserver|ts01|barra_counter_session|fortiwafsid)"
)


def _labels(finding: Finding, _target: Target) -> dict:
    """'cf-ray header, __cf_bm cookie' gives a pattern for exactly those."""
    parts = []
    for label in finding.observed.text.split(","):
        name, _, kind = label.strip().rpartition(" ")
        if kind == "header" and name:
            parts.append(rf"^{re.escape(name)}:")
        elif kind == "cookie" and name:
            parts.append(rf"^set-cookie:\s*{re.escape(name)}")
    return {"signs": "(?i)" + "|".join(parts) if parts else SIGNS}


RULES = [
    Rule(
        "WAF",
        "No WAF identified by wafw00f",
        "skipped: nothing to show",
        kind=SKIP,
        reason="nothing was identified, so there is nothing to show",
    ),
    Rule(
        "WAF",
        r"WAF identified: (?P<vendor>.+)",
        "curl the target; box the CDN or WAF headers and cookies",
        command=HEADERS,
        boxes=(Box(SIGNS, "CDN or WAF headers"),),
    ),
    Rule(
        "WAF",
        r"(?P<vendor>.+) indicators in responses",
        "curl the target; box the headers and cookies WAFGoblin listed",
        command=HEADERS,
        values=_labels,
        boxes=(Box("<<signs>>", "listed headers or cookies", raw=True),),
    ),
]
