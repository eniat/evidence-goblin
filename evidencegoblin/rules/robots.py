"""RobotsGoblin: interesting robots.txt and sitemap entries, boxed in the file itself."""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, Box, Rule, Unsupported, observed_lines


def _entries(finding: Finding, _target: Target) -> dict:
    """'Disallow: /admin -> status 200' gives 'Disallow: /admin'; URLs are taken as they are."""
    items = []
    for line in observed_lines(finding):
        entry = line.split(" -> ", 1)[0].strip()
        if entry and entry not in items:
            items.append(entry)
    if not items:
        raise Unsupported(Result.FAILED, "no entries listed in Observed")
    return {"items": items}


def _paths(finding: Finding, target: Target) -> dict:
    items = _entries(finding, target)["items"]
    return {
        "items": [re.sub(r"^\w+:\s*", "", item) if "://" not in item else item for item in items]
    }


RULES = [
    Rule(
        "ROB",
        "Interesting robots.txt entries",
        "curl robots.txt; box each interesting entry",
        command=BODY,
        http=False,
        values=_entries,
        boxes=(Box("<<item>>", "listed entry", whole_line=False, scope="all", each="items"),),
    ),
    Rule(
        "ROB",
        r"Interesting sitemap entries|Off-host URLs in robots\.txt or sitemaps \(not requested\)",
        "curl the sitemap or robots.txt (never the listed URLs); box each listed URL",
        command=BODY,
        http=False,
        values=_paths,
        boxes=(Box("<<item>>", "listed URL", whole_line=False, scope="all", each="items"),),
    ),
]
