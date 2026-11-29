"""JSGoblin: library versions in same-host files, and scripts without SRI."""

from __future__ import annotations

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, MANUAL, Box, Rule, Unsupported, observed_lines

VERSION_TITLE = (
    r"(?P<lib>.+) (?P<version>\S+) (?:has known vulnerabilities|is outdated|is end of life)"
)


def _static(finding: Finding) -> bool:
    """ProbeGoblin found the version in the file itself (its Reproduce is a curl)."""
    return any(step.startswith("curl ") for step in finding.reproduce)


def _scripts(finding: Finding, _target: Target) -> dict:
    items = []
    for line in observed_lines(finding):
        if "://" in line:
            items.append("//" + line.split("://", 1)[1])
    if not items:
        raise Unsupported(Result.FAILED, "no script URLs listed in Observed")
    return {"items": items}


RULES = [
    Rule(
        "JS",
        VERSION_TITLE,
        "curl the library file | grep -n -F the version; box the version",
        command=BODY,
        grep="<<version>>",
        http=False,
        when=_static,
        boxes=(Box("<<version>>", "version <<version>>", whole_line=False, scope="all"),),
    ),
    Rule(
        "JS",
        VERSION_TITLE,
        "manual: version found by the browser at runtime, check it in the console",
        kind=MANUAL,
        reason="found at runtime in the browser; check it in the DevTools console",
    ),
    Rule(
        "JS",
        r".+: version unknown",
        "manual: ProbeGoblin could not establish the version",
        kind=MANUAL,
        reason="version unknown; check the file banner or the console",
    ),
    Rule(
        "JS",
        "Third-party scripts without Subresource Integrity",
        "curl the page | grep -n -F '<script'; box each listed script tag",
        command=BODY,
        grep="<script",
        http=False,
        values=_scripts,
        boxes=(
            Box(
                r"<script\b[^>]*<<item>>[^>]*>",
                "script tag",
                whole_line=False,
                scope="all",
                each="items",
            ),
        ),
    ),
]
