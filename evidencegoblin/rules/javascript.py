"""JSGoblin: library versions in same-host files, scripts without SRI, and third-party
script hosts that no longer resolve (a DNS query with dig; nothing is sent to that host)."""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import (
    BODY,
    MANUAL,
    Box,
    Rule,
    Unsupported,
    is_dns_name,
    observed_lines,
)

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


def _script_host(finding: Finding, _target: Target) -> dict:
    """The script host from Observed's second line, '<host>: NXDOMAIN[; ...]'."""
    for line in observed_lines(finding):
        found = re.match(r"^([A-Za-z0-9_.-]+): ", line)
        if found and "://" not in line.split(": ", 1)[0] and is_dns_name(found.group(1)):
            return {"name": found.group(1)}
    raise Unsupported(Result.FAILED, "no script host named in Observed")


def _nxdomain(lines, values) -> str | None:
    """dig must still answer NXDOMAIN; a name that resolves now is no longer the finding."""
    statuses = [m.group(1) for line in lines if (m := re.search(r"status: (\w+)", line.text))]
    if "NXDOMAIN" in statuses:
        return None
    if statuses:
        return f"{values['name']} resolves now (status {statuses[-1]})"
    return "dig printed no status line"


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
    Rule(
        "JS",
        "Script loaded from an unregistered domain|Script host does not resolve",
        "dig <script host> (DNS only, nothing sent to the host); box status: NXDOMAIN",
        runner="exec",
        command=("dig", "<<name>>"),
        tools=("dig",),
        http=False,
        values=_script_host,
        boxes=(
            Box(r"status: (NXDOMAIN)", "status: NXDOMAIN", whole_line=False, required=False),
            Box(r"\sCNAME\s", "CNAME", required=False),
        ),
        verify=_nxdomain,
    ),
]
