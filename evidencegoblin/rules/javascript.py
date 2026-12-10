"""JSGoblin: library versions in same-host files, scripts without SRI, and third-party
script hosts that no longer resolve (a DNS query with dig; nothing is sent to that host).

ProbeGoblin checks each library version a second time before it reports it. Observed then
has "Matched in <file>: <text>" (the banner or code signature as it is on one line of the
file, or "SHA-1 <hex>" for a file hash) and "Confirmed:", "Not confirmed:" or "Unconfirmed:"
lines before any advisory lines. A version it could not confirm is MANUAL CHECK, and its Why
names the level it would have had. Saves from before the second check have none of these
lines and their version is grepped for in the file, as before.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Status, Target
from evidencegoblin.rules import (
    BODY,
    MANUAL,
    Box,
    Rule,
    Unsupported,
    is_dns_name,
    observed_entries,
    observed_lines,
)

VERSION_TITLE = (
    r"(?P<lib>.+) (?P<version>\S+) (?:has known vulnerabilities|is outdated|is end of life)"
)


MATCHED = re.compile(r"^Matched in (\S+?): (.+)$")
SHA1 = re.compile(r"^SHA-1 ([0-9a-fA-F]{40})$")
CHECKED = ("Matched in ", "Unconfirmed:", "Confirmed:", "Not confirmed:")
NOT_RAISED = re.compile(r"\bNot raised at (CRITICAL|HIGH|MEDIUM|LOW|INFO)\b")
UNCONFIRMED_MISS = "unconfirmed in ProbeGoblin and not found"


def _checked(finding: Finding) -> bool:
    """Saved by a ProbeGoblin that checks versions twice (its Observed says how it went)."""
    return any(line.startswith(CHECKED) for line in observed_entries(finding))


def _matches(finding: Finding) -> list[tuple[str, str]]:
    """(file URL, matched text) from each "Matched in" line."""
    found = []
    for line in observed_entries(finding):
        match = MATCHED.match(line)
        if match:
            found.append((match.group(1), match.group(2)))
    return found


def _literal(finding: Finding) -> tuple[str, str] | None:
    """The first banner or code signature ProbeGoblin matched (not a file hash)."""
    return next(((f, t) for f, t in _matches(finding) if not SHA1.match(t)), None)


def _has_literal(finding: Finding) -> bool:
    return _literal(finding) is not None


def _digest(finding: Finding) -> tuple[str, str] | None:
    for file, text in _matches(finding):
        if match := SHA1.match(text):
            return file, match.group(1).lower()
    return None


def _has_digest(finding: Finding) -> bool:
    return _digest(finding) is not None


def _static(finding: Finding) -> bool:
    """A save from before the second check, with the version found in the file itself (its
    Reproduce is a curl)."""
    return not _checked(finding) and any(s.startswith("curl ") for s in finding.reproduce)


def _url_only(finding: Finding) -> bool:
    """Version from the file's URL path: Reproduce only shows the start of the file."""
    return _checked(finding) and any(s.endswith("| head -c 400") for s in finding.reproduce)


def _unconfirmed(finding: Finding) -> bool:
    return finding.status == Status.MANUAL_CHECK or any(
        line.startswith("Unconfirmed:") for line in observed_entries(finding)
    )


def _second_check(finding: Finding) -> dict:
    """What to log for a version ProbeGoblin could not confirm, found or not."""
    if not _unconfirmed(finding):
        return {"note": "", "miss": ""}
    level = NOT_RAISED.search(" ".join(finding.why.split()))
    report = f"report at {level.group(1)}" if level else "report at the level its Why gives"
    note = f"found on the evidence run although ProbeGoblin could not confirm it; {report}"
    return {"note": note, "miss": UNCONFIRMED_MISS}


def _matched_values(finding: Finding, _target: Target) -> dict:
    found = _literal(finding)
    if found is None:
        raise Unsupported(Result.FAILED, "no matched text in Observed")
    file, text = found
    return {"file": file, "literal": text, **_second_check(finding)}


def _hash_values(finding: Finding, _target: Target) -> dict:
    found = _digest(finding)
    if found is None:
        raise Unsupported(Result.FAILED, "no SHA-1 in Observed")
    file, digest = found
    return {"file": file, "sha1": digest, **_second_check(finding)}


def _same_sha1(lines, values) -> str | None:
    """sha1sum must print the digest ProbeGoblin matched; any other file is not the finding."""
    printed = next((line.text.split()[0] for line in lines if line.text.strip()), "")
    if printed == values["sha1"]:
        return None
    now = printed or "missing"
    return values["miss"] or f"SHA-1 is now {now}, ProbeGoblin saw {values['sha1']}"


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
        "curl the library file | grep -n -F the text ProbeGoblin matched; box that line",
        command=BODY,
        url="<<file>>",
        grep="<<literal>>",
        grep_reason="<<miss>>",
        http=False,
        when=_has_literal,
        values=_matched_values,
        boxes=(Box("<<literal>>", "matched text", scope="all"),),
        note="<<note>>",
    ),
    Rule(
        "JS",
        VERSION_TITLE,
        "curl the library file | sha1sum; box the digest when it is ProbeGoblin's",
        command=BODY,
        url="<<file>>",
        pipe="sha1sum",
        http=False,
        when=_has_digest,
        values=_hash_values,
        boxes=(Box("^(<<sha1>>)", "SHA-1 <<sha1>>", whole_line=False, required=False),),
        verify=_same_sha1,
        note="<<note>>",
    ),
    Rule(
        "JS",
        VERSION_TITLE,
        "manual: version taken from the file's URL path only",
        kind=MANUAL,
        when=_url_only,
        reason="version from the URL path only (the file has no version banner); check it by "
        "hand",
    ),
    Rule(
        "JS",
        VERSION_TITLE,
        "curl the library file | grep -n -F the version; box the version (older saves)",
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
