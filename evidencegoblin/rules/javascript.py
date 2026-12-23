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
import shlex
from dataclasses import dataclass
from urllib.parse import urlsplit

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


def _from_url(finding: Finding) -> bool:
    """ "Not confirmed: Version is from the script URL only": no browser had a part in it, though
    ProbeGoblin gives the DevTools steps when it could not read the file."""
    text = " ".join(finding.observed.text.split())
    return bool(re.search(r"\b[Vv]ersion is from (?:the script URL|the file's name)", text))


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


MATCHED_RULE = Rule(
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
)

HASHED_RULE = Rule(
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
)

URL_ONLY_RULE = Rule(
    "JS",
    VERSION_TITLE,
    "manual: version taken from the file's URL path only",
    kind=MANUAL,
    when=lambda f: _url_only(f) or _from_url(f),
    reason="version from the script's URL or name only, the file does not state it; check it by "
    "hand",
)

OLD_STATIC_RULE = Rule(
    "JS",
    VERSION_TITLE,
    "curl the library file | grep -n -F the version; box the version (older saves)",
    command=BODY,
    grep="<<version>>",
    http=False,
    when=_static,
    boxes=(Box("<<version>>", "version <<version>>", whole_line=False, scope="all"),),
)

RUNTIME_RULE = Rule(
    "JS",
    VERSION_TITLE,
    "manual: version found by the browser at runtime, check it in the console",
    kind=MANUAL,
    reason="found at runtime in the browser; check it in the DevTools console",
)

# "Outdated JavaScript libraries" (ProbeGoblin 0.1.3): one finding for every library, worst
# first. Each library line is "<Lib> <version> in <path or URL> (<facts>)", then up to 3
# advisory lines, and Reproduce has one command per library in the same order. Each library is
# a section of the image, from its own command, with the rules above.
#
# Facts change between ProbeGoblin versions ("latest 3.7.1 or later (npm)", "global copy is
# 1.12.4", "also loaded: 2.1.0 (/b.js, current)"), so none is read but "version unconfirmed": a
# library line is known by what comes before its brackets, and by its brackets closing.

LIBRARY_HEAD = re.compile(
    r"^(?P<lib>[^\s(].*?) (?P<version>v?\d\S*) in (?P<where>(?:https?://|/)\S*) \("
)
ADVISORY = re.compile(
    r"^(?:CVE-\d{4}-\d+|GHSA(?:-[0-9a-z]{4}){3}|No CVE \(RetireJS\)|and \d+ more\b)"
)


@dataclass
class Library:
    name: str  # with its version
    where: str
    unsure: bool


def _step(command: str) -> tuple[str, dict] | None:
    """What a library's Reproduce command does, and the file it reads."""
    if command.startswith("Open "):
        return "runtime", {}
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if words[:1] != ["curl"] or "|" not in words:
        return None
    pipe = words.index("|")
    files = [w for w in words[:pipe] if w.startswith(("http://", "https://"))]
    if not files:
        return None
    after = words[pipe + 1 :]
    if after[:2] == ["grep", "-oF"] and len(after) >= 3:
        return "grep", {"file": files[-1], "literal": after[2]}
    if after[:1] == ["sha1sum"]:
        digest = next((w for w in after if re.fullmatch(r"[0-9a-fA-F]{40}", w)), None)
        if digest:
            return "sha1", {"file": files[-1], "sha1": digest.lower()}
    if after[:3] == ["head", "-c", "400"]:
        return "head", {"file": files[-1]}
    return None


def _closed(text: str) -> bool:
    return text.endswith(")") and text.count("(") == text.count(")")


def _libraries(finding: Finding) -> list[Library]:
    """Each library in Observed order. In saved text an advisory line that nearly fills its row
    looks the same as a wrapped one, so library lines are found by their shape from the rows as
    printed."""
    rows = [row.strip() for row in finding.observed.lines if row.strip()]
    found, index = [], 0
    while index < len(rows):
        if ADVISORY.match(rows[index]):
            index += 1
            continue
        text, used = rows[index], 1
        while used < 8 and index + used < len(rows) and not ADVISORY.match(rows[index + used]):
            if LIBRARY_HEAD.match(text) and _closed(text):
                break
            following = rows[index + used]
            if LIBRARY_HEAD.match(following):
                break  # an odd line, or the end of an advisory, never takes the next library
            # a row with no spaces is a long word rich folded, so the next row goes straight on
            text += ("" if " " not in rows[index + used - 1] else " ") + following
            used += 1
        match = LIBRARY_HEAD.match(text)
        if match:
            name = f"{match.group('lib')} {match.group('version')}"
            facts = text[match.end() :]
            found.append(Library(name, match.group("where"), "version unconfirmed" in facts))
            index += used
        else:
            index += 1
    return found


SURE = {"note": "", "miss": ""}
UNSURE = {  # "version unconfirmed" in its facts: the same as an unconfirmed MANUAL CHECK
    "note": "found on the evidence run although ProbeGoblin could not confirm it",
    "miss": UNCONFIRMED_MISS,
}


def _file_name(command: str, number: int) -> str:
    """A library's own file, or its number: a bare page URL names the site, not a library."""
    file = re.search(r"https?://[^\s'\"]+", command)
    path = urlsplit(file.group(0)).path.rstrip("/") if file else ""
    return path.rsplit("/", 1)[-1] or f"library {number}"


def _pair(libraries: list[Library], finding: Finding) -> list[tuple[Library, str]]:
    """Each command with its library: in order, or by the file it reads where a library line
    could not be read back."""
    if len(libraries) == len(finding.reproduce):
        return list(zip(libraries, finding.reproduce, strict=True))
    left = list(libraries)
    pairs = []
    for number, command in enumerate(finding.reproduce, start=1):
        kind, values = _step(command) or ("", {})
        address = urlsplit(values.get("file", ""))
        wanted = {address.path, address._replace(query="").geturl(), address.geturl()}
        if kind == "runtime":
            wanted = {"/"}
        library = next((lib for lib in left if lib.where in wanted), None)
        if library:
            left.remove(library)
        pairs.append((library or Library(_file_name(command, number), "", False), command))
    return pairs


def _library_parts(finding: Finding, _target: Target) -> dict:
    if not finding.reproduce:
        raise Unsupported(Result.FAILED, "no Reproduce commands for the libraries")
    parts = []
    for library, command in _pair(_libraries(finding), finding):
        kind, values = _step(command) or ("", {})
        values = {**values, **(UNSURE if library.unsure else SURE)}
        rule = {
            "grep": MATCHED_RULE,
            "sha1": HASHED_RULE,
            "head": URL_ONLY_RULE,
            "runtime": RUNTIME_RULE,
        }.get(kind)
        if rule is None:
            reason = "its Reproduce command is not one EvidenceGoblin can rerun; check it by hand"
            rule, values = RUNTIME_RULE, {"reason": reason}
        parts.append({"part": library.name, "rule": rule, "values": values})
    return {"parts": parts}


RULES = [
    Rule(
        "JS",
        "Outdated JavaScript libraries",
        "one image per library from its own command: grep -n -F the matched text, or sha1sum; "
        "URL path and runtime versions are manual",
        values=_library_parts,
    ),
    MATCHED_RULE,
    HASHED_RULE,
    URL_ONLY_RULE,
    OLD_STATIC_RULE,
    RUNTIME_RULE,
    Rule(
        "JS",
        "JavaScript libraries with no version found",
        "manual: ProbeGoblin could not establish the versions",
        kind=MANUAL,
        reason="no version to show; check each file's banner or the console",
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
