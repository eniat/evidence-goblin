"""--max-hosts: which ports of a PortGoblin finding get an image.

One title can cover many ports with different problems, so the first N ports could hide one.
Ports are picked until every problem, end-of-life product, edge device and SMB session has an
image, going over the limit if it is too low for that, then in PortGoblin's order up to it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from evidencegoblin.models import SEVERITIES, Finding, Target
from evidencegoblin.rules.portgoblin import NUMBERED, SESSION, observed_text

RANK = {status: rank for rank, status in enumerate(SEVERITIES)}


def kinds(finding: Finding) -> set[str]:
    """What one port's image proves that another port's of the same title may not."""
    text = observed_text(finding)
    numbered = NUMBERED.findall(text)
    if numbered:
        return set(numbered)
    if finding.prefix == "SMB":
        sessions = SESSION.findall(text)
        found = {f"{who} session {_session(how)}" for who, how in sessions}
        return {kind for kind in found if not kind.endswith("refused")}
    if finding.prefix in ("EOL", "EDGE"):
        name = text.split(": ", 1)[0]
        return {name} if name else set()
    if finding.prefix in ("JAVA", "MAIL", "CLEAR", "NTLM"):
        word = re.match(r"[\w-]+", text)  # RMI or AJP, SMTP or IMAP, rlogin or rsh
        return {word.group(0)} if word else set()
    return set()


def _session(result: str) -> str:
    if result.startswith("refused"):
        return "refused"
    return "accepted" if result.startswith("accepted") else "listed"


def place(finding: Finding, target: Target) -> str:
    """'192.0.2.5:445' as PortGoblin writes it."""
    scheme, _, rest = finding.url.partition("://")
    return (rest or target.host) + ("/udp" if scheme == "udp" else "")


@dataclass
class Limited:
    left_out: dict[int, str] = field(default_factory=dict)  # id(finding) -> reason
    notes: list[str] = field(default_factory=list)


def limit(entries: list[tuple[Finding, Target]], most: int) -> Limited:
    """Pick the ports to show for each (prefix, title); IDs are numbered per report."""
    result = Limited()
    titles: dict[tuple[str, str], list[tuple[Finding, Target]]] = {}
    for finding, target in entries:
        titles.setdefault((finding.prefix, finding.title), []).append((finding, target))
    for (_, title), found in titles.items():
        if len(found) <= most:
            continue
        shows = [kinds(finding) for finding, _ in found]
        waiting = set().union(*shows)
        picked: list[int] = []
        while waiting:
            best = max(
                (i for i in range(len(found)) if i not in picked),
                key=lambda i: (len(shows[i] & waiting), -RANK.get(found[i][0].status, 99), -i),
            )
            picked.append(best)
            waiting -= shows[best]
        for index in range(len(found)):
            if len(picked) >= most:
                break
            if index not in picked:
                picked.append(index)
        if len(picked) > most:
            result.notes.append(
                f"{found[0][0].finding_id} {title}: {len(picked)} ports shown, over --max-hosts "
                f"{most}, so that every problem has an image"
            )
        for index, (finding, target) in enumerate(found):
            if index in picked:
                continue
            like = [i for i in picked if shows[index] and shows[index] <= shows[i]]
            same = f"; {place(*found[like[0]])} shows the same" if like else ""
            if not shows[index]:
                same = f"; see {place(*found[picked[0]])}"
            reason = f"{place(finding, target)} left out, over --max-hosts {most}{same}"
            result.left_out[id(finding)] = reason
    return result
