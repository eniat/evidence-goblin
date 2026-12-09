"""Builds portgoblin_multihost_forms.txt: PortGoblin 0.2.0 multi-host --save layouts that the
real sample (portgoblin_multihost_sample.txt) does not show.

The layout follows PortGoblin's estate renderer (portgoblin/output/estate.py, _finding):
120 columns, no colour, a head line "   LEVEL   ID  title   N of M hosts[, same result]", and
below it either one host (its label, then fields at indent 6), every host the same (Observed,
one row per host with its command, then the shared fields at indent 4), or groups of hosts
("N hosts[ at LEVEL], same result" or a single host label) with the shared fields after them.
Fields are a borderless table: an 11 character label column, 2 spaces, then the value.

This file adds: a head line that wraps, a group with its own Manual, a UDP port, SCOPE
findings (a bare address), two commands in one host row, a Reproduce template, an Observed
cut, the Max rate summary row, the over-12-hosts overview and the sections that follow.
Run from the repository root to regenerate:

    python tests/fixtures/make_portgoblin_multihost_sample.py
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "manual": "MANUAL CHECK",
    "observation": "OBSERVATION",
}
ORDER = list(LABELS)
LIMIT = 5


@dataclass
class Entry:
    label: str
    status: str
    observed: list[str]
    why: str = "Reason it matters."
    fix: str = ""
    reproduce: list[str] = field(default_factory=list)
    manual: list[str] = field(default_factory=list)

    @property
    def address(self) -> str:
        return self.label.split(":", 1)[0]


def kv() -> Table:
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column()
    return table


def fields(console: Console, rows: list[tuple[str, str]], indent: int) -> None:
    rows = [(name, value) for name, value in rows if value]
    if not rows:
        return
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True, min_width=11)
    table.add_column(overflow="fold")
    for name, value in rows:
        table.add_row(name, escape(value))
    console.print(Padding(table, (0, 0, 0, indent)))


def limited(lines: list[str]) -> str:
    if len(lines) <= LIMIT:
        return "\n".join(lines)
    return "\n".join(lines[:LIMIT] + [f"(+{len(lines) - LIMIT} more, --verbose shows all)"])


def same(values: list) -> bool:
    return len({repr(v) for v in values}) <= 1


def templated(cluster: list[Entry]) -> list[str] | None:
    forms = [tuple(c.replace(e.address, "<host>") for c in e.reproduce[1:]) for e in cluster]
    if same(forms) and forms and forms[0]:
        return list(forms[0])
    return None


def host_rows(console: Console, cluster: list[Entry], indent: int) -> None:
    template = templated(cluster)
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(no_wrap=True)
    table.add_column(overflow="fold")
    for entry in cluster:
        commands = entry.reproduce[:1] if template else entry.reproduce
        table.add_row(escape(entry.label), escape("\n".join(commands)))
    console.print(Padding(table, (0, 0, 0, indent)))
    if template:
        fields(console, [("Reproduce", "\n".join(template))], indent)


def entry_rows(entry: Entry, why=True, fix=True, manual=True) -> list[tuple[str, str]]:
    rows = [("Observed", limited(entry.observed))]
    if why:
        rows.append(("Why", entry.why))
    if fix:
        rows.append(("Fix", entry.fix))
    rows.append(("Reproduce", "\n".join(entry.reproduce)))
    if manual:
        rows.append(("Manual", "\n".join(entry.manual)))
    return rows


def finding(console: Console, fid: str, title: str, entries: list[Entry], total: int) -> None:
    worst = min((e.status for e in entries), key=ORDER.index)
    addresses = {e.address for e in entries}
    results = {(e.status, tuple(e.observed)) for e in entries}
    tail = f"   {len(addresses)} of {total} hosts"
    if len(addresses) > 1 and len(results) == 1:
        tail += ", same result"
    console.print(Text(f"   {LABELS[worst]}   {fid}  {title}{tail}"))
    groups: dict[tuple, list[Entry]] = {}
    for entry in entries:
        groups.setdefault((entry.status, tuple(entry.observed)), []).append(entry)
    clusters = sorted(groups.values(), key=lambda g: (ORDER.index(g[0].status), -len(g)))
    why_same = same([e.why for e in entries])
    fix_same = same([e.fix for e in entries])
    manual_same = same([e.manual for e in entries])
    first = entries[0]
    if len(entries) == 1:
        console.print(Text(f"    {first.label}"))
        fields(console, entry_rows(first), 6)
        console.print()
        return
    if len(clusters) == 1:
        fields(console, [("Observed", limited(first.observed))], 4)
        host_rows(console, entries, 4)
    else:
        for cluster in clusters:
            lead = cluster[0]
            level = "" if lead.status == worst else LABELS[lead.status]
            if len(cluster) == 1:
                console.print(Text(f"    {lead.label}" + (f"  {level}" if level else "")))
                rows = entry_rows(lead, not why_same, not fix_same, not manual_same)
                fields(console, rows, 6)
                continue
            console.print(
                Text(
                    f"    {len(cluster)} hosts"
                    + (f" at {level}" if level else "")
                    + ", same result"
                )
            )
            rows = [("Observed", limited(lead.observed))]
            if not why_same:
                rows.append(("Why", lead.why))
            if not fix_same:
                rows.append(("Fix", lead.fix))
            if not manual_same:
                rows.append(("Manual", "\n".join(lead.manual)))
            fields(console, rows, 6)
            host_rows(console, cluster, 6)
    shared = []
    if why_same or len(clusters) == 1:
        shared.append(("Why", first.why))
    if fix_same or len(clusters) == 1:
        shared.append(("Fix", first.fix))
    if manual_same or len(clusters) == 1:
        shared.append(("Manual", "\n".join(first.manual)))
    fields(console, shared, 4)
    console.print()


SSH_WHY = (
    "1. CBC mode in SSH has known plaintext-recovery weaknesses; CTR and GCM modes avoid them."
)
SSH_FIX = "1. Remove them from Ciphers in sshd_config, then restart sshd."
CONFIRM = (
    "Confirm with the client that the address is theirs to authorise, or that the provider's "
    "terms allow testing, before reporting findings on it."
)
PROVIDER_WHY = (
    "The address looks like a provider's, which serves many customers. The scan may have "
    "reached the provider rather than the client's own server."
)


def build() -> str:
    console = Console(width=120, color_system=None, force_terminal=False, highlight=False)
    console.begin_capture()
    console.print("PortGoblin 0.2.0 | Knocking on every door")
    console.print()
    summary = kv()
    summary.add_row("Mode", "External | Cautious (-T3, min-rate 100)")
    summary.add_row("Targets", "198.51.100.0/28 (16 hosts)")
    summary.add_row("Live", "13 hosts with open ports, 2 with none | 21 TCP open | 1 UDP open")
    summary.add_row("Duration", "14m")
    summary.add_row("Results", "0 critical | 1 high | 2 medium | 1 low | 1 info | 1 manual check")
    summary.add_row("Max rate", "50 packets per second (--max-rate)")
    console.print(Panel(summary, box=box.ROUNDED))
    console.print()
    console.print("Overview   13 hosts with open ports, 6 findings")
    overview = Table(box=box.SIMPLE_HEAD, show_edge=False)
    for column in ("ID", "Finding", "Hosts", "Worst"):
        overview.add_column(column)
    overview.add_row(
        "EXPOSE-001", "File sharing or RPC service exposed to the internet", "1", "HIGH"
    )
    overview.add_row("SSH-001", "Weak SSH algorithms offered", "3", "MED")
    console.print(Padding(overview, (1, 0, 1, 1)))
    console.print("  No open ports    198.51.100.14-15")
    console.print("  Down or skipped  none")
    console.print()
    console.print("Results by host")
    console.print("  198.51.100.1   0  1  0")
    console.print()
    console.print("Findings across 13 hosts   1 high | 2 medium | 1 low | 1 info | 1 manual check")
    console.print()
    total = 13
    finding(
        console,
        "EXPOSE-001",
        "File sharing or RPC service exposed to the internet",
        [
            Entry(
                "198.51.100.2:445/tcp",
                "high",
                ["TCP 445 open, Samba smbd 4"],
                reproduce=["nmap -Pn -sV -p 445 198.51.100.2"],
            )
        ],
        total,
    )
    finding(
        console,
        "SSH-001",
        "Weak SSH algorithms offered",
        [
            Entry(
                "198.51.100.3:22/tcp",
                "medium",
                [f"{n}. LOW SSH CBC mode ciphers offered: aes{n}28-cbc" for n in range(1, 8)],
                why=SSH_WHY,
                fix=SSH_FIX,
                reproduce=[
                    "nmap -Pn -sV --script ssh2-enum-algos -p 22 198.51.100.3",
                    "ssh -vv 198.51.100.3 -p 22  (shows offers)",
                ],
                manual=["Ask the client which clients still need the old algorithms."],
            ),
            Entry(
                "198.51.100.4:2222/tcp",
                "low",
                ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"],
                why=SSH_WHY,
                fix=SSH_FIX,
                reproduce=[
                    "nmap -Pn -sV --script ssh2-enum-algos -p 2222 198.51.100.4",
                    "ssh -vv 198.51.100.4 -p 2222  (shows offers)",
                ],
                manual=["Check whether these are jump hosts."],
            ),
            Entry(
                "198.51.100.5:22/tcp",
                "low",
                ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"],
                why=SSH_WHY,
                fix=SSH_FIX,
                reproduce=[
                    "nmap -Pn -sV --script ssh2-enum-algos -p 22 198.51.100.5",
                    "ssh -vv 198.51.100.5 -p 22  (shows offers)",
                ],
                manual=["Check whether these are jump hosts."],
            ),
        ],
        total,
    )
    finding(
        console,
        "VER-001",
        "Apache httpd 2.4.49 (mod_proxy and mod_cgi enabled): KEV-listed CVE, public exploit and "
        "Metasploit module",
        [
            Entry(
                label,
                "manual",
                ["Apache httpd 2.4.49", "CVE-2021-41773 CVSS 7.5 KEV (version-based, unconfirmed)"],
                reproduce=[
                    f"nmap -Pn -sV -p 80 {label.split(':')[0]}",
                    "searchsploit --cve " "CVE-2021-41773",
                ],
                manual=["Confirm the exact version and patch level on the host."],
            )
            for label in ("198.51.100.6:80/tcp", "198.51.100.7:80/tcp")
        ],
        total,
    )
    finding(
        console,
        "EXPOSE-002",
        "SNMP exposed to the internet",
        [
            Entry(
                "198.51.100.8:161/udp",
                "low",
                ["UDP 161 open, SNMPv1 server; public"],
                reproduce=["sudo nmap -Pn -sU -sV -p 161 198.51.100.8"],
            )
        ],
        total,
    )
    finding(
        console,
        "FTP-001",
        "Anonymous FTP login allowed",
        [
            Entry(
                f"198.51.100.{n}:21/tcp",
                "medium",
                ["anonymous login allowed; top-level names: pub"],
                reproduce=[
                    f"nmap -Pn -sV --script ftp-anon -p 21 198.51.100.{n}",
                    f"ftp 198.51.100.{n} 21  (user anonymous)",
                ],
            )
            for n in (9, 10)
        ],
        total,
    )
    finding(
        console,
        "SCOPE-001",
        "Address may belong to a CDN or hosting provider",
        [
            Entry(
                "198.51.100.11",
                "observation",
                ["reverse DNS edge-11.cdn.cloudflare.net (Cloudflare)"],
                why=PROVIDER_WHY,
                manual=[CONFIRM],
            ),
            Entry(
                "198.51.100.12",
                "observation",
                ["port 443 Server header cloudflare (Cloudflare)"],
                why=PROVIDER_WHY,
                manual=[CONFIRM],
            ),
        ],
        total,
    )
    finding(
        console,
        "EXPOSE-003",
        "SSH exposed to the internet",
        [
            Entry(
                "198.51.100.13:22/tcp",
                "info",
                ["TCP 22 open, OpenSSH 9.6p1"],
                reproduce=["nmap -Pn -sV -p 22 198.51.100.13"],
            )
        ],
        total,
    )
    console.print("Vulnerable versions   1 service")
    console.print("  Every row is MANUAL CHECK.")
    console.print("   MANUAL CHECK   VER-009  Not a finding row   1 of 13 hosts")
    console.print()
    console.print("Hosts   13 with open ports")
    console.print()
    console.print("198.51.100.3")
    console.print("  Findings      SSH-001 MED")
    console.print()
    return console.end_capture()


if __name__ == "__main__":
    out = Path(__file__).with_name("portgoblin_multihost_forms.txt")
    out.write_text(build(), encoding="utf-8")
    print(f"wrote {out}")
