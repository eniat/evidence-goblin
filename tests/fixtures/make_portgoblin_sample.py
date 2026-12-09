"""Builds portgoblin_sample.txt: anonymised PortGoblin --save output for the parser tests.

The layout follows PortGoblin's renderer (portgoblin/output/terminal.py, report_text):
120 columns, no colour, a head line "   LEVEL   ID  title (hosts)" and the finding as a
borderless table with (0, 2, 0, 4) padding. Several problems of one kind on one host and port
are a group with one numbered line each ("host:port: 1. LOW title: detail").
Run from the repository root to regenerate:

    python tests/fixtures/make_portgoblin_sample.py
"""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "manual": "MANUAL CHECK",
    "observation": "OBSERVATION",
}


def kv() -> Table:
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 0))
    table.add_column(style="bold", no_wrap=True)
    table.add_column()
    return table


def block(console: Console, status: str, fid: str, title: str, hosts: list[str], **fields):
    addresses = {h.rsplit(":", 1)[0] for h in hosts}
    label = f"{len(addresses)} host" + ("s" if len(addresses) != 1 else "")
    if len(addresses) != len(hosts):
        label += f", {len(hosts)} services"
    console.print(f"   {LABELS[status]}   {escape(fid)}  {escape(title)} ({label})")
    table = Table(box=None, show_header=False, padding=(0, 2, 0, 4))
    table.add_column(style="bold", no_wrap=True)
    table.add_column(overflow="fold")
    table.add_row("Hosts", escape(", ".join(hosts)))
    if fields.get("observed"):
        lines = fields["observed"].splitlines()
        if len(lines) > 5:
            lines = lines[:5] + [f"(+{len(lines) - 5} more, --verbose shows all)"]
        table.add_row("Observed", escape("\n".join(lines)))
    table.add_row("Why", escape(fields.get("why", "Reason it matters.")))
    if fields.get("fix"):
        table.add_row("Fix", escape(fields["fix"]))
    if fields.get("reproduce"):
        table.add_row("Reproduce", escape("\n".join(fields["reproduce"][:2])))
    if fields.get("manual"):
        table.add_row("Manual", escape("\n".join(fields["manual"])))
    console.print(table)
    console.print()


def build() -> str:
    console = Console(width=120, color_system=None, force_terminal=False, highlight=False)
    console.begin_capture()
    console.print("[bold]PortGoblin 0.1.0[/bold] | Knocking on every door")
    console.print()
    summary = kv()
    summary.add_row("Mode", "Internal | Normal (-T3)")
    summary.add_row("Targets", "192.0.2.0/28 (16 hosts)")
    summary.add_row("Live", "3 hosts | 9 TCP open | 1 UDP open | 4 UDP open|filtered")
    console.print(Panel(summary, box=box.ROUNDED))
    console.print()
    console.print("[bold]Quick wins[/bold]   2 high | 4 medium | 3 low | 1 manual check")
    console.print()
    block(
        console,
        "high",
        "SMB-003",
        "SMB null session share listing",
        ["192.0.2.5:445"],
        observed="192.0.2.5:445: public (READ), finance (no access), IPC$ (no access)",
        reproduce=["netexec smb 192.0.2.5 -u '' -p '' --shares"],
    )
    block(
        console,
        "high",
        "TLS-002",
        "Weak TLS cipher suites offered",
        ["192.0.2.5:443"],
        observed="192.0.2.5:443: 1. HIGH RC4 cipher suites offered: TLS_RSA_WITH_RC4_128_SHA "
        "(nmap: Broken cipher RC4 is deprecated by RFC 7465)\n"
        "192.0.2.5:443: 2. MEDIUM 64-bit block cipher suites offered: "
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA (nmap: 64-bit block cipher 3DES vulnerable to SWEET32 "
        "attack)",
        why="1. RC4 is broken.\n2. SWEET32.\nRating: nmap least strength C, raised here as HIGH.",
        reproduce=["nmap -Pn -sV --script ssl-enum-ciphers -p 443 192.0.2.5"],
    )
    block(
        console,
        "medium",
        "SMB-001",
        "SMB signing not required",
        ["192.0.2.5:445", "192.0.2.6:445"],
        observed="192.0.2.5:445: SMBv2+: Message signing enabled but not required\n"
        "192.0.2.6:445: SMBv2+: Message signing enabled but not required",
        fix="Require SMB signing (Group Policy: Microsoft network server: Digitally sign "
        "communications (always); Samba: server signing = mandatory).",
        reproduce=[
            "nmap -Pn -sV --script smb2-security-mode -p 445 192.0.2.5",
            "netexec smb 192.0.2.5  (shows signing:False)",
            "nmap -Pn -sV --script smb2-security-mode -p 445 192.0.2.6",
        ],
    )
    block(
        console,
        "medium",
        "SMB-002",
        "SMB signing weaknesses",
        ["192.0.2.9:445"],
        observed="192.0.2.9:445: 1. MEDIUM SMB signing not required: SMBv2+: Message signing "
        "enabled but not required\n"
        "192.0.2.9:445: 2. MEDIUM SMBv1 signing not required: SMBv1: message_signing supported "
        "(not required)",
        reproduce=["nmap -Pn -sV --script smb2-security-mode,smb-security-mode -p 445 192.0.2.9"],
    )
    block(
        console,
        "medium",
        "SSH-001",
        "Weak SSH algorithms offered",
        ["192.0.2.7:22"],
        observed="192.0.2.7:22: 1. MEDIUM SSH 1024-bit group key exchange offered: "
        "diffie-hellman-group1-sha1\n"
        "192.0.2.7:22: 2. LOW SSH CBC mode ciphers offered: aes128-cbc\n"
        "192.0.2.7:22: 3. LOW SSH MD5 MACs offered: hmac-md5",
        why="1. A 1024-bit group is below current minimums.\n2. CBC mode.\n3. MD5 is broken.",
        reproduce=["nmap -Pn -sV --script ssh2-enum-algos -p 22 192.0.2.7"],
    )
    block(
        console,
        "medium",
        "TLS-001",
        "Legacy SSL or TLS protocols offered",
        [f"192.0.2.{n}:443" for n in range(5, 12)],
        observed="\n".join(
            f"192.0.2.{n}:443: {i}. {level} {title}: {name} accepted"
            for n in range(5, 12)
            for i, (level, title, name) in enumerate(
                [("MEDIUM", "TLS 1.0 offered", "TLSv1.0"), ("LOW", "TLS 1.1 offered", "TLSv1.1")],
                start=1,
            )
        ),
        fix="Offer TLS 1.2 and 1.3 only.",
        reproduce=[f"nmap -Pn -sV --script ssl-enum-ciphers -p 443 192.0.2.{n}" for n in (5, 6)],
    )
    block(
        console,
        "low",
        "SSH-002",
        "SSH RSA SHA-1 host key signature offered",
        ["192.0.2.12:22"],
        observed="192.0.2.12:22: ssh-rsa",
        reproduce=["nmap -Pn -sV --script ssh2-enum-algos -p 22 192.0.2.12"],
    )
    block(
        console,
        "low",
        "SNMP-001",
        "SNMP community public readable",
        ["192.0.2.6:161"],
        observed="192.0.2.6:161: sysDescr Linux printer 4.19.0",
        reproduce=[
            "sudo nmap -Pn -sV -sU --script snmp-sysdescr --script-args 'snmpcommunity=public' "
            "-p 161 192.0.2.6"
        ],
    )
    block(
        console,
        "low",
        "TLS-003",
        "TLS certificate signed with SHA-1",
        ["192.0.2.6:443"],
        observed="192.0.2.6:443: signature sha1WithRSAEncryption",
        reproduce=["nmap -Pn -sV --script ssl-cert -p 443 192.0.2.6"],
    )
    block(
        console,
        "manual",
        "VER-001",
        "OpenSSH 7.2p2: KEV-listed CVE and Metasploit module",
        ["192.0.2.7:22"],
        observed="192.0.2.7:22: OpenSSH 7.2p2\n  CVE-2016-6210 CVSS 5.9\n  (version-based, "
        "unconfirmed)",
        reproduce=["nmap -Pn -sV -p 22 192.0.2.7", "searchsploit --cve CVE-2016-6210"],
        manual=["Confirm the exact version and patch level on the host."],
    )
    console.print("[bold]Observations[/bold]   1")
    console.print()
    block(
        console,
        "observation",
        "RDP-002",
        "RDP discloses host and domain names",
        ["192.0.2.8:3389"],
        observed="192.0.2.8:3389: NetBIOS_Domain_Name=CORP, NetBIOS_Computer_Name=WS01, "
        "DNS_Domain_Name=corp.example.com, DNS_Computer_Name=ws01.corp.example.com, "
        "Product_Version=10.0.19041",
        reproduce=["nmap -Pn -sV --script rdp-ntlm-info -p 3389 192.0.2.8"],
    )
    hosts = Table(title="Hosts", title_justify="left", box=box.SIMPLE_HEAD, title_style="bold")
    for column in ("Host", "Hostname", "TCP open", "UDP open"):
        hosts.add_column(column)
    hosts.add_row("192.0.2.5", "fs01.example.com", "22, 445", "-")
    console.print(hosts)
    console.print("[bold]Passed checks[/bold]")
    passed = kv()
    passed.add_row("FTP-001 Anonymous FTP login allowed", "1 host")
    console.print(passed)
    console.print("[bold]Not assessed[/bold]")
    skipped = kv()
    skipped.add_row("VER-002 Version lookup (1 host)", "searchsploit not installed")
    console.print(skipped)
    return console.end_capture()


if __name__ == "__main__":
    out = Path(__file__).with_name("portgoblin_sample.txt")
    out.write_text(build(), encoding="utf-8")
    print(f"wrote {out}")
