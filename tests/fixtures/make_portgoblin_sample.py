"""Builds portgoblin_sample.txt: anonymised PortGoblin --save output for the parser tests.

The layout follows PortGoblin's renderer (portgoblin/output/terminal.py, report_text):
120 columns, no colour, finding blocks as a borderless table with (0, 2, 0, 4) padding.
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

TAGS = {"issue": "ISSUE", "manual": "CHECK", "observation": "NOTE"}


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
    console.print(f"  {TAGS[status]}  {escape(fid)}  {escape(title)} ({label})")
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
    console.print("[bold]Quick wins[/bold]   5 issues | 1 manual check")
    console.print()
    block(
        console,
        "issue",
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
        "issue",
        "SMB-003",
        "SMB null session share listing",
        ["192.0.2.5:445"],
        observed="192.0.2.5:445: public (READ), finance (no access), IPC$ (no access)",
        reproduce=["netexec smb 192.0.2.5 -u '' -p '' --shares"],
    )
    block(
        console,
        "issue",
        "SSH-001",
        "Weak SSH algorithms offered",
        ["192.0.2.7:22"],
        observed="192.0.2.7:22: diffie-hellman-group1-sha1 (1024-bit group with SHA-1 (RFC "
        "9142)), aes128-cbc (CBC mode), hmac-md5 (MD5)",
        reproduce=["nmap -Pn -sV --script ssh2-enum-algos -p 22 192.0.2.7"],
    )
    block(
        console,
        "issue",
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
        "issue",
        "TLS-001",
        "Legacy SSL or TLS protocol offered",
        [f"192.0.2.{n}:443" for n in range(5, 12)],
        observed="\n".join(f"192.0.2.{n}:443: TLSv1.0, TLSv1.1" for n in range(5, 12)),
        fix="Offer TLS 1.2 and 1.3 only.",
        reproduce=[f"nmap -Pn -sV --script ssl-enum-ciphers -p 443 192.0.2.{n}" for n in (5, 6)],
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
    return console.end_capture()


if __name__ == "__main__":
    out = Path(__file__).with_name("portgoblin_sample.txt")
    out.write_text(build(), encoding="utf-8")
    print(f"wrote {out}")
