"""Builds PortGoblin --save text and --json pairs for the JSON reader tests, with PortGoblin's own
code, so both files are what PortGoblin itself writes for the same run.

- portgoblin_json_onehost: one host with one title at two levels (two IDs), a UDP finding, a
  TLS finding with its SNI name, and --max-rate 50.
- portgoblin_json_hosts: several hosts with a host that is down, one in scope but not scanned,
  one excluded, a run-wide finding that names no host, and an OK result.

PortGoblin 0.1.1 or later must be importable. Run from the repository root:

    PYTHONPATH=/path/to/port-goblin python tests/fixtures/make_portgoblin_json_samples.py
"""

from __future__ import annotations

from pathlib import Path

from portgoblin.core.models import Finding, Host, Port, Report, ScanResult, Service, Status
from portgoblin.output import export, terminal

HERE = Path(__file__).parent
GENERATED = "2026-12-12T12:00:00+00:00"


def port(number, name="ssh", product="OpenSSH", version="9.6p1", protocol="tcp"):
    service = Service(name=name, product=product, version=version)
    return Port(protocol=protocol, portid=number, state="open", service=service)


def host(address, *ports, names=(), status="up"):
    return Host(
        address=address,
        status=status,
        status_reason="syn-ack",
        ports=list(ports),
        hostnames=list(names),
        user_hostnames=list(names),
    )


def ssh(address, number, status, lines):
    target = f"{address}:{number}"
    return Finding(
        prefix="SSH",
        check="ssh-algorithms",
        title="Weak SSH algorithms offered",
        status=status,
        hosts=[target],
        observed="\n".join(f"{target}: {line}" for line in lines),
        why_it_matters="Weak algorithms.",
        remediation="Remove them from sshd_config.",
        reproduce=[f"nmap -Pn -sV --script ssh2-enum-algos -p {number} {address}"],
    )


def self_signed(address, name, number=443, status=Status.LOW):
    target = f"{address}:{number}"
    return Finding(
        prefix="TLS",
        check="tls",
        title="Self-signed TLS certificate",
        status=status,
        hosts=[target],
        observed=f"{target}: subject and issuer commonName={name}",
        why_it_matters="Clients cannot verify the server.",
        remediation="Use a certificate from a trusted CA.",
        reproduce=[
            f"nmap -Pn -sV --script ssl-cert --script-args 'tls.servername={name}' "
            f"-p {number} {address}"
        ],
    )


def snmp(address):
    target = f"{address}:161"
    return Finding(
        prefix="SNMP",
        check="snmp",
        title="SNMP community public readable",
        status=Status.MEDIUM,
        hosts=[target],
        observed=f"{target}: sysDescr: Linux lab 6.8.0",
        why_it_matters="The default community string gives read access to device details.",
        remediation="Remove the public community.",
        reproduce=[
            f"sudo nmap -Pn -sV -sU --script snmp-sysdescr --script-args 'snmpcommunity=public' "
            f"-p 161 {address}"
        ],
    )


def one_host() -> Report:
    machine = host(
        "192.0.2.9",
        port(22),
        port(2222),
        port(443, "https", "nginx", "1.24.0"),
        port(161, "snmp", "net-snmp", "5.9", protocol="udp"),
        names=("one.lab",),
    )
    findings = [
        ssh(
            "192.0.2.9",
            22,
            Status.MEDIUM,
            ["1. MEDIUM SSH 1024-bit group key exchange offered: " "diffie-hellman-group1-sha1"],
        ),
        ssh("192.0.2.9", 2222, Status.LOW, ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"]),
        self_signed("192.0.2.9", "one.lab"),
        snmp("192.0.2.9"),
    ]
    return Report(
        source="scan",
        mode="external",
        scan=ScanResult(hosts={machine.address: machine}),
        scope_ips=["192.0.2.9"],
        hostnames={"192.0.2.9": ["one.lab"]},
        max_rate=50,
        findings=findings,
        checks_run=True,
    )


def several_hosts() -> Report:
    machines = [
        host("192.0.2.1", port(22), port(443, "https", "nginx", "1.24.0"), names=("a.lab",)),
        host("192.0.2.2", port(22), port(8443, "https", "nginx", "1.24.0"), names=("b.lab",)),
        host("192.0.2.7", status="down"),
    ]
    findings = [
        ssh("192.0.2.1", 22, Status.LOW, ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"]),
        ssh("192.0.2.2", 22, Status.LOW, ["1. LOW SSH CBC mode ciphers offered: aes128-cbc"]),
        self_signed("192.0.2.1", "a.lab"),
        self_signed("192.0.2.2", "b.lab", 8443),
        Finding(
            prefix="TLS",
            check="tls",
            title="TLS 1.0 offered",
            status=Status.OK,
            hosts=["192.0.2.2:8443"],
            observed="192.0.2.2:8443: TLSv1.0 not offered",
            why_it_matters="Check passed.",
        ),
        Finding(
            prefix="VER",
            check="intelligence",
            title="CISA KEV",
            status=Status.NOT_ASSESSED,
            observed="Not assessed: could not load (offline)",
            why_it_matters="Known exploited vulnerabilities could not be checked.",
        ),
    ]
    return Report(
        source="scan",
        mode="internal",
        scan=ScanResult(hosts={m.address: m for m in machines}),
        scope_ips=["192.0.2.1", "192.0.2.2", "192.0.2.7", "192.0.2.8"],
        excluded_ips=["192.0.2.9"],
        hostnames={"192.0.2.1": ["a.lab"], "192.0.2.2": ["b.lab"]},
        findings=findings,
        checks_run=True,
    )


if __name__ == "__main__":
    export._generated = lambda: GENERATED  # the same file on every run
    for name, report in (("onehost", one_host()), ("hosts", several_hosts())):
        stem = HERE / f"portgoblin_json_{name}"
        stem.with_suffix(".txt").write_text(terminal.report_text(report), encoding="utf-8")
        stem.with_suffix(".json").write_text(export.to_json(report), encoding="utf-8")
        print(f"wrote {stem}.txt and .json")
