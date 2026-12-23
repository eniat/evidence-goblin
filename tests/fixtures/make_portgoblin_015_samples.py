"""Builds the portgoblin_015_*.txt and .json saves with PortGoblin 0.1.5's own checks and output
code: its tests/shared_lab.py report for one host and for two, the two-host run compared with an
earlier scan in which Telnet and rlogin were still open, and one host ("rest") with the findings
the shared lab does not raise. Sends no traffic. Run it with
the Python that PortGoblin 0.1.5 is installed in:

    PYTHONPATH=<PortGoblin>:<PortGoblin>/tests python tests/fixtures/make_portgoblin_015_samples.py
"""

from __future__ import annotations

import json
from pathlib import Path

import shared_lab as lab
from portgoblin.analysis import compare
from portgoblin.checks import kubernetes
from portgoblin.checks.base import HttpResult
from portgoblin.core.models import Host
from portgoblin.output import export, terminal

HERE = Path(__file__).parent
FIXED = ("Telnet exposed", "rlogin, rsh or rexec exposed")


def save(name: str, report) -> None:
    text = terminal.report_text(report)
    (HERE / f"portgoblin_015_{name}.txt").write_text(text, encoding="utf-8")
    (HERE / f"portgoblin_015_{name}.json").write_text(export.to_json(report), encoding="utf-8")


def compared():
    earlier = compare.Earlier.model_validate(json.loads(export.to_json(lab.lab_report())))
    report = lab.lab_report()
    report.findings = [f for f in report.findings if f.title not in FIXED]
    now = compare.Earlier.model_validate(export.document(report))
    report.comparison = compare.compare(earlier, now, report, "earlier.json")
    return report


MEMCACHED = "\n  Process ID           4242\n  Uptime               5025 seconds"
STARTTLS = "\n  TLSv1.0:\n    ciphers:\n      TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A\n"


def rest():
    """Mail, DNS, NTP, IKE, Kubernetes, Java debug, plain HTTP login, and Memcached on TCP and
    UDP 11211, with a certificate and old protocols behind STARTTLS."""
    port = lab.port
    old = lab.certificate("1024", "sha1WithRSAEncryption")
    http = {"http_auth": "\nHTTP/1.1 401 Unauthorized\\x0D\n  Basic realm=Router\\x0D"}
    ports = [
        port(
            25,
            "smtp",
            "Postfix smtpd",
            smtp_commands="mail.acme.example, PIPELINING, VRFY, EXPN, STARTTLS, AUTH PLAIN LOGIN",
            ssl_enum_ciphers=STARTTLS,
            ssl_cert=old,
        ),
        port(53, "domain", "ISC BIND", "9.11.4"),
        port(110, "pop3", "Dovecot pop3d", pop3_capabilities="USER SASL(PLAIN) STLS"),
        port(143, "imap", "Dovecot imapd", imap_capabilities="IMAP4rev1 AUTH=PLAIN STARTTLS"),
        port(5005, "jdwp", "Java Debug Wire Protocol", jdwp_info="\n  Java version: 11.0.2"),
        port(8080, "http", "Apache httpd", "2.4.41", **http),
        port(11211, "memcached", "Memcached", "1.5.6", memcached_info=MEMCACHED),
        port(
            53,
            "domain",
            protocol="udp",
            dns_recursion="Recursion appears to be enabled",
        ),
        port(
            123,
            "ntp",
            protocol="udp",
            ntp_info="\n  version: ntpd 4.2.6p5\n  system: Linux/3.10.0\n  refid: 10.0.0.1",
        ),
        port(
            500,
            "isakmp",
            protocol="udp",
            ike_version="\n  vendor_id: Cisco VPN Concentrator\n  attributes:\n    XAUTH",
        ),
        port(11211, "memcached", "Memcached", "1.5.6", protocol="udp", memcached_info=MEMCACHED),
        port(3260, "iscsi"),
        port(9100, "jetdirect"),
        port(5672, "amqp", "RabbitMQ", "3.7.8"),
        port(6443, "https", tunnel="ssl"),
    ]
    host = Host(address=lab.A, status="up", status_reason="syn-ack", ports=ports)
    lab.hosts = lambda: {lab.A: host}
    lab.version_rows = lambda _addresses: []
    report = lab.lab_report(addresses=(lab.A,))
    answers = (
        (kubernetes.KubernetesApiAnonymous, 6443, 200, {"gitVersion": "v1.18.2"}),
        (kubernetes.KubeletAnonymous, 10250, 404, {}),
        (kubernetes.EtcdAnonymous, 2379, 200, {"etcdserver": "3.4.3"}),
    )
    for check, number, status, body in answers:
        result = HttpResult(status, json.dumps(body).encode())
        url = f"https://{lab.A}:{number}/version"
        found, _reason = check().answer(host, port(number, "https"), url, result)
        report.findings.append(found)
    return report


def main() -> None:
    export._generated = lambda: "2026-12-22 09:00 UTC"
    save("one", lab.lab_report(addresses=(lab.A,)))
    save("two", lab.lab_report())
    save("compared", compared())
    save("rest", rest())


if __name__ == "__main__":
    main()
