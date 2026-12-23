"""PortGoblin: parsing, rule coverage, nmap boxes, checks on the fresh output, and limits."""

from __future__ import annotations

import re

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import plan, run
from evidencegoblin.models import Result, Status
from evidencegoblin.parser import parse_file
from evidencegoblin.rules import find_rule
from evidencegoblin.rules import portgoblin as rules
from tests.conftest import FIXTURES, FakeRunner, fast_settings

SAMPLE = FIXTURES / "portgoblin_sample.txt"


def nmap_fixture(name: str) -> str:
    return (FIXTURES / "nmap" / f"{name}.txt").read_text(encoding="utf-8")


def findings(fid: str | None = None):
    result = parse_file(SAMPLE)
    return [(t, f) for t in result.targets for f in t.findings if fid in (None, f.finding_id)]


def only(tmp_path, fid: str, host: str, **settings):
    result = parse_file(SAMPLE)
    for target in result.targets:
        target.findings = [
            f for f in target.findings if f.finding_id == fid and target.host == host
        ]
    options = fast_settings(tmp_path, **settings)
    return plan([result], options), options


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)
    monkeypatch.setattr(engine.os, "geteuid", lambda: 0)


# Parsing


def test_sample_parses_into_one_target_per_host():
    result = parse_file(SAMPLE)
    assert result.tool == "portgoblin" and result.problems == []
    assert [t.host for t in result.targets][:4] == [
        "192.0.2.5",
        "192.0.2.6",
        "192.0.2.9",
        "192.0.2.7",
    ]
    assert len(result.targets) == 8


def test_every_listed_host_gets_the_finding():
    hosts = sorted((t.host for t, _ in findings("TLS-001")), key=lambda h: int(h.rsplit(".")[-1]))
    assert hosts == [f"192.0.2.{n}" for n in range(5, 12)]
    assert {f.url for _, f in findings("TLS-001")} == {
        f"tcp://192.0.2.{n}:443" for n in range(5, 12)
    }


def test_statuses_titles_and_fields():
    (target, smb), *_ = findings("SMB-001")
    assert smb.status == Status.MEDIUM and smb.title == "SMB signing not required"
    assert smb.observed.lines == ["192.0.2.5:445: SMBv2+: Message signing enabled but not required"]
    assert smb.fix.startswith("Require SMB signing") and smb.fix.endswith("= mandatory).")
    assert smb.reproduce[1] == "netexec smb 192.0.2.5  (shows signing:False)"
    (_, ver), *_ = findings("VER-001")
    assert ver.status == Status.MANUAL_CHECK
    assert ver.reproduce == ["nmap -Pn -sV -p 22 192.0.2.7", "searchsploit --cve CVE-2016-6210"]
    (_, rdp), *_ = findings("RDP-002")
    assert rdp.status == Status.OBSERVATION and len(rdp.observed.lines) == 3
    (_, ciphers), *_ = findings("TLS-002")
    assert ciphers.status == Status.HIGH and ciphers.why.endswith("raised here as HIGH.")
    statuses = {f.finding_id: f.status for _, f in findings()}
    assert statuses["SMB-003"] == Status.HIGH and statuses["SSH-002"] == Status.LOW


def test_grouped_findings_keep_their_numbered_lines():
    (_, ssh), *_ = findings("SSH-001")
    assert ssh.title == "Weak SSH algorithms offered" and not ssh.observed.cut
    assert ssh.observed.lines[1] == "192.0.2.7:22: 2. LOW SSH CBC mode ciphers offered: aes128-cbc"
    assert rules.titles_of(ssh, rules.SSH_TITLES) == [
        "SSH 1024-bit group key exchange offered",
        "SSH CBC mode ciphers offered",
        "SSH MD5 MACs offered",
    ]


def test_cut_observed_is_never_borrowed_from_another_host():
    by_host = {t.host: f for t, f in findings("TLS-001")}
    assert by_host["192.0.2.6"].observed.lines == [
        "192.0.2.6:443: 1. MEDIUM TLS 1.0 offered: TLSv1.0 accepted",
        "192.0.2.6:443: 2. LOW TLS 1.1 offered: TLSv1.1 accepted",
    ]
    assert not by_host["192.0.2.6"].observed.cut
    # The cut came inside 192.0.2.7's lines: only TLS 1.0 shows, so all four are looked for
    assert len(by_host["192.0.2.7"].observed.lines) == 1 and by_host["192.0.2.7"].observed.cut
    assert by_host["192.0.2.11"].observed.lines == [] and by_host["192.0.2.11"].observed.cut


def test_cut_or_missing_lines_look_for_every_legacy_protocol(tmp_path):
    for host, items in (
        ("192.0.2.6", ["TLSv1.0", "TLSv1.1"]),
        ("192.0.2.7", ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]),
        ("192.0.2.11", ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]),
    ):
        plan_, _ = only(tmp_path, "TLS-001", host)
        assert plan_.captures[0].values["items"] == items, host


# Rule coverage

PORT_TITLES = [
    ("CLEAR-001", "Telnet exposed"),
    ("CLEAR-002", "TFTP exposed"),
    ("CLEAR-002", "TFTP possibly exposed"),
    ("CLEAR-003", "rlogin, rsh or rexec exposed"),
    ("ES-001", "Unauthenticated Elasticsearch"),
    ("REDIS-001", "Unauthenticated Redis"),
    ("MONGO-001", "Unauthenticated MongoDB"),
    ("DOCKER-001", "Unauthenticated Docker API"),
    ("FTP-001", "Anonymous FTP login allowed"),
    ("IPMI-001", "IPMI cipher zero accepted"),
    ("IPMI-002", "IPMI exposed"),
    ("LDAP-001", "LDAP anonymous search allowed"),
    ("LDAP-002", "LDAP naming contexts readable"),
    ("NFS-001", "NFS exports visible"),
    ("RDP-001", "RDP without NLA"),
    ("RDP-002", "RDP discloses host and domain names"),
    ("VNC-001", "VNC with no authentication"),
    ("X11-001", "Open X11 server"),
    ("RSYNC-001", "rsync modules listed"),
    ("RSYNC-002", "rsync daemon: module list not confirmed"),
    ("SMB-001", "SMB signing weaknesses"),
    ("SMB-001", "SMB signing not required"),
    ("SMB-001", "SMB signing disabled"),
    ("SMB-001", "SMBv1 signing not required"),
    ("SMB-001", "SMBv1 signing disabled"),
    ("SMB-002", "SMBv1 enabled"),
    ("SMB-003", "SMB null session share listing"),
    ("SMB-003", "SMB null session accepted"),
    ("SMB-004", "SMB guest session share listing"),
    ("SMB-004", "SMB guest session accepted"),
    ("SNMP-001", "SNMP community public readable"),
    ("SSH-001", "Weak SSH algorithms offered"),
    *(("SSH-001", title) for title in rules.SSH_TITLES),
    ("TLS-001", "Legacy SSL or TLS protocols offered"),
    ("TLS-001", "Legacy SSL or TLS protocol offered"),  # before the severities
    ("TLS-001", "SSLv2 offered"),
    ("TLS-001", "SSLv3 offered"),
    ("TLS-001", "TLS 1.0 offered"),
    ("TLS-001", "TLS 1.1 offered"),
    ("TLS-002", "Weak TLS cipher suites offered"),
    *(("TLS-002", title) for title in rules.CIPHER_TITLES),
    *(("TLS-002", f"Cipher suites graded {grade} by nmap offered") for grade in "CDEF"),
    ("TLS-003", "Expired TLS certificate"),
    ("TLS-004", "Self-signed TLS certificate"),
    ("TLS-005", "Weak TLS certificate key or signature"),
    ("TLS-005", "TLS certificate key under 2048 bits"),
    ("TLS-005", "TLS certificate signed with MD5"),
    ("TLS-005", "TLS certificate signed with SHA-1"),
    ("VER-001", "OpenSSH 7.2p2: KEV-listed CVE"),
    ("EOL-001", "End-of-life software: Apache HTTP Server 2.2"),
    *(("EXPOSE-001", title) for title in rules.EXPOSE_TITLES),
    ("SCOPE-001", "Address may belong to a CDN or hosting provider"),
]


def test_counts_match_portgoblin():
    assert len(rules.SSH_TITLES) == 11 and len(rules.CIPHER_TITLES) == 8


@pytest.mark.parametrize(("fid", "title"), PORT_TITLES)
def test_every_portgoblin_title_has_a_rule(fid, title):
    from tests.conftest import make_finding

    finding = make_finding(fid, title, "tcp://192.0.2.5:445")
    finding.tool = "portgoblin"
    found = find_rule(finding)
    assert found is not None and found[0].tool == "portgoblin", title


# Captures


def test_smb_signing_is_boxed_and_the_ip_is_boxed_in_the_command(tmp_path):
    plan_, settings = only(tmp_path, "SMB-001", "192.0.2.5")
    runner = FakeRunner({"192.0.2.5": nmap_fixture("smb")})
    outcomes, _ = run(plan_, settings, runner)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert runner.calls == [
        [
            "nmap",
            "-Pn",
            "-sV",
            "--script",
            "smb2-security-mode,smb-security-mode",
            "-p",
            "445",
            "192.0.2.5",
        ]
    ]
    assert outcomes[0].file.parent.name == "192.0.2.5"


def test_ssh_boxes_exactly_the_algorithms_portgoblin_listed(tmp_path):
    plan_, settings = only(tmp_path, "SSH-001", "192.0.2.7")
    executor = engine.Executor(settings, FakeRunner({"192.0.2.7": nmap_fixture("ssh")}))
    capture = plan_.captures[0]
    output = executor._output(capture, nmap_fixture("ssh").splitlines())
    executor.check(capture, [(output[0], output)])
    found = [line.text[s:e] for line in output for s, e in line.boxes]
    assert found == ["diffie-hellman-group1-sha1", "aes128-cbc", "hmac-md5"]


def boxed(tmp_path, fid, host, title, fixture, observed=None):
    """The text boxed for one finding, given a title (and Observed) and nmap output."""
    from evidencegoblin.models import Field

    plan_, settings = only(tmp_path, fid, host)
    capture = plan_.captures[0]
    for finding in capture.findings:
        finding.title = title
        if observed is not None:
            finding.observed = Field([observed], observed)
    capture.values.update(capture.rule.values(capture.findings[0], capture.target))
    executor = engine.Executor(settings, FakeRunner({host: fixture}))
    output = executor._output(capture, fixture.splitlines())
    try:
        executor.check(capture, [(output[0], output)])
    except engine.CaptureFailed as failed:
        return [], str(failed)
    return [line.text[s:e].strip() for line in output for s, e in line.boxes], None


def test_single_ssh_titles_box_only_their_own_category(tmp_path):
    fixture = nmap_fixture("ssh")
    found, _ = boxed(tmp_path, "SSH-002", "192.0.2.12", rules.SSH_TITLES[-1], fixture)
    assert found == ["ssh-rsa"]
    found, _ = boxed(tmp_path, "SSH-002", "192.0.2.12", "SSH SHA-1 key exchange offered", fixture)
    assert found == ["diffie-hellman-group-exchange-sha1"]
    found, _ = boxed(tmp_path, "SSH-002", "192.0.2.12", "SSH 64-bit block ciphers offered", fixture)
    assert found == ["3des-cbc"]  # in the 64-bit category first, as PortGoblin counts it


def test_an_ssh_group_with_no_numbered_lines_boxes_every_category(tmp_path):
    found, _ = boxed(
        tmp_path,
        "SSH-001",
        "192.0.2.7",
        "Weak SSH algorithms offered",
        nmap_fixture("ssh"),
        observed="192.0.2.7:22: diffie-hellman-group1-sha1 (1024-bit group), aes128-cbc",
    )
    assert found == [
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group-exchange-sha1",
        "ssh-rsa",
        "aes128-cbc",
        "3des-cbc",
        "hmac-md5",
    ]


def test_ssh_title_no_longer_offered_fails(tmp_path):
    found, reason = boxed(
        tmp_path, "SSH-002", "192.0.2.12", "SSH none cipher offered", nmap_fixture("ssh")
    )
    assert found == [] and reason == "no longer reported: SSH none cipher offered"


def test_smb_signing_titles_box_their_own_line(tmp_path):
    fixture = nmap_fixture("smb")
    found, _ = boxed(tmp_path, "SMB-001", "192.0.2.5", "SMB signing not required", fixture)
    assert len(found) == 1 and found[0].endswith("Message signing enabled but not required")
    plan_, _ = only(tmp_path, "SMB-002", "192.0.2.9")
    assert plan_.captures[0].values["items"] == [
        rules.SIGNING_TITLES["SMB signing not required"],
        rules.SIGNING_TITLES["SMBv1 signing not required"],
    ]


def test_cipher_group_boxes_the_listed_warnings_and_suites(tmp_path):
    fixture = nmap_fixture("ssl-enum-ciphers")
    plan_, _ = only(tmp_path, "TLS-002", "192.0.2.5")
    assert plan_.captures[0].values["cipher_titles"] == [
        "RC4 cipher suites offered",
        "64-bit block cipher suites offered",
    ]
    found, reason = boxed(
        tmp_path, "TLS-002", "192.0.2.5", "64-bit block cipher suites offered", fixture
    )
    assert reason is None and found
    assert all(re.search(r"3DES|_DES_|IDEA|^\|\s+64-bit block cipher", text) for text in found)
    assert not any("RC4" in text for text in found)


def test_single_certificate_titles_hold_to_their_own_problem(tmp_path):
    plan_, _ = only(tmp_path, "TLS-003", "192.0.2.6")
    assert plan_.captures[0].values["cert_problems"] == ["sha1"]


def test_strong_certificate_fails_the_weak_certificate_finding(tmp_path):
    result = parse_file(SAMPLE)
    target = result.targets[0]
    finding = target.findings[0]
    finding.finding_id, finding.title = "TLS-005", "Weak TLS certificate key or signature"
    finding.url = "tcp://192.0.2.5:443"
    target.findings = [finding]
    result.targets = [target]
    settings = fast_settings(tmp_path)
    outcomes, _ = run(
        plan([result], settings), settings, FakeRunner({"": nmap_fixture("ssl-cert")})
    )
    assert outcomes[0].result == Result.FAILED
    assert "rsa 2048-bit key" in outcomes[0].reason


def test_expiry_is_checked_against_today(tmp_path):
    result = parse_file(SAMPLE)
    target = result.targets[0]
    finding = target.findings[0]
    finding.finding_id, finding.title = "TLS-003", "Expired TLS certificate"
    finding.url = "tcp://192.0.2.5:443"
    target.findings = [finding]
    result.targets = [target]
    settings = fast_settings(tmp_path)
    fresh = nmap_fixture("ssl-cert")
    outcomes, _ = run(plan([result], settings), settings, FakeRunner({"": fresh}))
    assert outcomes[0].result == Result.FAILED and "valid until" in outcomes[0].reason
    expired = fresh.replace("Not valid after:  2026-12-28", "Not valid after:  2020-12-28")
    outcomes, _ = run(plan([result], settings), settings, FakeRunner({"": expired}))
    assert outcomes[0].result == Result.CAPTURED


def test_udp_checks_need_root(tmp_path, monkeypatch):
    monkeypatch.setattr(engine.os, "geteuid", lambda: 1000)
    plan_, _ = only(tmp_path, "SNMP-001", "192.0.2.6")
    assert plan_.captures == []
    assert plan_.outcomes[0].result == Result.FAILED
    assert "sudo" in plan_.outcomes[0].reason


def test_max_hosts_keeps_n_ports_and_names_the_others(tmp_path):
    result = parse_file(SAMPLE)
    settings = fast_settings(tmp_path, max_hosts=2, only=["TLS-001"])
    plan_ = plan([result], settings)
    assert [c.target.host for c in plan_.captures] == ["192.0.2.5", "192.0.2.6"]
    skipped = [o for o in plan_.outcomes if o.result == Result.SKIPPED]
    assert len(skipped) == 5 and skipped[0].reason == (
        "192.0.2.9:443 left out, over --max-hosts 2; see 192.0.2.5:443"
    )


def test_smb_session_repeats_portgoblins_tool(tmp_path, monkeypatch):
    monkeypatch.setattr(rules, "find_tool", lambda tool: tool)
    monkeypatch.setattr(rules, "netexec_safe", lambda name: True)
    plan_, _ = only(tmp_path, "SMB-003", "192.0.2.5")
    assert plan_.captures[0].values["argv"] == [
        "netexec",
        "smb",
        "192.0.2.5",
        "-u",
        "",
        "-p",
        "",
        "--shares",
    ]
    monkeypatch.setattr(rules, "netexec_safe", lambda name: False)
    plan_, _ = only(tmp_path, "SMB-003", "192.0.2.5")
    assert plan_.captures[0].values["argv"] == ["smbclient", "-N", "-L", "//192.0.2.5", "-g"]


def test_netexec_colour_codes_are_stripped_and_shares_boxed(tmp_path, monkeypatch):
    monkeypatch.setattr(rules, "find_tool", lambda tool: tool)
    monkeypatch.setattr(rules, "netexec_safe", lambda name: True)
    plan_, settings = only(tmp_path, "SMB-003", "192.0.2.5")
    text = (
        "\x1b[1;34mSMB\x1b[0m  192.0.2.5  445  FS01  [+] FS01\\: \n"
        "SMB  192.0.2.5  445  FS01  Share   Permissions  Remark\n"
        "SMB  192.0.2.5  445  FS01  public  READ         Public files\n"
    )
    seen = []
    real_render = engine.render

    def keep(title, sections, path, settings):
        seen.extend(line for _, output in sections for line in output)
        return real_render(title, sections, path, settings)

    monkeypatch.setattr(engine, "render", keep)
    executor = engine.Executor(settings, FakeRunner({"192.0.2.5": text}))
    produced = executor.run(plan_.captures[0])
    assert produced.files[0].exists()
    assert seen[0].text.startswith("SMB  192.0.2.5") and "\x1b" not in seen[0].text
    assert [line.text for line in seen if line.boxes][-1].endswith(
        "public  READ         Public files"
    )
