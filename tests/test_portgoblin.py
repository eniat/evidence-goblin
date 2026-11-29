"""PortGoblin: parsing, rule coverage, nmap boxes, checks on the fresh output, and limits."""

from __future__ import annotations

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
        "192.0.2.7",
        "192.0.2.8",
    ]
    assert len(result.targets) == 7


def test_every_listed_host_gets_the_finding():
    hosts = [t.host for t, _ in findings("TLS-001")]
    assert hosts == [f"192.0.2.{n}" for n in range(5, 12)]
    assert {f.url for _, f in findings("TLS-001")} == {
        f"tcp://192.0.2.{n}:443" for n in range(5, 12)
    }


def test_statuses_titles_and_fields():
    (target, smb), *_ = findings("SMB-001")
    assert smb.status == Status.ISSUE and smb.title == "SMB signing not required"
    assert smb.observed.lines == ["192.0.2.5:445: SMBv2+: Message signing enabled but not required"]
    assert smb.fix.startswith("Require SMB signing") and smb.fix.endswith("= mandatory).")
    assert smb.reproduce[1] == "netexec smb 192.0.2.5  (shows signing:False)"
    (_, ver), *_ = findings("VER-001")
    assert ver.status == Status.MANUAL_CHECK
    assert ver.reproduce == ["nmap -Pn -sV -p 22 192.0.2.7", "searchsploit --cve CVE-2016-6210"]
    (_, rdp), *_ = findings("RDP-002")
    assert rdp.status == Status.OBSERVATION and len(rdp.observed.lines) == 3


def test_cut_observed_is_never_borrowed_from_another_host():
    by_host = {t.host: f for t, f in findings("TLS-001")}
    assert by_host["192.0.2.9"].observed.lines == ["192.0.2.9:443: TLSv1.0, TLSv1.1"]
    assert by_host["192.0.2.11"].observed.lines == []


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
    ("SMB-001", "SMB signing not required"),
    ("SMB-002", "SMBv1 enabled"),
    ("SMB-003", "SMB null session share listing"),
    ("SMB-003", "SMB null session accepted"),
    ("SMB-004", "SMB guest session share listing"),
    ("SMB-004", "SMB guest session accepted"),
    ("SNMP-001", "SNMP community public readable"),
    ("SSH-001", "Weak SSH algorithms offered"),
    ("TLS-001", "Legacy SSL or TLS protocol offered"),
    ("TLS-002", "Weak TLS cipher suites offered"),
    ("TLS-003", "Expired TLS certificate"),
    ("TLS-004", "Self-signed TLS certificate"),
    ("TLS-005", "Weak TLS certificate key or signature"),
    ("VER-001", "OpenSSH 7.2p2: KEV-listed CVE"),
    ("EOL-001", "End-of-life software: Apache HTTP Server 2.2"),
]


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


def test_max_hosts_keeps_the_first_n(tmp_path):
    result = parse_file(SAMPLE)
    settings = fast_settings(tmp_path, max_hosts=2, only=["TLS-001"])
    plan_ = plan([result], settings)
    assert [c.target.host for c in plan_.captures] == ["192.0.2.5", "192.0.2.6"]
    skipped = [o for o in plan_.outcomes if o.result == Result.SKIPPED]
    assert len(skipped) == 5 and skipped[0].reason == "over --max-hosts 2"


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
