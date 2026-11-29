"""TLS rules: title to testssl flag, grouping, CBC boxes, and per-IP comparison."""

from __future__ import annotations

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import ParseResult, Result, Status
from evidencegoblin.render import layout
from evidencegoblin.rules import MANUAL, find_rule
from evidencegoblin.rules.tls import check_for
from evidencegoblin.rules.tls import testssl_id as id_for_title
from tests.conftest import FakeRunner, fast_settings, load_testssl, make_finding, make_target


@pytest.fixture(autouse=True)
def testssl_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)


def work(tmp_path, *titles, ips=("192.0.2.10",), **settings):
    target = make_target(ips=list(ips))
    target.findings = [
        make_finding(f"TLS-{n:03d}", title, line=n) for n, title in enumerate(titles, start=1)
    ]
    options = fast_settings(tmp_path, **settings)
    return plan([ParseResult("probegoblin", [target])], options), options


def boxed(sections):
    return [line.text[s:e] for _, output in sections for line in output for s, e in line.boxes]


@pytest.mark.parametrize(
    ("title", "flag"),
    [
        ("TLS 1.0 offered", ("-p",)),
        ("SSLv3 offered", ("-p",)),
        ("Certificate chain not trusted", ("-S",)),
        ("No certificate revocation information", ("-S",)),
        ("Client-initiated renegotiation", ("-R",)),
        ("Vulnerabilities: LUCKY13", ("-L",)),
        ("Vulnerabilities: BEAST_CBC_TLS1", ("-A",)),
        ("Vulnerabilities: ROBOT", ("--BB",)),
        ("Vulnerabilities: LOGJAM-common_primes", ("-J",)),
        ("Vulnerabilities: GREASE", ("-g",)),
        ("Ciphers: cipherlist_3DES_IDEA", ("-s",)),
        ("Forward secrecy: FS_ECDHE_curves", ("-f",)),
        ("Certificate: intermediate_cert_notAfter <#1>", ("-S",)),
    ],
)
def test_title_maps_to_one_testssl_flag(title, flag):
    item = id_for_title(title)
    assert item is not None and check_for(item)[0] == flag


def test_unknown_testssl_id_is_manual(tmp_path):
    plan_, _ = work(tmp_path, "Vulnerabilities: something_new")
    assert plan_.captures == []
    assert plan_.outcomes[0].result == Result.MANUAL


def test_findings_sharing_a_flag_share_one_run(tmp_path):
    plan_, _ = work(
        tmp_path,
        "TLS 1.0 offered",
        "TLS 1.1 offered",
        "Weaker cipher offered: ECDHE-RSA-AES128-SHA",
        "Weaker cipher offered: RC4-SHA",
        "Vulnerabilities: BEAST",
        "Vulnerabilities: BEAST_CBC_TLS1",
        "Vulnerabilities: LUCKY13",
    )
    labels = sorted(c.id_label for c in plan_.captures)
    assert labels == ["TLS-001-002", "TLS-003-004", "TLS-005-006", "TLS-007"]
    names = sorted(c.path.name for c in plan_.captures)
    assert "TLS-003-004_weak-cipher-suites.png" in names
    assert "TLS-001-002_old-protocols-offered.png" in names


def test_protocol_lines_are_boxed(tmp_path):
    plan_, settings = work(tmp_path, "TLS 1.0 offered", "TLS 1.1 offered")
    runner = FakeRunner({"192.0.2.10": load_testssl("p")})
    produced = Executor(settings, runner).run(plan_.captures[0])
    assert produced.missing == {}
    assert runner.calls == [
        [
            "testssl",
            "--color",
            "0",
            "--warnings",
            "batch",
            "--quiet",
            "-p",
            "--ip",
            "192.0.2.10",
            "https://app.example.com/",
        ]
    ]
    assert produced.files[0].exists()


def test_cbc_part_is_boxed_and_other_weak_ciphers_get_the_row(tmp_path):
    plan_, settings = work(
        tmp_path,
        "Weaker cipher offered: ECDHE-RSA-AES128-SHA",
        "Weaker cipher offered: RC4-SHA",
    )
    executor = Executor(settings, FakeRunner({"192.0.2.10": load_testssl("E")}))
    capture = plan_.captures[0]
    output = executor._output(capture, load_testssl("E").splitlines())
    sections = [(output[0], output)]
    missing, _ = executor.check(capture, sections)
    assert missing == {}
    cbc_rows = [line for line in output if any(line.text[s:e] == "CBC" for s, e in line.boxes)]
    assert cbc_rows and all(" ECDHE-RSA-AES128-SHA " in line.text for line in cbc_rows)
    rows = [line for line in output if line.boxes and " RC4-SHA " in line.text]
    assert rows and all(line.boxes == [(0, len(line.text))] for line in rows)
    assert boxed(sections).count("CBC") == len(cbc_rows)


def test_trimmed_cipher_list_keeps_the_column_header(tmp_path):
    plan_, settings = work(tmp_path, "Weaker cipher offered: RC4-SHA")
    executor = Executor(settings, FakeRunner({}))
    capture = plan_.captures[0]
    output = executor._output(capture, load_testssl("E").splitlines())
    executor.check(capture, [(output[0], output)])
    rows = layout([(output[0], output[1:])], settings)
    texts = [row.text for row in rows]
    assert any(text.startswith("Hexcode") for text in texts)
    assert any(text.strip() == "SSLv3" for text in texts)
    assert len(texts) < len(load_testssl("E").splitlines())


def test_same_output_on_every_ip_gives_one_image(tmp_path):
    plan_, settings = work(tmp_path, "TLS 1.0 offered", ips=("192.0.2.10", "192.0.2.11"))
    text = load_testssl("p")
    runner = FakeRunner({"192.0.2.10": text, "192.0.2.11": text.replace("2.10", "2.11")})
    outcomes, _ = run(plan_, settings, runner)
    assert len(runner.calls) == 2
    (outcome,) = outcomes
    assert outcome.result == Result.CAPTURED
    assert outcome.reason == "same on all 2 IPs"
    assert outcome.extra_files == []


def test_different_output_per_ip_gives_one_image_each(tmp_path):
    plan_, settings = work(
        tmp_path, "TLS 1.0 offered", "SSLv3 offered", ips=("192.0.2.10", "192.0.2.11")
    )
    text = load_testssl("p")
    other = text.replace(" SSLv3      offered (NOT ok)", " SSLv3      not offered (OK)")
    runner = FakeRunner({"192.0.2.10": text, "192.0.2.11": other})
    outcomes, _ = run(plan_, settings, runner)
    assert {o.result for o in outcomes} == {Result.CAPTURED}
    first = outcomes[0]
    assert first.reason.startswith("differs per IP")
    names = sorted(p.name for p in [first.file, *first.extra_files])
    assert names == [
        "TLS-001-002_old-protocols-offered_192.0.2.10.png",
        "TLS-001-002_old-protocols-offered_192.0.2.11.png",
    ]


def test_finding_not_in_the_output_fails_on_its_own(tmp_path):
    plan_, settings = work(tmp_path, "TLS 1.0 offered", "SSLv3 offered")
    text = load_testssl("p").replace(" SSLv3      offered (NOT ok)", " SSLv3      not offered")
    outcomes, _ = run(plan_, settings, FakeRunner({"192.0.2.10": text}))
    by_title = {o.finding.title: o for o in outcomes}
    assert by_title["TLS 1.0 offered"].result == Result.CAPTURED
    assert by_title["SSLv3 offered"].result == Result.FAILED
    assert "SSLv3" in by_title["SSLv3 offered"].reason


def test_testssl_error_code_fails_the_capture(tmp_path):
    plan_, settings = work(tmp_path, "Vulnerabilities: LUCKY13")
    runner = FakeRunner({"192.0.2.10": ""}, returncode=246)
    outcomes, _ = run(plan_, settings, runner)
    assert outcomes[0].result == Result.FAILED
    assert "could not connect" in outcomes[0].reason


def test_pinned_target_runs_only_against_the_pinned_ip(tmp_path):
    target = make_target(ips=["192.0.2.10", "192.0.2.11"], pinned_ip="192.0.2.20")
    target.findings = [make_finding("TLS-001", "Vulnerabilities: LUCKY13")]
    settings = fast_settings(tmp_path)
    plan_ = plan([ParseResult("probegoblin", [target])], settings)
    runner = FakeRunner({"192.0.2.20": load_testssl("L")})
    outcomes, _ = run(plan_, settings, runner)
    assert outcomes[0].result == Result.CAPTURED
    assert [c[c.index("--ip") + 1] for c in runner.calls] == ["192.0.2.20"]


def test_certificate_and_renegotiation_lines(tmp_path):
    plan_, settings = work(
        tmp_path,
        "Certificate chain not trusted",
        "No certificate revocation information",
        "Client-initiated renegotiation",
    )
    runner = FakeRunner({"192.0.2.10": load_testssl("S") + load_testssl("R")})
    outcomes, _ = run(plan_, settings, runner)
    assert all(o.result == Result.CAPTURED for o in outcomes), [o.reason for o in outcomes]


def test_manual_kind_is_not_used_for_known_ids():
    rule, _ = find_rule(make_finding("TLS-001", "TLS 1.1 offered", status=Status.OBSERVATION))
    assert rule.kind != MANUAL


def test_result_that_says_not_vulnerable_fails_the_finding(tmp_path):
    plan_, settings = work(tmp_path, "Vulnerabilities: LUCKY13")
    text = load_testssl("L").replace(
        "potentially VULNERABLE, uses obsolete cipher block chaining ciphers with TLS, see "
        "server prefs.",
        "not vulnerable (OK)",
    )
    outcomes, _ = run(plan_, settings, FakeRunner({"192.0.2.10": text}))
    assert outcomes[0].result == Result.FAILED
    assert "192.0.2.10: no longer reported: LUCKY13" in outcomes[0].reason
    assert not plan_.captures[0].path.exists()
