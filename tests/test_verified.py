"""ProbeGoblin's second check of JS library versions ("Matched in", "Confirmed:",
"Unconfirmed:" lines, MANUAL CHECK when unconfirmed) and BEAST as one finding with its CBC
cipher lists."""

from __future__ import annotations

import hashlib

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import ParseResult, Result, Status
from evidencegoblin.parser import parse_file
from evidencegoblin.rules import MANUAL, find_rule
from evidencegoblin.rules.javascript import UNCONFIRMED_MISS
from tests.conftest import (
    FIXTURES,
    FakeRunner,
    curl_sections,
    fast_settings,
    load_testssl,
    make_finding,
    make_target,
)

TEXT = FIXTURES / "probegoblin_verified_sample.txt"
JSON = FIXTURES / "probegoblin_verified_sample.json"
JQUERY = "https://app.example.com/static/js/jquery.min.js"
VENDOR = "https://app.example.com/static/js/vendor.bundle.js"
HANDLEBARS = "https://app.example.com/static/js/handlebars.runtime.min.js"
MOMENT = "https://app.example.com/static/js/moment.min.js"
BANNER = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */"
LODASH = "var VERSION = '4.17.15';"
SIGNATURE = (
    'Handlebars.VERSION="4.0.11",Handlebars.COMPILER_REVISION=7,'
    'Handlebars.REVISION_CHANGES={1:"<=1.0.rc.2",2:"==1.0.0-rc.3",3:"==1.0.0-rc.4"}'
)
MOMENT_BODY = "//! moment.js\n//! version : 2.29.1\n!function(e,t){}(this);\n"
CHECKED = ("Matched in ", "Unconfirmed:", "Confirmed:", "Not confirmed:", "CBC ciphers on ")


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)


def findings(path=TEXT):
    result = parse_file(path)
    assert result.problems == []
    return {f.finding_id: f for t in result.targets for f in t.findings}


def only(tmp_path, *fids, **settings):
    result = parse_file(TEXT)
    for target in result.targets:
        target.findings = [f for f in target.findings if f.finding_id in fids]
    options = fast_settings(tmp_path, **settings)
    return plan([result], options), options


def outcome_of(tmp_path, fid, responses, **settings):
    plan_, options = only(tmp_path, fid, **settings)
    runner = FakeRunner(responses)
    outcomes, _ = run(plan_, options, runner)
    (outcome,) = outcomes
    return outcome, runner


def boxed(sections):
    return [line.text[s:e] for _, output in sections for line in output for s, e in line.boxes]


# Parsing


def test_wrapped_matched_lines_are_rejoined_exactly():
    found = findings()
    assert f"Matched in {JQUERY}: {BANNER}" in found["JS-001"].observed.entries
    assert f"Matched in {HANDLEBARS}: {SIGNATURE}" in found["JS-002"].observed.entries
    assert f"Matched in {VENDOR}: {LODASH}" in found["JS-006"].observed.entries
    sha1 = hashlib.sha1(MOMENT_BODY.encode(), usedforsecurity=False).hexdigest()
    assert f"Matched in {MOMENT}: SHA-1 {sha1}" in found["JS-003"].observed.entries


def test_second_check_lines_are_not_advisory_lines():
    entries = findings()["JS-001"].observed.entries
    assert entries[0] == "Detected by version banner"
    assert entries[2].startswith("Confirmed: Version banner found again: /*! jQuery")
    assert [e.split()[0] for e in entries[3:]] == ["CVE-2020-11022", "Passing", "CVE-2019-11358"]
    assert entries == findings(JSON)["JS-001"].observed.entries  # the summary is its own line


def test_text_and_json_give_the_same_checked_lines():
    text, data = findings(TEXT), findings(JSON)
    assert text.keys() == data.keys()
    for fid, finding in text.items():
        mine = [e for e in finding.observed.entries if e.startswith(CHECKED)]
        theirs = [e for e in data[fid].observed.entries if e.startswith(CHECKED)]
        assert mine == theirs, fid
        assert finding.status == data[fid].status


def test_unconfirmed_version_is_manual_check():
    finding = findings()["JS-006"]
    assert finding.status == Status.MANUAL_CHECK
    assert "Not raised at HIGH because" in finding.why


# Planning


def test_each_library_form_gets_its_rule(tmp_path):
    plan_, _ = only(tmp_path, *(f"JS-00{n}" for n in range(1, 8)))
    by_id = {c.findings[0].finding_id: c for c in plan_.captures}
    assert by_id["JS-001"].values["literal"] == BANNER
    assert by_id["JS-001"].values["file"] == JQUERY
    assert by_id["JS-002"].values["literal"] == SIGNATURE
    assert by_id["JS-003"].rule.pipe == "sha1sum"
    assert by_id["JS-006"].values["literal"] == LODASH
    manual = {o.finding.finding_id: o.reason for o in plan_.outcomes}
    assert "runtime" in manual["JS-004"]
    assert "script's URL" in manual["JS-005"]
    assert "JS-007" not in manual and plan_.ignored == 1  # NOT ASSESSED


def test_issues_only_skips_unconfirmed_versions(tmp_path):
    plan_, _ = only(tmp_path, "JS-001", "JS-006", issues_only=True)
    assert [c.findings[0].finding_id for c in plan_.captures] == ["JS-001"]
    assert plan_.outcomes == [] and plan_.ignored == 1


def test_older_saves_still_grep_the_version():
    finding = make_finding(
        "JS-001",
        "jQuery 1.12.4 has known vulnerabilities",
        JQUERY,
        Status.HIGH,
        "Detected by version banner\nCVE-2020-11022  CVSS 6.1  affected >=1.2 <3.5.0  osv",
        [f"curl -s '{JQUERY}' | head -c 400"],
    )
    rule, _ = find_rule(finding)
    assert rule.grep == "<<version>>" and rule.kind != MANUAL


# Running: banner and code signature


def test_confirmed_banner_is_grepped_and_its_line_boxed(tmp_path):
    body = f"{BANNER}\n!function(e,t){{}}(this);\n"
    plan_, options = only(tmp_path, "JS-001")
    capture = plan_.captures[0]
    sections, missing, _ = curl_sections(Executor(options, FakeRunner({JQUERY: body})), capture)
    head, output = sections[0]
    assert missing == {}
    assert head.text.endswith(f"| grep -n -F '{BANNER}'")
    assert [line.text for line in output] == [f"1:{BANNER}"]
    assert output[0].boxes == [(0, len(output[0].text))]


def test_minified_file_boxes_the_match_not_the_whole_line(tmp_path):
    body = "x" * 3000 + SIGNATURE + "y" * 3000 + "\n"
    plan_, options = only(tmp_path, "JS-002")
    capture = plan_.captures[0]
    sections, _, _ = curl_sections(Executor(options, FakeRunner({HANDLEBARS: body})), capture)
    assert boxed(sections) == [SIGNATURE]


def test_banner_gone_fails_without_an_image(tmp_path):
    outcome, _ = outcome_of(tmp_path, "JS-001", {JQUERY: "/*! jQuery v3.7.1 */\n"})
    assert outcome.result == Result.FAILED and "no line contains" in outcome.reason
    assert not (tmp_path / "evidence").exists()


def test_unconfirmed_version_found_is_captured_with_a_note(tmp_path):
    body = f"!function(){{{LODASH}var x=1}}();\n"
    outcome, runner = outcome_of(tmp_path, "JS-006", {VENDOR: body})
    assert outcome.result == Result.CAPTURED
    assert outcome.reason == (
        "found on the evidence run although ProbeGoblin could not confirm it; report at HIGH"
    )
    assert outcome.file.exists()
    assert runner.calls == [["curl", "-s", VENDOR]]


def test_unconfirmed_version_not_found_saves_no_image(tmp_path):
    outcome, _ = outcome_of(tmp_path, "JS-006", {VENDOR: "var VERSION = '4.17.21';\n"})
    assert outcome.result == Result.FAILED and outcome.reason == UNCONFIRMED_MISS
    assert not (tmp_path / "evidence").exists()


# Running: file hash


def test_file_hash_shows_sha1sum_and_boxes_the_digest(tmp_path):
    plan_, options = only(tmp_path, "JS-003")
    capture = plan_.captures[0]
    produced = Executor(options, FakeRunner({MOMENT: MOMENT_BODY})).run(capture)
    assert produced.missing == {} and produced.files[0].exists()
    sections, _, _ = curl_sections(Executor(options, FakeRunner({MOMENT: MOMENT_BODY})), capture)
    head, output = sections[0]
    assert head.text.endswith("| sha1sum")
    digest = capture.values["sha1"]
    assert output[0].text == f"{digest}  -" and boxed(sections) == [digest]


def test_file_hash_that_differs_fails(tmp_path):
    outcome, _ = outcome_of(tmp_path, "JS-003", {MOMENT: MOMENT_BODY + "// patched\n"})
    assert outcome.result == Result.FAILED
    assert outcome.reason.startswith("SHA-1 is now ") and "ProbeGoblin saw" in outcome.reason
    assert not (tmp_path / "evidence").exists()


# BEAST as one finding


def test_beast_boxes_each_listed_cipher_in_its_own_protocol(tmp_path):
    plan_, options = only(tmp_path, "TLS-001")
    capture = plan_.captures[0]
    assert capture.values["ciphers"]["TLS1"][:2] == ["ECDHE-RSA-AES128-SHA", "AES128-SHA"]
    executor = Executor(options, FakeRunner({}))
    output = executor._output(capture, load_testssl("A").splitlines())
    missing, _ = executor.check(capture, [(output[0], output)])
    assert missing == {}
    texts = [line.text for line in output]
    tls1 = next(i for i, text in enumerate(texts) if "TLS1:" in text)
    ssl3_rows, tls1_rows = output[:tls1], output[tls1:]

    def words(rows):
        return [line.text[s:e] for line in rows for s, e in line.boxes]

    assert "AES128-SHA" not in words(ssl3_rows)
    assert {"AES128-SHA", "CAMELLIA128-SHA", "EDH-RSA-DES-CBC3-SHA"} <= set(words(tls1_rows))
    assert {"DES-CBC3-SHA", "EXP-RC2-CBC-MD5", "AES256-SHA"} <= set(words(ssl3_rows))
    assert "DES-CBC3-SHA" not in words(tls1_rows)
    verdict = next(line for line in output if "VULNERABLE" in line.text)
    assert verdict.boxes == [(0, len(verdict.text))]


def test_beast_cbc_titles_share_the_beast_image(tmp_path):
    target = make_target()
    target.findings = [
        make_finding("TLS-001", "Vulnerabilities: BEAST", line=1),
        make_finding("TLS-002", "Vulnerabilities: BEAST CBC ciphers (TLS1)", line=2),
    ]
    plan_ = plan([ParseResult("probegoblin", [target])], fast_settings(tmp_path))
    assert [c.id_label for c in plan_.captures] == ["TLS-001-002"]
