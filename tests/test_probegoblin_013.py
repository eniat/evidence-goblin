"""ProbeGoblin 0.1.3's formats: the findings added in 0.1.0, secrets grouped per kind and place
(0.1.2), and JavaScript libraries as one finding with one image per library (0.1.3)."""

from __future__ import annotations

import hashlib
import json

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import Result, Status
from evidencegoblin.parser import parse_file, parse_text
from evidencegoblin.rules import find_rule
from evidencegoblin.rules.javascript import UNCONFIRMED_MISS, _libraries
from tests.conftest import (
    FIXTURES,
    URL,
    FakeRunner,
    curl_sections,
    fast_settings,
    http,
    make_finding,
)

TEXT = FIXTURES / "probegoblin_013_sample.txt"
JSON = FIXTURES / "probegoblin_013_sample.json"
APP = "https://app.example.com/"
JQUERY = APP + "static/js/jquery.min.js"
MOMENT = APP + "static/js/moment.min.js"
HANDLEBARS = APP + "static/js/handlebars.min.js"
BANNER = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */"
MOMENT_BODY = "//! moment.js\n//! version : 2.29.1\n!function(e,t){}(this);\n"
LONG_PAGE = APP + "account/settings/notifications/preferences?tab=email&view=full&sort=newest"
TOKEN = "8F3A" + "b" * 28
PHP = "q1w2" + "c" * 22
JWT = "eyJh" + "x" * 160
REFRESH = "eyJh" + "y" * 167


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)


def read(path=TEXT):
    result = parse_file(path)
    assert result.problems == []
    return result


def only(tmp_path, fid, path=TEXT):
    result = read(path)
    for target in result.targets:
        target.findings = [f for f in target.findings if f.finding_id == fid]
    settings = fast_settings(tmp_path)
    return plan([result], settings), settings


def outcomes(tmp_path, fid, responses):
    planned, settings = only(tmp_path, fid)
    done, _ = run(planned, settings, FakeRunner(responses))
    return done


def boxed(sections):
    return [line.text[s:e] for _, output in sections for line in output for s, e in line.boxes]


def blurred(sections):
    return [line.text[s:e] for _, output in sections for line in output for s, e in line.blurs]


def summary(result):
    """Each capture and outcome the plan makes, for comparing the text and the JSON."""
    planned = plan([result], fast_settings(FIXTURES))
    captures = sorted(
        (c.path.name, c.rule.describe, repr(sorted(c.values.get("items", []))))
        for c in planned.captures
    )
    return captures, sorted((o.finding.finding_id, o.result, o.reason) for o in planned.outcomes)


# Reading


def test_text_and_json_plan_the_same_images():
    assert summary(read(TEXT)) == summary(read(JSON))


def test_json_markdown_field_and_cve_table_are_ignored():
    document = json.loads(JSON.read_text())
    js = next(m for m in document["targets"][0]["modules"] if m["module"] == "JSGoblin")
    assert js["tables"][0]["title"] == "JavaScript library CVEs"
    assert js["findings"][0]["markdown"].startswith("| Library |")
    finding = next(f for t in read(JSON).targets for f in t.findings if f.finding_id == "JS-001")
    assert finding.title == "Outdated JavaScript libraries"


def test_wrapped_library_lines_read_back_from_the_text():
    finding = next(f for t in read(TEXT).targets for f in t.findings if f.finding_id == "JS-001")
    assert [(lib.name, lib.unsure) for lib in _libraries(finding)] == [
        ("jQuery 1.12.4", False),
        ("Lodash 4.17.15", False),
        ("Moment.js 2.29.1", False),
        ("AngularJS 1.8.2", False),
        ("Handlebars 4.7.7", False),
        ("Bootstrap 4.6.0", True),
    ]


def test_header_grade_gets_no_image(tmp_path):
    planned, _ = only(tmp_path, "GRD-001")
    (outcome,) = planned.outcomes
    assert planned.captures == [] and outcome.result == Result.SKIPPED


# Password fields


def test_listed_password_inputs_are_grepped_and_boxed(tmp_path):
    page = (
        "<form>\n"
        '<input type="email" name="email">\n'
        '<input type="password" name="password">\n'
        '<input type="password" id="confirm" autocomplete="on">\n'
        "<p>Forgot your password?</p>\n"
        "</form>\n"
    )
    planned, settings = only(tmp_path, "COO-002")
    sections, _, _ = curl_sections(
        Executor(settings, FakeRunner({APP + "login": page})), planned.captures[0]
    )
    head, output = sections[0]
    assert head.text.endswith("| grep -n -i -F password")
    assert boxed(sections) == [
        '<input type="password" name="password">',
        '<input type="password" id="confirm" autocomplete="on">',
    ]
    assert len(output) == 3  # the label line is shown but not boxed


def test_password_form_built_by_script_fails(tmp_path):
    (outcome,) = outcomes(tmp_path, "COO-002", {APP + "login": "<div id=app></div>\n"})
    assert outcome.result == Result.FAILED and "built by script" in outcome.reason


# Session tokens in URLs


def token_pages():
    return {
        APP: http("200", "content-type: text/html")
        + f'<a href="/catalog;jsessionid={TOKEN}">x</a>',
        LONG_PAGE: http("302", f"location: /login;jsessionid={TOKEN}"),
        APP + "checkout": http("200") + f'<form action="/pay?PHPSESSID={PHP}">',
    }


def test_token_names_are_boxed_and_values_blurred(tmp_path):
    planned, settings = only(tmp_path, "COO-001")
    (capture,) = planned.captures
    assert capture.values["pages"] == [APP, LONG_PAGE, APP + "checkout"]
    sections, _, _ = curl_sections(Executor(settings, FakeRunner(token_pages())), capture)
    assert len(sections) == 3
    assert boxed(sections) == ["jsessionid", "jsessionid", "PHPSESSID"]
    assert blurred(sections) == [TOKEN, TOKEN, PHP]


def test_tokens_seen_only_by_the_browser_are_manual(tmp_path):
    finding = make_finding(
        "COO-001",
        "Session token in URL",
        observed=f"sid=Zx9Y...(24 chars) in request made by the browser on {URL}",
    )
    target = read().targets[0]
    target.findings = [finding]
    planned = plan([read().__class__("probegoblin", [target])], fast_settings(tmp_path))
    (outcome,) = planned.outcomes
    assert outcome.result == Result.MANUAL and "browser" in outcome.reason


def test_tokens_gone_fail(tmp_path):
    pages = {page: http("200") + "<a href='/catalog'>x</a>" for page in token_pages()}
    (outcome,) = outcomes(tmp_path, "COO-001", pages)
    assert outcome.result == Result.FAILED and "none of the listed tokens" in outcome.reason


# Basic and Digest over plain HTTP


def challenge(scheme):
    return http("401", f'www-authenticate: {scheme} realm="admin"')


def test_basic_auth_shows_the_first_three_urls(tmp_path):
    urls = ["http://app.example.com/admin/", "http://app.example.com/reports/"]
    urls.append("http://app.example.com/backup/")
    (outcome,) = outcomes(tmp_path, "RED-001", {u: challenge("Basic") for u in urls})
    assert outcome.result == Result.CAPTURED, outcome.reason


def test_basic_auth_fails_when_a_url_no_longer_asks(tmp_path):
    responses = {
        "http://app.example.com/admin/": challenge("Basic"),
        "http://app.example.com/reports/": challenge("Basic"),
        "http://app.example.com/backup/": http("200"),
    }
    (outcome,) = outcomes(tmp_path, "RED-001", responses)
    assert outcome.result == Result.FAILED and "only 2 of 3" in outcome.reason


def test_digest_auth_boxes_its_challenge(tmp_path):
    response = challenge("Digest")
    (outcome,) = outcomes(tmp_path, "RED-002", {"http://app.example.com/dav/": response})
    assert outcome.result == Result.CAPTURED, outcome.reason


# Site isolation against Spectre


def test_wrong_value_boxed_and_missing_headers_captioned(tmp_path):
    response = http("200", "content-type: text/html", "cross-origin-embedder-policy: unsafe-none")
    planned, settings = only(tmp_path, "HDR-001")
    sections, _, _ = curl_sections(
        Executor(settings, FakeRunner({APP: response})), planned.captures[0]
    )
    output = sections[-1][1]
    assert boxed(sections) == ["cross-origin-embedder-policy: unsafe-none"]
    captions = [line.text for line in output if line.kind == "caption"]
    assert captions == [
        "# Cross-Origin-Opener-Policy: not set",
        "# Cross-Origin-Resource-Policy: not set",
    ]


@pytest.mark.parametrize(
    ("headers", "reason"),
    [
        (
            (
                "cross-origin-embedder-policy: unsafe-none",
                "cross-origin-opener-policy: same-origin",
            ),
            "Cross-Origin-Opener-Policy is set now",
        ),
        (
            ("cross-origin-embedder-policy: require-corp",),
            "Cross-Origin-Embedder-Policy no longer has the value",
        ),
    ],
)
def test_isolation_fixed_since_fails(tmp_path, headers, reason):
    (outcome,) = outcomes(tmp_path, "HDR-001", {APP: http("200", *headers)})
    assert outcome.result == Result.FAILED and reason in outcome.reason


# Grouped secrets


def test_grouped_header_secret_gives_one_image_with_a_section_per_url(tmp_path):
    planned, _ = only(tmp_path, "LEK-001")
    (capture,) = planned.captures
    assert capture.path.name == "LEK-001_jwt-in-headers.png"
    assert [unit.part for unit in capture.units[:2]] == ["/api/session", "/api/profile"]
    assert len(capture.runs) == 3
    (skipped,) = planned.outcomes
    assert skipped.result == Result.SKIPPED and "7 more URLs not captured" in skipped.reason


def test_grouped_header_values_are_boxed_and_blurred_in_their_headers(tmp_path):
    planned, settings = only(tmp_path, "LEK-001")
    response = http("200", f"x-auth-token: {JWT}", f"x-refresh-token: {REFRESH}")
    sections, _, _ = curl_sections(
        Executor(settings, FakeRunner({APP + "api/session": response})), planned.captures[0]
    )
    assert boxed(sections) == [JWT, REFRESH]
    assert blurred(sections) == [JWT, REFRESH]


def test_grouped_body_secret_greps_its_prefix_per_file(tmp_path):
    key, other = "AKIA" + "A" * 16, "AKIA" + "B" * 16
    body = f"var a = 1;\nvar k = '{key}';\nvar b = 2;\nvar j = '{other}';\n"
    planned, settings = only(tmp_path, "LEK-002")
    app_js, vendor_js = planned.captures[0].units
    assert vendor_js.values["grep"] == "ASIA"
    runner = FakeRunner({APP + "static/js/app.js": body})
    sections, _, _ = curl_sections(Executor(settings, runner), app_js)
    assert sections[0][0].text.endswith("| grep -n -F AKIA")
    assert boxed(sections) == [key, other] and blurred(sections) == [key, other]


def test_outcomes_name_the_url_part(tmp_path):
    response = http("200", f"x-auth-token: {JWT}", f"x-refresh-token: {REFRESH}")
    done = outcomes(tmp_path, "LEK-001", {APP + "api/session": response})
    reasons = {o.reason.split(":", 1)[0]: o.result for o in done}
    assert set(reasons) >= {"/api/session", "/api/profile"}  # what shows, then what does not
    assert reasons["/api/session"] == Result.CAPTURED
    assert reasons["/api/profile"] == Result.FAILED  # nothing served for it here
    assert reasons["other URLs"] == Result.SKIPPED


# Outdated JavaScript libraries


def library_files():
    return {
        JQUERY: f"{BANNER}\n!function(e,t){{}}(this);\n",
        MOMENT: MOMENT_BODY,
        HANDLEBARS: 'x=1;Handlebars.VERSION="4.7.7";y=2;\n',
    }


def test_one_image_for_the_libraries_and_manual_for_the_rest(tmp_path):
    done = outcomes(tmp_path, "JS-001", library_files())
    results = {o.reason.split(":", 1)[0]: (o.result, o.file) for o in done}
    (captured,) = [o for o in done if o.result == Result.CAPTURED]
    assert captured.reason == "jQuery 1.12.4, Moment.js 2.29.1, Handlebars 4.7.7"
    assert captured.file.name == "JS-001_outdated-javascript-libraries.png"
    assert results["Lodash 4.17.15"][0] == Result.MANUAL  # third-party file, off-host
    assert results["AngularJS 1.8.2"][0] == Result.MANUAL  # runtime only
    assert results["Bootstrap 4.6.0"][0] == Result.MANUAL  # version from the URL path only


def test_library_literal_comes_from_its_grep_command(tmp_path):
    planned, settings = only(tmp_path, "JS-001")
    jquery = next(c for c in planned.captures[0].units if c.part == "jQuery 1.12.4")
    assert jquery.values["literal"] == BANNER and jquery.values["file"] == JQUERY
    sections, _, _ = curl_sections(Executor(settings, FakeRunner(library_files())), jquery)
    assert sections[0][0].text.endswith(f"| grep -n -F '{BANNER}'")
    assert boxed(sections) == [f"1:{BANNER}"]


def test_a_changed_library_fails_only_its_own_part(tmp_path):
    files = {**library_files(), MOMENT: MOMENT_BODY + "// patched\n"}
    done = outcomes(tmp_path, "JS-001", files)
    moment = next(o for o in done if o.reason.startswith("Moment.js"))
    assert moment.result == Result.FAILED and "SHA-1 is now" in moment.reason
    (captured,) = [o for o in done if o.result == Result.CAPTURED]
    assert captured.reason == "jQuery 1.12.4, Handlebars 4.7.7"


def library_finding(observed, reproduce):
    return make_finding(
        "JS-001", "Outdated JavaScript libraries", URL, Status.HIGH, observed, reproduce
    )


def test_unconfirmed_library_found_says_so_and_missing_saves_nothing(tmp_path):
    finding = library_finding(
        "jQuery 1.12.4 in /static/js/jquery.min.js (latest 3.7.1, version unconfirmed)",
        [f"curl -s '{JQUERY}' | grep -oF '{BANNER}'"],
    )
    target = read().targets[0]
    target.findings = [finding]
    settings = fast_settings(tmp_path)
    parsed = [read().__class__("probegoblin", [target])]
    (found,) = run(plan(parsed, settings), settings, FakeRunner(library_files()))[0]
    assert found.result == Result.CAPTURED and "could not confirm it" in found.reason
    (missed,) = run(plan(parsed, settings), settings, FakeRunner({JQUERY: "x\n"}))[0]
    assert missed.result == Result.FAILED and missed.reason.endswith(UNCONFIRMED_MISS)


def test_parts_fall_back_to_file_names_when_library_lines_cannot_be_read(tmp_path):
    finding = library_finding(
        "some text that is not a library line",
        [f"curl -s '{JQUERY}' | grep -oF '{BANNER}'", f"curl -s '{MOMENT}' | sha1sum"],
    )
    target = read().targets[0]
    target.findings = [finding]
    planned = plan([read().__class__("probegoblin", [target])], fast_settings(tmp_path))
    assert [c.part for c in planned.captures] == ["jquery.min.js"]
    (manual,) = planned.outcomes  # sha1sum with no expected digest cannot be checked
    assert manual.reason.startswith("moment.min.js:")


def test_double_quoted_literal_is_read_as_the_shell_reads_it():
    literal = "var VERSION = '4.17.15';"
    finding = library_finding(
        "Lodash 4.17.15 in /static/js/lodash.min.js (latest 4.17.21)",
        [f"curl -s '{APP}static/js/lodash.min.js' | grep -oF \"{literal}\""],
    )
    rule, _ = find_rule(finding)
    values = rule.values(finding, None)
    assert values["parts"][0]["values"]["literal"] == literal


def test_per_library_titles_still_use_the_second_check_rules():
    finding = make_finding(
        "JS-002", "Lodash 4.17.15 has known vulnerabilities", status=Status.MANUAL_CHECK
    )
    finding.observed.entries = [f"Matched in {APP}static/js/vendor.js: var VERSION = '4.17.15';"]
    rule, _ = find_rule(finding)
    assert rule.grep == "<<literal>>" and rule.values.__name__ != "_library_parts"


def test_new_json_fields_do_not_break_reading():
    document = json.loads(JSON.read_text())
    document["targets"][0]["modules"][0]["findings"][0]["something_new"] = {"a": 1}
    result = parse_text(json.dumps(document))
    assert result.problems == [] and result.targets


def test_preflight_counts_each_finding_once(tmp_path):
    planned, settings = only(tmp_path, "JS-001")
    (capture,) = planned.captures
    assert len(capture.runs) == 3 and len(capture.all_findings) == 1
    assert hashlib.sha1(MOMENT_BODY.encode(), usedforsecurity=False).hexdigest() in str(
        [c.values.get("sha1") for c in capture.units]
    )
