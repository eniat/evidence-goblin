"""The severity scheme: new titles, grouped findings, timing headers, landing page caching,
--issues-only and --max-hosts, with fixture text in the Goblins' new Observed formats."""

from __future__ import annotations

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import ParseResult, Result, Status
from evidencegoblin.parser import parse_text
from evidencegoblin.rules import find_rule
from evidencegoblin.rules import technology as tec
from tests.conftest import (
    URL,
    FakeRunner,
    curl_sections,
    fast_settings,
    http,
    make_finding,
    make_target,
)

TIMING = "Timing headers disclose server processing time"
TIMING_OBSERVED = (
    "Server-Timing (server timing breakdown) on 3 responses, e.g. Server-Timing: app;dur=12.5\n"
    "X-Runtime (application runtime) on 1 response, e.g. X-Runtime: 0.042\n"
    "X-Envoy-Upstream-Service-Time (upstream service time) on 2 responses, e.g. "
    "X-Envoy-Upstream-Service-Time: 7\n"
    "Also on: https://app.example.com/login, https://app.example.com/search"
)


def results_of(outcomes):
    return [(o.result, o.reason) for o in outcomes]


def one(tmp_path, finding, responses, **settings):
    target = make_target()
    target.findings = [finding]
    options = fast_settings(tmp_path, **settings)
    work = plan([ParseResult("probegoblin", [target])], options)
    runner = FakeRunner(responses)
    outcomes, _ = run(work, options, runner)
    return work, outcomes, runner


def boxed_lines(tmp_path, finding, response):
    target = make_target()
    target.findings = [finding]
    options = fast_settings(tmp_path)
    work = plan([ParseResult("probegoblin", [target])], options)
    sections, _, _ = curl_sections(Executor(options, FakeRunner({URL: response})), work.captures[0])
    output = sections[-1][1]
    return [line.text for line in output if line.boxes], [
        line.text[s:e] for line in output for s, e in line.boxes
    ]


# TechnologyGoblin: timing headers


def test_timing_headers_are_read_from_observed_names_only():
    finding = make_finding("TEC-003", TIMING, observed=TIMING_OBSERVED, status=Status.INFO)
    assert tec._timing_headers(finding, make_target())["items"] == [
        "Server-Timing",
        "X-Runtime",
        "X-Envoy-Upstream-Service-Time",
    ]


def test_timing_finding_boxes_every_header_still_returned(tmp_path):
    finding = make_finding("TEC-003", TIMING, observed=TIMING_OBSERVED, status=Status.INFO)
    response = http(
        "200",
        "server-timing: db;dur=3.1, app;dur=9.0",
        "x-runtime: 0.017",
        "x-envoy-upstream-service-time: 11",
        "content-type: text/html",
    )
    lines, _ = boxed_lines(tmp_path, finding, response)
    assert lines == [
        "server-timing: db;dur=3.1, app;dur=9.0",
        "x-runtime: 0.017",
        "x-envoy-upstream-service-time: 11",
    ]
    work, outcomes, runner = one(tmp_path, finding, {URL: response})
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert len(outcomes) == 1 and runner.calls[0][-1] == URL  # one image, the affected URL


def test_timing_finding_passes_with_one_header_left_and_values_changed(tmp_path):
    finding = make_finding("TEC-003", TIMING, observed=TIMING_OBSERVED, status=Status.INFO)
    response = http("200", "x-runtime: 9.999", "content-type: text/html")
    _, outcomes, _ = one(tmp_path, finding, {URL: response})
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason


def test_timing_finding_fails_when_no_header_is_returned(tmp_path):
    finding = make_finding("TEC-003", TIMING, observed=TIMING_OBSERVED, status=Status.INFO)
    response = http("200", "content-type: text/html", "x-request-id: x-runtime")
    _, outcomes, _ = one(tmp_path, finding, {URL: response})
    assert outcomes[0].result == Result.FAILED


def test_timing_finding_without_header_names_is_not_guessed(tmp_path):
    finding = make_finding("TEC-003", TIMING, observed="Seen on 3 responses", status=Status.INFO)
    work, outcomes, runner = one(tmp_path, finding, {})
    assert (
        runner.calls == []
        and work.captures == []
        and results_of(outcomes) == [(Result.FAILED, "no timing header named in Observed")]
    )


def test_timing_finding_in_saved_output(tmp_path):
    text = (
        "ProbeGoblin 0.1.0 | Poking around where it matters\n\n"
        "╭── app.example.com ──╮\n│ Target    https://app.example.com/ │\n╰──╯\n\n"
        "   INFO   TEC-003  Timing headers disclose server processing time\n"
        "    URL         https://app.example.com/\n"
        "    Observed    Server-Timing (server timing breakdown) on 3 responses, e.g. "
        "Server-Timing:\n"
        "                app;dur=12.5\n"
        "                Also on: https://app.example.com/login\n"
        "    Why         Reason.\n"
    )
    result = parse_text(text)
    finding = result.targets[0].findings[0]
    assert finding.status == Status.INFO and finding.title == TIMING
    assert tec._timing_headers(finding, result.targets[0])["items"] == ["Server-Timing"]


def test_old_per_header_timing_title_still_has_a_rule():
    assert find_rule(make_finding("TEC-002", "X-Runtime header discloses server processing time"))


# CacheGoblin: the landing page fallback


LANDING = [
    "Landing page cacheable by shared caches",
    "Landing page cacheable for a long time",
    "Landing page without no-store",
]


@pytest.mark.parametrize("title", LANDING)
def test_landing_page_titles_use_the_sensitive_page_rule(tmp_path, title):
    landing = find_rule(make_finding("CCH-001", title))
    sensitive = find_rule(make_finding("CCH-001", title.replace("Landing", "Sensitive")))
    assert landing is not None and landing[0] is sensitive[0]
    finding = make_finding(
        "CCH-001",
        title,
        observed="Cache-Control: public, max-age=86400 (no sensitive page found, landing page "
        "checked)",
        status=Status.LOW,
    )
    response = http("200", "cache-control: public, max-age=86400", "content-type: text/html")
    lines, _ = boxed_lines(tmp_path, finding, response)
    assert lines == ["cache-control: public, max-age=86400"]


def test_no_cache_control_on_landing_page(tmp_path):
    finding = make_finding(
        "CCH-001",
        "No Cache-Control on landing page",
        observed="No Cache-Control header (no sensitive page found, landing page checked)",
        status=Status.LOW,
    )
    _, outcomes, _ = one(tmp_path, finding, {URL: http("200", "pragma: no-cache")})
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    _, outcomes, _ = one(tmp_path, finding, {URL: http("200", "cache-control: no-store")})
    assert outcomes[0].result == Result.FAILED and "Cache-Control is set now" in outcomes[0].reason


def test_landing_page_ok_and_js_not_assessed_get_no_image(tmp_path):
    ok = make_finding("CCH-001", "Caching of landing page", status=Status.OK)
    skipped = make_finding(
        "JS-001",
        "Some JavaScript files not scanned",
        observed="Not assessed: 2 of 14 files over the size limit",
        status=Status.NOT_ASSESSED,
    )
    target = make_target()
    target.findings = [ok, skipped]
    work = plan([ParseResult("probegoblin", [target])], fast_settings(tmp_path))
    assert work.captures == [] and work.outcomes == []


# Levels and selection


@pytest.mark.parametrize(
    ("status", "wanted"),
    [
        (Status.CRITICAL, True),
        (Status.HIGH, True),
        (Status.MEDIUM, True),
        (Status.LOW, True),
        (Status.INFO, True),
        (Status.ISSUE, True),
        (Status.MANUAL_CHECK, False),
        (Status.OBSERVATION, False),
    ],
)
def test_issues_only_keeps_critical_to_info(tmp_path, status, wanted):
    finding = make_finding("TEC-001", "X-Debug-Token header present", status=status)
    target = make_target()
    target.findings = [finding]
    assert engine.selected(finding, target, fast_settings(tmp_path)) is True
    assert engine.selected(finding, target, fast_settings(tmp_path, issues_only=True)) is wanted


def test_max_hosts_counts_each_title_on_its_own(tmp_path, monkeypatch):
    """IDs are numbered per report, so two titles can share an ID across saves and one title
    can carry different IDs; --max-hosts counts prefix and title."""
    from tests.test_portgoblin import SAMPLE as PORT_SAMPLE

    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)
    monkeypatch.setattr(engine.os, "geteuid", lambda: 0)
    text = PORT_SAMPLE.read_text(encoding="utf-8").replace(
        "   MEDIUM   SMB-002  SMB signing weaknesses",
        "   MEDIUM   SMB-007  SMB signing not required",
    )
    result = parse_text(text)
    settings = fast_settings(tmp_path, max_hosts=2, only=["SMB-001", "SMB-007"])
    work = plan([result], settings)
    # .9 has a signing problem that .6 does not
    assert [c.target.host for c in work.captures] == ["192.0.2.5", "192.0.2.9"]
    skipped = [o for o in work.outcomes if o.result == Result.SKIPPED]
    assert len(skipped) == 1 and skipped[0].finding.finding_id == "SMB-001"
    settings = fast_settings(tmp_path, max_hosts=1, only=["TLS-001", "TLS-002"])
    work = plan([parse_text(PORT_SAMPLE.read_text(encoding="utf-8"))], settings)
    by_title = sorted(f.title for c in work.captures for f in c.shown)
    assert by_title == ["Legacy SSL or TLS protocols offered", "Weak TLS cipher suites offered"]
