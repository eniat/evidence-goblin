from __future__ import annotations

from evidencegoblin.models import Status
from evidencegoblin.parser import detect_tool, parse_file, parse_text
from tests.conftest import SAMPLE


def sample():
    return parse_file(SAMPLE)


def by_id(target, fid):
    return next(f for f in target.findings if f.finding_id == fid)


def test_sample_parses_without_problems():
    result = sample()
    assert result.tool == "probegoblin"
    assert result.problems == []
    assert [t.host for t in result.targets] == [
        "app.example.com",
        "shop.example.com",
        "gone.example.com",
    ]


def test_pre_flight_panel_is_not_a_target():
    result = sample()
    assert len([t for t in result.targets if t.host == "app.example.com"]) == 1


def test_target_panels():
    app, shop, gone = sample().targets
    assert app.url == "https://app.example.com/"
    assert app.ips == ["192.0.2.10", "192.0.2.11"]
    assert app.cdn == "Cloudflare"
    assert app.pinned_ip is None
    assert shop.pinned_ip == "192.0.2.20"
    assert gone.skipped_reason == "DNS lookup failed"
    assert gone.findings == []


def test_every_status_type():
    statuses = {f.status for t in sample().targets for f in t.findings}
    assert statuses == set(Status) - {Status.ISSUE}


def test_labels_and_worst_first_order():
    assert [s.label for s in Status][:5] == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert Status.MANUAL_CHECK.label == "MANUAL CHECK"
    assert Status.NOT_ASSESSED.label == "NOT ASSESSED"
    app, shop, _ = sample().targets
    assert by_id(shop, "TLS-001").status == Status.CRITICAL
    assert by_id(app, "TEC-003").status == Status.INFO
    assert by_id(app, "JS-001").status == Status.NOT_ASSESSED


def test_output_saved_before_the_severities_still_parses():
    text = SAMPLE.read_text(encoding="utf-8").replace(
        "   LOW   TEC-001  Version", "   ISSUE   TEC-001  Version", 1
    )
    result = parse_text(text)
    assert result.problems == []
    assert by_id(result.targets[0], "TEC-001").status == Status.ISSUE


def test_grouped_observed_keeps_numbered_lines_and_why_is_not_evidence():
    finding = by_id(sample().targets[0], "HDR-002")
    assert finding.title == "Content-Security-Policy weaknesses"
    assert finding.observed.lines[0].startswith("1. HIGH CSP allows scripts from any host")
    assert finding.observed.lines[1].startswith("2. MEDIUM CSP without object-src")
    assert finding.why.endswith("Raised to HIGH because the worst problem is HIGH.")
    assert "Raised" not in finding.observed.text


def test_timing_observed_lines():
    finding = by_id(sample().targets[0], "TEC-003")
    assert finding.observed.text.startswith(
        "Server-Timing (server timing breakdown) on 3 responses, e.g. Server-Timing: app;dur=12.5"
    )
    assert finding.observed.lines[-1] == "Also on: https://app.example.com/login"


def test_modules_and_ids():
    app = sample().targets[0]
    assert by_id(app, "TEC-001").module == "TechnologyGoblin"
    assert by_id(app, "COO-002").module == "CookieGoblin"
    assert [f.finding_id for f in app.findings][:4] == ["TEC-001", "TEC-002", "TEC-003", "HDR-001"]


def test_folded_url_is_rejoined_without_a_space():
    finding = by_id(sample().targets[0], "HDR-001")
    assert finding.url == (
        "https://app.example.com/account/settings/notifications/preferences/very/long/path/"
        "that/keeps/going?tab=email&page=2"
    )


def test_multi_line_observed_keeps_its_lines():
    finding = by_id(sample().targets[0], "HDR-001")
    assert finding.observed.lines == [
        "Header absent, no meta policy",
        "Also on: https://app.example.com/login, https://app.example.com/register",
    ]
    assert finding.observed.text.startswith("Header absent, no meta policy Also on:")


def test_wrapped_title_and_reproduce_entries():
    finding = by_id(sample().targets[0], "CMP-001")
    assert finding.title.endswith("wrap it onto a second line of the head")
    assert finding.reproduce == [
        "curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip, br' 'https://app.example.com/' "
        "| grep -i '^content-encoding:'",
        "curl -s 'https://app.example.com/' | head -c 100",
    ]


def test_manual_steps_and_refs():
    finding = by_id(sample().targets[0], "COO-001")
    assert finding.status == Status.MANUAL_CHECK
    assert finding.manual[0].startswith("Log in through Burp")
    assert finding.manual[0].endswith("the next few responses.")
    assert len(finding.manual) == 3
    assert by_id(sample().targets[0], "CMP-002").refs == ["https://www.breachattack.com/"]


def test_line_numbers_point_at_the_status_line():
    finding = by_id(sample().targets[0], "TEC-001")
    lines = SAMPLE.read_text(encoding="utf-8").splitlines()
    assert "TEC-001" in lines[finding.line - 1]


def test_bad_block_is_reported_and_the_rest_still_parse():
    text = SAMPLE.read_text(encoding="utf-8").replace(
        "   LOW   TEC-001  Version", "   LOW   TEC-0X1  Version", 1
    )
    result = parse_text(text, "broken.txt")
    assert any("finding ID" in p.message for p in result.problems)
    problem = result.problems[0]
    assert "TEC-0X1" in text.splitlines()[problem.line - 1]
    app = result.targets[0]
    assert "TEC-001" not in {f.finding_id for f in app.findings}
    assert "TEC-002" in {f.finding_id for f in app.findings}


def test_block_without_url_is_reported():
    text = SAMPLE.read_text(encoding="utf-8").replace(
        "    URL         https://app.example.com/favicon.ico",
        "    Expected    https://app.example.com/favicon.ico",
    )
    result = parse_text(text)
    assert any("TEC-002: finding has no URL" in p.message for p in result.problems)


def test_tool_detection():
    assert detect_tool("PortGoblin 0.1.0 | Knocking on every door.") == "portgoblin"
    assert detect_tool("ProbeGoblin 0.1.0 | Poking around where it matters") == "probegoblin"
    result = parse_text("PortGoblin 0.1.0 | Knocking on every door.\n")
    assert result.targets == [] and "no PortGoblin findings" in result.problems[0].message
    assert parse_text("hello\n").problems[0].message.startswith("not ProbeGoblin")
