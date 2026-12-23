"""Commands come from rules only, nothing uses a shell, and scope is enforced."""

from __future__ import annotations

import ast
from pathlib import Path

import evidencegoblin
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import ParseResult, Result
from tests.conftest import (
    URL,
    FakeRunner,
    curl_sections,
    fast_settings,
    http,
    make_finding,
    make_target,
)

PACKAGE = Path(evidencegoblin.__file__).parent
EVIL = "curl -sI 'https://app.example.com/'; rm -rf ~ #"


def parsed(*findings, target=None):
    target = target or make_target()
    target.findings = list(findings)
    return [ParseResult("probegoblin", [target])]


def test_no_shell_anywhere():
    for path in PACKAGE.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "shell":
                raise AssertionError(f"shell= used in {path}")
            if (
                isinstance(node, ast.Attribute)
                and node.attr in ("system", "popen")
                and isinstance(node.value, ast.Name)
                and node.value.id == "os"
            ):
                raise AssertionError(f"os.{node.attr} used in {path}")


def test_command_is_built_from_the_rule_not_reproduce(tmp_path):
    finding = make_finding(
        "TEC-001",
        "Version disclosed in Server header",
        observed="Server: nginx/1.18.0",
        reproduce=[EVIL],
    )
    settings = fast_settings(tmp_path)
    work = plan(parsed(finding), settings)
    runner = FakeRunner({URL: http("200", "server: nginx/1.18.0")})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED
    assert runner.calls == [["curl", "-s", "-o", "/dev/null", "-D", "-", URL]]
    for argv in runner.calls:
        assert not any("rm" in part or ";" in part for part in argv)


def test_off_host_url_is_never_contacted(tmp_path):
    finding = make_finding("HDR-001", "Strict-Transport-Security not set", "https://evil.test/")
    settings = fast_settings(tmp_path)
    work = plan(parsed(finding), settings)
    assert work.captures == []
    assert work.outcomes[0].result == Result.MANUAL
    assert "off-host" in work.outcomes[0].reason


def test_redirect_out_of_scope_is_not_followed(tmp_path):
    finding = make_finding("HDR-001", "Strict-Transport-Security not set")
    settings = fast_settings(tmp_path)
    work = plan(parsed(finding), settings)
    runner = FakeRunner({URL: http("302", "location: https://elsewhere.test/")})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.FAILED
    assert "elsewhere.test" in outcomes[0].reason
    assert [argv[-1] for argv in runner.calls] == [URL]


def test_pinned_target_uses_resolve(tmp_path):
    finding = make_finding("TEC-001", "Version disclosed in Server header")
    target = make_target(pinned_ip="192.0.2.20")
    settings = fast_settings(tmp_path)
    work = plan(parsed(finding, target=target), settings)
    runner = FakeRunner({URL: http("200", "server: nginx/1.18.0")})
    run(work, settings, runner)
    assert runner.calls[0][-3:] == ["--resolve", "app.example.com:443:192.0.2.20", URL]


def test_findings_from_a_cookie_run_need_the_cookie(tmp_path):
    finding = make_finding(
        "TEC-001",
        "Version disclosed in Server header",
        reproduce=["curl -sI -H 'Cookie: <cookie>' 'https://app.example.com/'"],
    )
    work = plan(parsed(finding), fast_settings(tmp_path))
    assert work.outcomes[0].result == Result.FAILED
    assert "--cookie" in work.outcomes[0].reason
    work = plan(parsed(finding), fast_settings(tmp_path, cookie="sid=1"))
    assert len(work.captures) == 1


def test_box_that_matches_nothing_fails_instead_of_saving(tmp_path):
    finding = make_finding("TEC-001", "Version disclosed in Server header")
    settings = fast_settings(tmp_path)
    work = plan(parsed(finding), settings)
    runner = FakeRunner({URL: http("200", "content-type: text/html")})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.FAILED
    assert "not in the response" in outcomes[0].reason
    assert not work.captures[0].path.exists()


def test_supplied_cookie_is_blurred_in_the_command(tmp_path):
    finding = make_finding("TEC-001", "Version disclosed in Server header")
    settings = fast_settings(tmp_path, cookie="sid=secretvalue")
    work = plan(parsed(finding), settings)
    executor = Executor(settings, FakeRunner({URL: http("200", "server: nginx/1.18.0")}))
    sections, _, _ = curl_sections(executor, work.captures[0])
    (command, _), *_ = sections
    assert [command.text[s:e] for s, e in command.blurs] == ["secretvalue"]
