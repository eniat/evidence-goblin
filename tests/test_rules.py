"""Rule matching for the Phase 1 modules, grep -F behaviour and a live local capture."""

from __future__ import annotations

import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evidencegoblin.capture import grep_fixed
from evidencegoblin.engine import Executor, plan, run
from evidencegoblin.models import ParseResult, Result
from evidencegoblin.rules import MANUAL, SKIP, TERMINAL, all_rules, find_rule
from tests.conftest import (
    URL,
    FakeRunner,
    curl_sections,
    fast_settings,
    http,
    make_finding,
    make_target,
)

TITLES = [
    ("HDR", "Content-Security-Policy not enforced", TERMINAL),
    ("HDR", "CSP allows inline scripts", TERMINAL),
    ("HDR", "CSP has no base-uri", TERMINAL),
    ("HDR", "CSP directives ignored in meta policy", TERMINAL),
    ("HDR", "HSTS max-age is 0", TERMINAL),
    ("HDR", "Referrer-Policy unsafe-url", TERMINAL),
    ("HDR", "Cross-origin and permissions headers", TERMINAL),
    ("COO", "Cookies issued after login not assessed", MANUAL),
    ("COO", "Session cookie JSESSIONID without HttpOnly", TERMINAL),
    ("COO", "Cookie __Host-id breaks its prefix rules", TERMINAL),
    ("COO", "Cookie sid sent on cross-site requests (SameSite=None)", TERMINAL),
    ("CMP", "HTTP compression enabled (br)", TERMINAL),
    ("CMP", "BREACH conditions may be present", TERMINAL),
    ("RED", "HTTP to HTTPS redirect is not permanent", TERMINAL),
    ("RED", "Form submits over plain HTTP", TERMINAL),
    ("RED", "Redirect-style parameter 'next'", MANUAL),
    ("RED", "Target scanned over plain HTTP", SKIP),
    ("TEC", "X-Debug-Token header present", TERMINAL),
    ("TEC", "Version disclosed in X-Powered-By header", TERMINAL),
    ("TEC", "Server header names the server software", TERMINAL),
    ("TEC", "Apache httpd 2.4.49: 7 CVEs by version (unconfirmed)", TERMINAL),
    ("TEC", "Favicon matches the default Jenkins favicon", TERMINAL),
]


def test_every_rule_pattern_compiles():
    for rule in all_rules():
        re.compile(rule.title)
        for box in rule.boxes:
            re.compile(re.sub(r"<<\w+>>", "x", box.pattern))


@pytest.mark.parametrize(("prefix", "title", "kind"), TITLES)
def test_titles_match_the_expected_rule(prefix, title, kind):
    found = find_rule(make_finding(f"{prefix}-001", title))
    assert found is not None, title
    assert found[0].kind == kind


def test_unknown_title_has_no_rule():
    assert find_rule(make_finding("HDR-001", "Something ProbeGoblin never prints")) is None


def test_cookie_findings_share_one_image(tmp_path):
    target = make_target()
    target.findings = [
        make_finding("COO-001", "Cookie sid without Secure", line=1),
        make_finding("COO-002", "Session cookie sid without HttpOnly", line=2),
        make_finding("COO-003", "Cookie other without Secure", line=3),
    ]
    work = plan([ParseResult("probegoblin", [target])], fast_settings(tmp_path))
    (capture,) = work.captures  # one response sets both cookies
    assert capture.path.name == "COO-001-003_cookies.png"
    assert len(capture.runs) == 1


def test_grep_fixed_matches_grep_n_f():
    text = "one http://a\ntwo\nTHREE HTTP://B\n"
    assert grep_fixed(text, "http://") == ["1:one http://a"]
    assert grep_fixed(text, "http://", ignore_case=True) == ["1:one http://a", "3:THREE HTTP://B"]


def test_csp_falls_back_to_the_meta_tag(tmp_path):
    finding = make_finding("HDR-001", "CSP allows inline scripts")
    target = make_target()
    target.findings = [finding]
    settings = fast_settings(tmp_path)
    work = plan([ParseResult("probegoblin", [target])], settings)
    page = "<html><head>\n<meta http-equiv='Content-Security-Policy' content=\"x\">\n</head>"
    runner = FakeRunner({URL: http("200", "content-type: text/html") + page})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED
    assert runner.calls[-1] == ["curl", "-s", URL]


def test_follow_shows_every_hop_and_boxes_the_last(tmp_path):
    finding = make_finding("HDR-001", "HSTS max-age below one year", "https://app.example.com/old")
    target = make_target()
    target.findings = [finding]
    settings = fast_settings(tmp_path)
    work = plan([ParseResult("probegoblin", [target])], settings)
    runner = FakeRunner(
        {
            "https://app.example.com/old": http("301", "location: /"),
            URL: http("200", "strict-transport-security: max-age=86400"),
        }
    )
    sections, _, _ = curl_sections(Executor(settings, runner), work.captures[0])
    assert len(sections) == 2
    boxed = [line.text[s:e] for line in sections[1][1] for s, e in line.boxes]
    assert boxed == ["max-age=86400"]


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 (http.server API)
        self.send_response(200)
        self.send_header("X-Powered-By", "PHP/7.4.3")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


def test_live_capture_against_a_local_server(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/"
        target = make_target(url, ips=["127.0.0.1"])
        target.findings = [make_finding("TEC-001", "Version disclosed in X-Powered-By header", url)]
        settings = fast_settings(tmp_path)
        outcomes, _ = run(plan([ParseResult("probegoblin", [target])], settings), settings)
    finally:
        server.shutdown()
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert outcomes[0].file.exists() and outcomes[0].file.read_bytes()[:4] == b"\x89PNG"
