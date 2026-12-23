"""Phase 3 rules: CORS origins, secrets, disclosure, xxd, body cut, and the browser PoCs."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from evidencegoblin import engine
from evidencegoblin.browser import chromium_path, poc_html
from evidencegoblin.engine import Executor, cut_body, plan, run, xxd
from evidencegoblin.models import ParseResult, Result
from evidencegoblin.render import Line
from tests.conftest import (
    URL,
    FakeRunner,
    curl_sections,
    fast_settings,
    http,
    make_finding,
    make_target,
)


def one(tmp_path, finding, target=None, **settings):
    target = target or make_target()
    target.findings = [finding]
    options = fast_settings(tmp_path, **settings)
    return plan([ParseResult("probegoblin", [target])], options), options


def boxed(sections):
    return [line.text[s:e] for _, output in sections for line in output for s, e in line.boxes]


def test_cors_origin_is_rebuilt_not_copied(tmp_path):
    finding = make_finding(
        "COR-001",
        "CORS reflects any origin",
        observed="Origin: https://probegoblin.invalid -> ACAO: https://probegoblin.invalid",
    )
    plan_, settings = one(tmp_path, finding)
    runner = FakeRunner(
        {URL: http("200", "access-control-allow-origin: https://probegoblin.invalid")}
    )
    outcomes, _ = run(plan_, settings, runner)
    assert outcomes[0].result == Result.CAPTURED
    assert "Origin: https://probegoblin.invalid" in runner.calls[0]


def test_cors_origin_not_from_probegoblin_is_refused(tmp_path):
    finding = make_finding(
        "COR-001",
        "CORS reflects any origin",
        observed="Origin: https://attacker.example -> ACAO: https://attacker.example",
    )
    plan_, _ = one(tmp_path, finding)
    assert plan_.captures == []
    assert plan_.outcomes[0].result == Result.FAILED


def test_secret_is_boxed_by_prefix_and_length_and_blurred(tmp_path):
    finding = make_finding(
        "LEK-001",
        "AWS access key ID in JavaScript",
        "https://app.example.com/app.js",
        observed="AWS access key ID AKIA...(20 chars) at line 2",
    )
    plan_, settings = one(tmp_path, finding)
    body = 'var a="AKIAXXXX";\nvar k="AKIAIOSFODNN7EXAMPLE";\n'
    executor = Executor(settings, FakeRunner({"https://app.example.com/app.js": body}))
    sections, _, _ = curl_sections(executor, plan_.captures[0])
    assert boxed(sections) == ["AKIAIOSFODNN7EXAMPLE"]
    line = sections[0][1][1]
    assert line.text.startswith("2:") and line.blurs == line.boxes
    assert sections[0][0].text.endswith("| grep -n -F AKIA")


def test_disclosure_proof_and_status_are_boxed(tmp_path):
    url = "https://app.example.com/.git/HEAD"
    plan_, settings = one(tmp_path, make_finding("DSC-001", "Git repository exposed", url))
    runner = FakeRunner({url: http("200", "content-type: text/plain") + "ref: refs/heads/main\n"})
    sections, _, _ = curl_sections(Executor(settings, runner), plan_.captures[0])
    assert boxed(sections) == ["HTTP/2 200", "ref: refs/heads/main"]
    assert runner.calls[0][:5] == ["curl", "-s", "-i", "-r", "0-4095"]


def test_xxd_matches_xxd_output():
    assert xxd(b"PK\x03\x04hello world, this is a zip") == [
        "00000000: 504b 0304 6865 6c6c 6f20 776f 726c 642c  PK..hello world,",
        "00000010: 2074 6869 7320 6973 2061 207a 6970        this is a zip",
    ]


def test_body_is_cut_to_15_lines_plus_boxed_lines():
    lines = [Line("HTTP/2 200"), Line("a: b"), Line("")]
    lines += [Line(f"body {i}") for i in range(40)]
    lines[2 + 31].boxes = [(0, 4)]
    out = cut_body(lines, 15)
    texts = [line.text for line in out]
    assert texts[3:18] == [f"body {i}" for i in range(15)]
    assert "body 30" in texts and "body 20" not in texts
    assert out[-1].kind == "caption"


def test_error_page_marker_comes_from_observed(tmp_path):
    finding = make_finding(
        "DSC-002",
        "Internal file path in response",
        observed="Status 500: ...in /home/deploy/app/views.py line 4...",
    )
    plan_, _ = one(tmp_path, finding)
    assert plan_.captures[0].values["literal"] == "/home/"


def test_poc_html_escapes_the_url():
    page = poc_html('https://app.example.com/?q="><script>alert(1)</script>')
    assert "<script>alert" not in page
    assert "&quot;&gt;&lt;script&gt;" in page


def test_browser_finding_plans_as_a_browser_capture(tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)
    plan_, _ = one(tmp_path, make_finding("CLK-001", "Framing confirmed in Chromium"))
    (capture,) = plan_.captures
    assert capture.rule.runner == "browser" and capture.requests == 1


# Real Chromium, against a local server. Skipped when no browser can start.


class _Page(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):  # noqa: N802 (http.server API)
        body = b"<html><body><h1>Shop</h1><p>Buy things.</p></body></html>"
        self.send_response(200)
        if self.path == "/protected":
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def local_site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


def _chromium_or_skip():
    pytest.importorskip("playwright.sync_api")
    from playwright.sync_api import sync_playwright

    try:
        with sync_playwright() as p:
            p.chromium.launch(executable_path=chromium_path()).close()
    except Exception as exc:  # no browser installed here
        pytest.skip(f"Chromium not available: {exc}")


def test_clickjacking_poc_in_chromium(tmp_path, local_site):
    _chromium_or_skip()
    target = make_target(f"{local_site}/", ips=["127.0.0.1"])
    finding = make_finding("CLK-001", "Framing confirmed in Chromium", f"{local_site}/")
    plan_, settings = one(tmp_path, finding, target=target)
    outcomes, _ = run(plan_, settings)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert outcomes[0].file.read_bytes()[:4] == b"\x89PNG"
    assert outcomes[0].file.with_name(f"{outcomes[0].file.stem}_poc.html").exists()


def test_clickjacking_blocked_by_headers_fails(tmp_path, local_site):
    _chromium_or_skip()
    target = make_target(f"{local_site}/", ips=["127.0.0.1"])
    url = f"{local_site}/protected"
    plan_, settings = one(
        tmp_path, make_finding("CLK-001", "Framing confirmed in Chromium", url), target
    )
    outcomes, _ = run(plan_, settings)
    assert outcomes[0].result == Result.FAILED
    assert not plan_.captures[0].path.exists()
