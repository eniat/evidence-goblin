"""ProbeGoblin 0.1.5 and PortGoblin 0.1.5: every title they can raise, and their saves.

The title lists are fixtures, read from the source of both tools (tests/fixtures/check_titles.py
compares them with a newer source), so CI does not need the Goblins."""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from evidencegoblin import config, engine
from evidencegoblin.capture import Runner
from evidencegoblin.models import ParseResult, Result, Status, Target
from evidencegoblin.parser import parse_file
from evidencegoblin.render import Row, blur_spans, covered
from evidencegoblin.rules import MANUAL, SKIP, Unsupported, find_rule, portgoblin
from evidencegoblin.rules.javascript import _libraries
from tests.conftest import (
    FIXTURES,
    URL,
    FakeRunner,
    fast_settings,
    http,
    make_finding,
    make_target,
)

NO_IMAGE = {"OK", "NOT ASSESSED"}  # results that are no finding, so they need no evidence


def titles(tool: str) -> list[dict]:
    return json.loads((FIXTURES / f"{tool}_015_titles.json").read_text())


def status_of(row: dict, tool: str) -> str | None:
    """rule, manual or skipped, as the rules have it; "no finding" for OK and NOT ASSESSED."""
    if set(row["levels"]) <= NO_IMAGE:
        return "no finding"
    url = row.get("url", "https://app.example.com/")
    if tool == "portgoblin":
        url = "tcp://203.0.113.10:21"
    fields = {k: row[k] for k in ("observed", "reproduce") if k in row} | {"url": url}
    finding = replace(make_finding(f"{row['prefix']}-001", row["title"], **fields), tool=tool)
    found = find_rule(finding)
    if found is None:
        return None
    rule, _ = found
    if rule.kind in (MANUAL, SKIP):
        assert rule.reason, row["title"]
        return "manual" if rule.kind == MANUAL else "skipped"
    if tool == "probegoblin" and row["prefix"] == "TLS":
        try:
            rule.values(finding, Target(url=url, host="app.example.com"))
        except Unsupported as exc:
            if exc.result is Result.MANUAL:
                return "manual"
    return "rule"


@pytest.mark.parametrize("tool", ["probegoblin", "portgoblin"])
def test_every_title_has_a_status(tool):
    wrong = [
        (row["prefix"], row["title"], status_of(row, tool), row["status"])
        for row in titles(tool)
        if status_of(row, tool) != row["status"]
    ]
    assert wrong == []  # None: a title nobody decided on
    assert {row["status"] for row in titles(tool)} == {"rule", "manual", "skipped", "no finding"}


# Reading the saves


SAVES = [
    "probegoblin_015_sample",
    "portgoblin_015_one",
    "portgoblin_015_two",
    "portgoblin_015_compared",
    "portgoblin_015_rest",
]


@pytest.fixture
def tools(monkeypatch):
    """Every tool installed, and root, so the plan does not depend on this machine."""
    monkeypatch.setattr(engine, "find_tool", lambda name: name)
    monkeypatch.setattr(portgoblin, "find_tool", lambda name: name)
    monkeypatch.setattr(portgoblin, "netexec_safe", lambda _name: True)
    monkeypatch.setattr(engine.os, "geteuid", lambda: 0)


def planned(tmp_path, name: str, **settings):
    return engine.plan([parse_file(FIXTURES / name)], fast_settings(tmp_path, **settings))


def listed(name: str) -> set[tuple]:
    return {
        (f.finding_id, f.title, f.url, f.status)
        for target in parse_file(FIXTURES / name).targets
        for f in target.findings
        if f.status not in (Status.OK, Status.NOT_ASSESSED)
    }


def commands(work) -> set[tuple]:
    """Each image: its host, the findings it proves and the commands it runs."""
    return {
        (
            c.target.host,
            tuple(sorted(f"{f.finding_id} {f.url}" for f in c.all_findings)),
            tuple(
                sorted({str(run.values.get("flags", engine.command_key(run))) for run in c.runs})
            ),
        )
        for c in work.captures
    }


@pytest.mark.parametrize("name", SAVES)
def test_text_and_json_give_the_same_findings_levels_and_commands(tools, tmp_path, name):
    assert parse_file(FIXTURES / f"{name}.txt").problems == []
    assert listed(f"{name}.txt") == listed(f"{name}.json") != set()
    text, data = (planned(tmp_path, f"{name}.{kind}") for kind in ("txt", "json"))
    assert commands(text) == commands(data) != set()
    assert {(o.finding.title, o.finding.url, o.result, o.reason) for o in text.outcomes} == {
        (o.finding.title, o.finding.url, o.result, o.reason) for o in data.outcomes
    }


@pytest.mark.parametrize("kind", ["txt", "json"])
def test_each_port_has_its_own_level(kind):
    levels = {
        f.url: f.status.label
        for t in parse_file(FIXTURES / f"portgoblin_015_two.{kind}").targets
        for f in t.findings
        if f.title == "Legacy SSL or TLS protocols offered"
    }
    assert levels["tcp://203.0.113.10:443"] == "HIGH"  # SSLv3
    assert levels["tcp://203.0.113.10:8443"] == "LOW"  # TLS 1.0 only


@pytest.mark.parametrize("kind", ["txt", "json"])
def test_fixed_findings_of_a_comparison_are_not_read(kind):
    name = f"portgoblin_015_compared.{kind}"
    assert "Telnet exposed" in (FIXTURES / name).read_text()
    assert not any("Telnet" in title or "rlogin" in title for _, title, _, _ in listed(name))
    assert len(listed(name)) > 30


# Planning


def test_a_port_open_on_tcp_and_udp_gets_the_right_command_for_each(tools, tmp_path):
    work = planned(tmp_path, "portgoblin_015_rest.json")
    runs = {
        run.findings[0].url: run.values.get("argv", run.rule.command)
        for c in work.captures
        for run in c.runs
        if run.findings[0].title == "Unauthenticated Memcached"
    }
    assert set(runs) == {"tcp://203.0.113.10:11211", "udp://203.0.113.10:11211"}
    assert "-sU" in runs["udp://203.0.113.10:11211"]
    assert "-sU" not in runs["tcp://203.0.113.10:11211"]


def test_max_hosts_1_still_shows_every_problem_and_product(tools, tmp_path):
    work = planned(tmp_path, "portgoblin_015_two.json", max_hosts=1)
    shown = {f.title: "" for c in work.captures for f in c.all_findings}
    for c in work.captures:
        for f in c.all_findings:
            shown[f.title] += f.observed.text
    for product in ("Redis 7.0.15", "nginx 1.24.0"):
        assert product in shown["End-of-life software"]
    for problem in ("SSLv3", "TLS 1.0"):
        assert problem in shown["Legacy SSL or TLS protocols offered"]
    for problem in ("RC4", "SWEET32", "MD5"):
        assert problem in shown["Weak TLS cipher suites offered"]
    left = [o for o in work.outcomes if "--max-hosts" in o.reason]
    assert left and all("left out, over --max-hosts 1" in o.reason for o in left)
    assert any("End-of-life software" in note for note in work.notes)


def test_smb_reruns_only_the_accepted_sessions(tools, tmp_path):
    work = planned(tmp_path, "portgoblin_015_two.json")
    parts = {
        run.part
        for c in work.captures
        for run in c.runs
        if run.findings[0].title.startswith("SMB shares") and c.target.host == "203.0.113.10"
    }
    text = next(
        f.observed.text
        for t in parse_file(FIXTURES / "portgoblin_015_two.json").targets
        for f in t.findings
        if f.title.startswith("SMB shares") and t.host == "203.0.113.10"
    )
    refused = {s for s in ("null session", "guest session") if f"{s}: refused" in text}
    assert parts and not parts & refused


# The images


@pytest.fixture
def drawn(monkeypatch):
    """What each image shows: (title, sections), without drawing it."""
    images = []

    def keep(title, sections, path, _settings):
        images.append((title, sections))
        return path

    monkeypatch.setattr(engine, "render", keep)
    return images


def boxed(sections) -> list[str]:
    return [line.text[s:e].strip() for _, out in sections for line in out for s, e in line.boxes]


def scan(port: int, protocol: str, suites: list[str], warnings: list[str]) -> str:
    rows = [f"{port}/tcp open  ssl/http nginx", "| ssl-enum-ciphers: ", f"|   {protocol}: "]
    rows += ["|     ciphers: ", *(f"|       {s}" for s in suites)]
    rows += ["|     warnings: ", *(f"|       {w}" for w in warnings), "|_  least strength: D"]
    return "\n".join(["PORT     STATE SERVICE  VERSION", *rows, ""])


def test_each_port_boxes_only_its_own_problems(tools, tmp_path, drawn):
    sslv3 = scan(
        443,
        "SSLv3",
        ["TLS_RSA_WITH_RC4_128_SHA (rsa 2048) - C"],
        [
            "Broken cipher RC4 is deprecated by RFC 7465",
            "CBC-mode cipher in SSLv3 (CVE-2014-3566)",
            "Forward Secrecy not supported by any cipher",
        ],
    )
    # 8443 has an RC4 suite now too, which the save does not list for it
    tls10 = scan(
        8443,
        "TLSv1.0",
        [
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA (rsa 2048) - D",
            "TLS_RSA_WITH_RC4_128_MD5 (rsa 2048) - D",
        ],
        [
            "64-bit block cipher 3DES vulnerable to SWEET32 attack",
            "Ciphersuite uses MD5 for message integrity",
        ],
    )
    runner = FakeRunner({"-p 443 ": sslv3, "-p 8443 ": tls10})
    settings = fast_settings(tmp_path)
    parsed = parse_file(FIXTURES / "portgoblin_015_one.json")
    for target in parsed.targets:
        target.findings = [
            f
            for f in target.findings
            if f.title == "Legacy SSL or TLS protocols offered" and f.url.endswith("443")
        ]
        target.findings = [f for f in target.findings if f.url.rsplit(":", 1)[1] in ("443", "8443")]
    outcomes, _ = engine.run(engine.plan([parsed], settings), settings, runner=runner)
    assert {o.result for o in outcomes} == {Result.CAPTURED}
    by_port = {}
    for _, sections in drawn:
        for command, output in sections:
            by_port[command.text.split(" -p ")[1].split()[0]] = boxed([(command, output)])
    assert any("SSLv3" in b for b in by_port["443"])
    assert any("CVE-2014-3566" in b for b in by_port["443"])  # SSLv3 and POODLE in one image
    assert any("TLSv1.0" in b for b in by_port["8443"])
    assert not any("SSLv3" in b or "CVE" in b for b in by_port["8443"])


LOGIN = "https://app.example.com/login"


def test_one_clickjacking_poc_with_the_login_page_first(tmp_path, monkeypatch):
    framed = make_finding(
        "CLK-001",
        "Page can be framed (no clickjacking protection)",
        observed="No X-Frame-Options and no CSP frame-ancestors\n"
        f"On: https://app.example.com/, https://app.example.com/a, {LOGIN};jsessionid=A1\n"
        f"Confirmed in Chromium, loaded in an iframe: https://app.example.com/, {LOGIN}",
    )
    older = make_finding("CLK-002", "Framing confirmed in Chromium", url=f"{URL}a")
    target = make_target()
    target.findings = [framed, older]
    settings = fast_settings(tmp_path, login=("/sign-in", "https://other.example/login"))
    work = engine.plan([ParseResult(tool="probegoblin", targets=[target])], settings)
    assert len(work.captures) == 1
    tried = []

    class Browser:
        def __init__(self, _settings):
            pass

        def clickjack(self, _target, url, path, answers=False):
            tried.append((url, answers))
            if url.endswith("/sign-in"):
                raise engine.BrowserFailed("the page answers 404")
            return path

        def close(self):
            pass

    monkeypatch.setattr(engine, "Browser", Browser)
    outcomes, _ = engine.run(work, settings, runner=Runner(settings))
    assert tried == [(f"{URL}sign-in", True), (LOGIN, True)]
    assert {o.result for o in outcomes} == {Result.CAPTURED}
    assert f"framed {LOGIN}" in outcomes[0].reason
    assert "https://other.example/login: not a host in the input" in outcomes[0].reason


def endpoint(tmp_path, body: str, observed: str | None = None):
    url = f"{URL}api/customers"
    observed = observed or f"{url}: 1 record\n  Sensitive: email\n  Fields: id, email, note"
    title = "Sensitive fields returned without logging in"
    target = make_target()
    target.findings = [make_finding("LEK-001", title, url=url, observed=observed)]
    settings = fast_settings(tmp_path, cookie="sid=secretcookie", headers={"X-Key": "k"})
    work = engine.plan([ParseResult(tool="probegoblin", targets=[target])], settings)
    head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
    runner = FakeRunner({url: body, "head": head})
    outcomes, _ = engine.run(work, settings, runner=runner)
    return outcomes, runner


def test_no_endpoint_value_reaches_the_image(tmp_path, drawn):
    body = '[{"id": 7, "email": "jo@acme.example", "note": "call 07700", "surprise": true}]'
    outcomes, runner = endpoint(tmp_path, body)
    assert outcomes[0].result is Result.CAPTURED
    text = "\n".join(line.text for _, s in drawn for cmd, out in s for line in [cmd, *out])
    for value in ("jo@acme", "07700", "surprise", "true", ": 7"):
        assert value not in text
    assert '"email"' in text and "Sensitive" not in text
    assert "secretcookie" not in str(runner.calls)  # asked for without a login


def test_an_endpoint_that_is_not_json_makes_no_image(tmp_path, drawn):
    outcomes, _ = endpoint(tmp_path, "email=jo@acme.example")
    assert outcomes[0].result is Result.FAILED and "cannot be blurred" in outcomes[0].reason
    assert drawn == []


def test_blurred_text_is_replaced_before_it_is_drawn():
    text = "Set-Cookie: sid=Sup3rS3cret; Path=/"
    row = Row(text, [], [(16, 27)], "output")
    assert "Sup3rS3cret" not in covered(row) and covered(row).endswith("; Path=/")
    assert len(covered(row)) == len(text)


@pytest.mark.parametrize(
    "url",
    [f"{LOGIN};jsessionid=8F3A9C1D", f"{LOGIN}?a=1&PHPSESSID=8F3A9C1D", f"{LOGIN}?token=8F3A9C1D"],
)
def test_a_session_id_in_a_url_is_hidden(url):
    command = f"curl -s '{url}'"
    ((start, end),) = blur_spans(command)
    assert command[start:end] == "8F3A9C1D"
    assert "8F3A9C1D" not in config.hide_tokens(url)


@pytest.mark.parametrize("fact", ["", ", something ProbeGoblin 0.2 says"])
def test_one_odd_library_line_never_affects_the_others(tmp_path, fact):
    data = json.loads((FIXTURES / "probegoblin_015_sample.json").read_text())
    text = json.dumps(data).replace("global copy, also", f"global copy{fact}, also")
    (tmp_path / "x.json").write_text(text)
    finding = next(
        f
        for f in parse_file(tmp_path / "x.json").targets[0].findings
        if f.title == "Outdated JavaScript libraries"
    )
    names = [lib.name for lib in _libraries(finding)]
    assert names == [
        "jQuery 1.12.4",
        "AngularJS 1.5.8",
        "jQuery 2.2.4",
        "Knockout 3.4.0",
        "Moment.js 2.18.1",
    ]


def test_a_library_seen_only_by_the_browser_is_named_not_the_host(tools, tmp_path):
    work = planned(tmp_path, "probegoblin_015_sample.txt")
    reasons = [o.reason for o in work.outcomes if o.finding.title.startswith("Outdated Java")]
    assert reasons == [
        "Knockout 3.4.0: found at runtime in the browser; check it in the DevTools console"
    ]


def test_attacks_listed_with_their_ciphers_are_all_run(tools, tmp_path):
    work = planned(tmp_path, "probegoblin_015_sample.json")
    by_title = {c.findings[0].title: c.values for c in work.captures}
    ciphers = by_title["Weaker ciphers offered"]
    assert ciphers["flags"] == ("-s", "-W", "-4", "-F", "-L", "-A")
    assert ciphers["ciphers"] == {"TLS1": ["AES128-SHA", "DES-CBC3-SHA"]}
    assert by_title["SSLv3 offered"]["flags"] == ("-p", "-O")


def test_a_problem_that_is_gone_is_said_and_not_boxed(tmp_path, drawn):
    finding = make_finding(
        "COO-001",
        "Other cookies with missing or weak attributes",
        observed="lang (preference cookie): no Secure, persistent (730 days)\n"
        "  lang=en; path=/; max-age=63072000",
        reproduce=[f"curl -s -o /dev/null -D - '{URL}' | grep -i 'set-cookie: lang='"],
    )
    target = make_target()
    target.findings = [finding]
    settings = fast_settings(tmp_path)
    work = engine.plan([ParseResult(tool="probegoblin", targets=[target])], settings)
    runner = FakeRunner({URL: http("200", "set-cookie: lang=en; Path=/; Secure; Max-Age=63")})
    outcomes, _ = engine.run(work, settings, runner=runner)
    assert "no longer there: no Secure" in outcomes[0].reason
    assert "Max-Age=63" in boxed(drawn[0][1])


NMAP = "PORT     STATE SERVICE VERSION\n{}\nNmap done: 1 IP address (1 host up)\n"


def lab_run(tmp_path, title: str, responses: dict[str, str], port: str | None = None):
    """Captures one title of the one-host save with canned tool output."""
    parsed = parse_file(FIXTURES / "portgoblin_015_one.json")
    for target in parsed.targets:
        target.findings = [
            f
            for f in target.findings
            if f.title == title and (port is None or f.url.endswith(f":{port}"))
        ]
    settings = fast_settings(tmp_path)
    work = engine.plan([parsed], settings)
    return engine.run(work, settings, runner=FakeRunner(responses))[0]


def test_a_later_part_still_counts_when_the_first_one_fails(tools, tmp_path, drawn):
    guest = (
        "SMB  203.0.113.10  445  FS1  [+] LAB\\guest: \n"
        "SMB  203.0.113.10  445  FS1  [-] Error enumerating shares: STATUS_ACCESS_DENIED\n"
    )
    shown, lost = lab_run(
        tmp_path, "SMB shares listed without a password", {"-u guest": guest, "-u  -p": "x"}
    )
    assert shown.result is Result.CAPTURED and shown.reason == "guest session"
    assert lost.result is Result.FAILED and lost.reason.startswith("null session: ")
    assert len(drawn) == 1
    assert "guest" in drawn[0][1][0][0].text


def test_a_closed_port_is_said_and_makes_no_image(tools, tmp_path, drawn):
    shut = NMAP.format("8443/tcp closed https")
    title = "Weak TLS certificate key or signature"
    (outcome,) = lab_run(tmp_path, title, {"-p 8443": shut}, "8443")
    assert outcome.result is Result.FAILED
    assert outcome.reason == "no longer there: port 8443/tcp is closed now"
    assert drawn == []


@pytest.mark.parametrize(
    "line",
    [
        "|_Requested resource was /remote/login?lang=en",
        "|_http-title: Did not follow redirect to https://203.0.113.10/remote/login?lang=en",
    ],
)
def test_an_edge_device_boxes_the_redirect_nmap_followed_or_not(tools, tmp_path, drawn, line):
    text = NMAP.format(f"4443/tcp open  ssl/http nginx\n{line}")
    (outcome,) = lab_run(tmp_path, "Edge device version not known", {"-p 4443": text}, "4443")
    assert outcome.result is Result.CAPTURED
    assert boxed(drawn[0][1]) == [line]


def test_raw_answers_of_unknown_services_are_cut():
    lines = [
        "11211/udp open  memcache?",
        "| fingerprint-strings: ",
        "|   memcached: ",
        "|_    STAT touc",
        "| memcached-info: ",
        "|_  Authentication: no",
        "1 service unrecognized despite returning data. If you know the service/version, ...",
        "SF-Port11211-UDP:V=7.94SVN%I=7",
        'SF:ION,18");',
        "Nmap done",
    ]
    assert engine.cut_fingerprints(lines) == [lines[0], *lines[4:6], lines[-1]]
