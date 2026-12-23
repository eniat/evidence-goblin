"""Multi-host and multi-target saves: PortGoblin 0.2.0 "Findings across N hosts", ProbeGoblin
"Findings across N targets" and --json, and the rules added with them."""

from __future__ import annotations

import json

import pytest

from evidencegoblin import engine
from evidencegoblin.engine import plan, run
from evidencegoblin.models import Field, ParseResult, Result, Status
from evidencegoblin.parser import parse_file, parse_text
from evidencegoblin.rules import find_rule
from tests.conftest import FIXTURES, URL, FakeRunner, fast_settings, http, make_finding, make_target

PORT_ESTATE = FIXTURES / "portgoblin_multihost_sample.txt"
PORT_FORMS = FIXTURES / "portgoblin_multihost_forms.txt"
PROBE_ESTATE = FIXTURES / "probegoblin_estate_sample.txt"
PROBE_JSON = FIXTURES / "probegoblin_estate_sample.json"


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)
    monkeypatch.setattr(engine.os, "geteuid", lambda: 0)


def found(path, fid=None, host=None):
    result = parse_file(path)
    return {
        (t.host, f.finding_id, f.url): f
        for t in result.targets
        for f in t.findings
        if fid in (None, f.finding_id) and host in (None, t.host)
    }


def one(path, fid, host):
    (finding,) = found(path, fid, host).values()
    return finding


def only(tmp_path, path, fid, host, **settings):
    result = parse_file(path)
    for target in result.targets:
        target.findings = [
            f for f in target.findings if f.finding_id == fid and target.host == host
        ]
    options = fast_settings(tmp_path, **settings)
    return plan([result], options), options


# PortGoblin: the real 4-host save


def test_portgoblin_estate_reads_every_host_from_findings_across_only():
    result = parse_file(PORT_ESTATE)
    assert result.tool == "portgoblin" and result.problems == []
    assert [t.host for t in result.targets] == ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
    assert len(found(PORT_ESTATE)) == 16  # 8 on .4, 4 each on .2 and .3; Hosts is not re-read
    assert all(t.max_rate is None for t in result.targets)


def test_portgoblin_estate_level_and_observed_per_host():
    worst = one(PORT_ESTATE, "SSH-001", "127.0.0.4")
    lower = one(PORT_ESTATE, "SSH-001", "127.0.0.2")
    assert worst.status == Status.MEDIUM and lower.status == Status.LOW
    assert len(worst.observed.lines) == 5 and worst.observed.lines[0].startswith("1. MEDIUM")
    assert lower.observed.lines == [
        "1. LOW SSH CBC mode ciphers offered: aes128-cbc",
        "2. LOW SSH SHA-1 key exchange offered: diffie-hellman-group14-sha1",
    ]
    assert lower.why.startswith("1. CBC mode") and lower.fix.startswith("1. Remove them")


def test_portgoblin_estate_reproduce_per_host():
    lower = one(PORT_ESTATE, "SSH-001", "127.0.0.3")
    assert lower.reproduce == [
        "nmap -Pn -sV --script ssh2-enum-algos -p 22 127.0.0.3",
        "ssh -vv 127.0.0.3 -p 22  (shows offers)",
    ]
    wrapped = one(PORT_ESTATE, "TLS-002", "127.0.0.4")
    assert wrapped.url == "tcp://127.0.0.4:8443"
    assert wrapped.reproduce == [
        "nmap -Pn -sV --script ssl-enum-ciphers --script-args 'tls.servername=fs01.lab' "
        "-p 8443 127.0.0.4"
    ]
    assert wrapped.fix == "Offer TLS 1.2 and 1.3 only."


def test_portgoblin_estate_groups_keep_their_own_observed():
    web = one(PORT_ESTATE, "TLS-003", "127.0.0.2")
    fs = one(PORT_ESTATE, "TLS-003", "127.0.0.4")
    assert web.observed.lines == ["subject and issuer commonName=web.lab/organizationName=Lab Ltd"]
    assert fs.observed.lines == ["subject and issuer commonName=fs01.lab"]
    assert web.why == fs.why and web.why.endswith("common on internal services.")


# PortGoblin: the other layouts


def test_portgoblin_forms_parse_without_problems():
    result = parse_file(PORT_FORMS)
    assert result.problems == []
    assert len(result.targets) == 12 and {t.max_rate for t in result.targets} == {50}
    assert result.targets[0].host == "198.51.100.2" and result.targets[-1].host == "198.51.100.13"
    assert not found(PORT_FORMS, "VER-009")  # in Vulnerable versions, after the findings


def test_wrapped_head_line_and_template_reproduce():
    ver = one(PORT_FORMS, "VER-001", "198.51.100.7")
    assert ver.title.endswith("public exploit and Metasploit module")
    assert ver.status == Status.MANUAL_CHECK
    assert ver.reproduce == ["nmap -Pn -sV -p 80 198.51.100.7", "searchsploit --cve CVE-2021-41773"]
    ftp = one(PORT_FORMS, "FTP-001", "198.51.100.10")
    assert ftp.reproduce[1] == "ftp 198.51.100.10 21  (user anonymous)"


def test_cut_observed_and_group_manual():
    cut = one(PORT_FORMS, "SSH-001", "198.51.100.3")
    assert cut.observed.cut and len(cut.observed.lines) == 5
    assert cut.manual == ["Ask the client which clients still need the old algorithms."]
    jump = one(PORT_FORMS, "SSH-001", "198.51.100.4")
    assert not jump.observed.cut and jump.status == Status.LOW
    assert jump.manual == ["Check whether these are jump hosts."]
    assert jump.reproduce == [
        "nmap -Pn -sV --script ssh2-enum-algos -p 2222 198.51.100.4",
        "ssh -vv 198.51.100.4 -p 2222  (shows offers)",
    ]


def test_udp_and_bare_address_entries():
    snmp = one(PORT_FORMS, "EXPOSE-002", "198.51.100.8")
    assert snmp.url == "udp://198.51.100.8:161"
    assert snmp.reproduce == ["sudo nmap -Pn -sU -sV -p 161 198.51.100.8"]
    scope = one(PORT_FORMS, "SCOPE-001", "198.51.100.12")
    assert scope.url == "tcp://198.51.100.12" and scope.status == Status.OBSERVATION
    assert scope.observed.lines == ["port 443 Server header cloudflare (Cloudflare)"]
    assert scope.reproduce == [] and scope.manual[0].startswith("Confirm with the client")


def test_single_host_save_with_a_scope_finding_keeps_its_line():
    text = (
        "PortGoblin 0.2.0 | Knocking on every door\n\n"
        "   OBSERVATION   SCOPE-001  Address may belong to a CDN or hosting provider (1 host)\n"
        "    Hosts       192.0.2.5\n"
        "    Observed    192.0.2.5: reverse DNS edge.cloudflare.net (Cloudflare)\n"
        "    Why         The address looks like Cloudflare's.\n"
    )
    result = parse_text(text)
    assert result.problems == []
    (finding,) = result.targets[0].findings
    assert finding.url == "tcp://192.0.2.5"
    assert finding.observed.lines == ["192.0.2.5: reverse DNS edge.cloudflare.net (Cloudflare)"]


# ProbeGoblin: multi-target save and --json


def test_probegoblin_estate_targets_and_names():
    result = parse_file(PROBE_ESTATE)
    assert result.tool == "probegoblin" and result.problems == []
    assert [t.url for t in result.targets] == [
        "https://app.example.com/",
        "https://app.example.com:8443/admin/",
        "https://shop.example.com/",
        "gone.example.com",
    ]
    shop = result.targets[2]
    assert shop.pinned_ip == "192.0.2.20" and shop.cdn == "Cloudflare"
    assert result.targets[3].skipped_reason == "DNS lookup failed"
    assert [f.finding_id for f in result.targets[1].findings] == ["HDR-001", "DSC-001", "COO-001"]


def test_probegoblin_estate_shared_and_own_fields():
    csp = one(PROBE_ESTATE, "HDR-001", "shop.example.com")
    assert csp.module == "HeaderGoblin" and csp.status == Status.MEDIUM
    assert csp.observed.lines == ["Content-Security-Policy is not sent"]
    assert csp.expected == "A policy that restricts script sources"
    assert csp.why.startswith("Without an enforced policy") and csp.fix.startswith("Send a")
    assert csp.reproduce == ["curl -s -I 'https://shop.example.com/'"]
    cache = one(PROBE_ESTATE, "CCH-001", "shop.example.com")
    assert cache.status == Status.LOW and cache.url == "https://shop.example.com/basket"
    assert cache.why.endswith("shared computer after logout.")
    remember = found(PROBE_ESTATE, "COO-001", "app.example.com")
    long_url = max((f.url for f in remember.values()), key=len)
    assert long_url.endswith("%2Fpermissions%2Fedit") and " " not in long_url
    assert all(len(f.manual) == 2 for f in remember.values())


def test_probegoblin_estate_new_titles():
    admin = one(PROBE_ESTATE, "DSC-001", "app.example.com")
    assert admin.title == "Admin interface reachable"
    assert admin.refs == ["https://tomcat.apache.org/tomcat-9.0-doc/manager-howto.html"]
    dns = one(PROBE_ESTATE, "JS-001", "shop.example.com")
    assert dns.title == "Script loaded from an unregistered domain" and dns.status == Status.HIGH
    assert dns.reproduce[-1] == "whois old-widgets.example"


def test_json_gives_the_same_findings_as_the_save():
    def key(path):
        return {
            (t.url, f.finding_id, f.title, f.status, f.url, tuple(f.observed.lines), f.why)
            for t in parse_file(path).targets
            if not t.skipped_reason
            for f in t.findings
            if f.status not in (Status.OK, Status.NOT_ASSESSED)
        }

    assert parse_file(PROBE_JSON).problems == []
    assert key(PROBE_JSON) == key(PROBE_ESTATE)
    skipped = parse_file(PROBE_JSON).targets[-1]
    assert skipped.skipped_reason == "DNS lookup failed" and not skipped.findings


def test_json_from_another_tool_is_reported():
    result = parse_text(json.dumps({"tool": "SomethingElse", "targets": []}))
    assert result.tool == "unknown" and "not ProbeGoblin" in result.problems[0].message
    bad = json.loads(PROBE_JSON.read_text(encoding="utf-8"))
    bad["targets"][0]["modules"][0]["findings"][0]["status"] = "dreadful"
    result = parse_text(json.dumps(bad))
    assert "unknown status" in result.problems[0].message and len(result.targets) == 3


# SNI and --max-rate on nmap reruns


def test_tls_rerun_sends_portgoblins_sni_name(tmp_path):
    work, settings = only(tmp_path, PORT_ESTATE, "TLS-003", "127.0.0.2")
    runner = FakeRunner({"127.0.0.2": "443/tcp open  ssl/https\n| ssl-cert: Subject: x\n"})
    run(work, settings, runner)
    assert runner.calls[0] == [
        "nmap",
        "-Pn",
        "-sV",
        "--script",
        "ssl-cert",
        "--script-args",
        "tls.servername=web.lab",
        "-p",
        "443",
        "127.0.0.2",
    ]


@pytest.mark.parametrize(
    "args", ["tls.servername=-oNx", "tls.servername=a.lab,smbuser=x", "other=1", ""]
)
def test_sni_name_must_be_a_plain_dns_name(tmp_path, args):
    from evidencegoblin.rules.portgoblin import server_name

    finding = one(PORT_ESTATE, "TLS-003", "127.0.0.2")
    target = make_target("127.0.0.2")
    target.host = "127.0.0.2"
    finding.reproduce = [f"nmap -Pn -sV --script ssl-cert --script-args '{args}' -p 443 127.0.0.2"]
    name = server_name(finding, target)
    assert name is None or name == "a.lab"


def test_sni_is_only_taken_for_the_same_port():
    from evidencegoblin.rules.portgoblin import server_name

    finding = one(PORT_ESTATE, "TLS-003", "127.0.0.4")
    target = make_target("127.0.0.4")
    target.host = "127.0.0.4"
    assert server_name(finding, target) == "fs01.lab"
    finding.url = "tcp://127.0.0.4:9443"
    assert server_name(finding, target) is None
    finding.reproduce_cut = True  # its own command was left out, and the name goes per host
    assert server_name(finding, target) == "fs01.lab"


def test_max_rate_is_kept_on_every_nmap_rerun(tmp_path):
    work, settings = only(tmp_path, PORT_FORMS, "EXPOSE-001", "198.51.100.2")
    runner = FakeRunner({"198.51.100.2": "445/tcp open  microsoft-ds  Samba smbd 4\n"})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert runner.calls == [["nmap", "-Pn", "-sV", "--max-rate", "50", "-p", "445", "198.51.100.2"]]


def test_nmap_options_merge_script_args():
    argv = ["nmap", "-Pn", "-sV", "--script", "s", "--script-args", "a=1", "-p", "1", "h"]
    assert engine.nmap_options(argv, {"script_args": "b=2"}, None)[6] == "a=1,b=2"
    assert engine.nmap_options(["nmap", "-sL", "h"], {}, 9) == [
        "nmap",
        "-sL",
        "--max-rate",
        "9",
        "h",
    ]


# EXPOSE and SCOPE


def test_expose_udp_needs_root_and_scans_udp(tmp_path):
    work, settings = only(tmp_path, PORT_FORMS, "EXPOSE-002", "198.51.100.8")
    runner = FakeRunner({"198.51.100.8": "161/udp open  snmp  SNMPv1 server; public\n"})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert runner.calls[0][:4] == ["nmap", "-Pn", "-sV", "-sU"]


def test_expose_port_no_longer_open_fails(tmp_path):
    work, settings = only(tmp_path, PORT_ESTATE, "EXPOSE-002", "127.0.0.2")
    runner = FakeRunner({"127.0.0.2": "22/tcp closed ssh\n"})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.FAILED


def test_scope_reverse_dns_uses_a_list_scan(tmp_path):
    work, settings = only(tmp_path, PORT_FORMS, "SCOPE-001", "198.51.100.11")
    output = "Nmap scan report for edge-11.cdn.cloudflare.net (198.51.100.11)\n"
    runner = FakeRunner({"198.51.100.11": output})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert runner.calls == [["nmap", "-sL", "--max-rate", "50", "198.51.100.11"]]


def test_scope_server_header_uses_http_server_header(tmp_path):
    work, settings = only(tmp_path, PORT_FORMS, "SCOPE-001", "198.51.100.12")
    output = "443/tcp open  https  cloudflare\n|_http-server-header: cloudflare\n"
    runner = FakeRunner({"198.51.100.12": output})
    outcomes, _ = run(work, settings, runner)
    assert outcomes[0].result == Result.CAPTURED, outcomes[0].reason
    assert runner.calls[0][3:5] == ["--script", "http-server-header"]
    assert runner.calls[0][-3:] == ["-p", "443", "198.51.100.12"]


def test_scope_product_and_unknown_evidence():
    finding = make_finding("SCOPE-001", "Address may belong to a CDN or hosting provider")
    finding.tool = "portgoblin"
    finding.url = "tcp://192.0.2.9"
    finding.observed = Field(["192.0.2.9: port 80 product AkamaiGHost (Akamai)"])
    finding.observed.text = finding.observed.lines[0]
    rule, _ = find_rule(finding)
    assert rule.command[-3:] == ("-p", "<<port>>", "<<host>>")
    finding.observed = Field(["something else"], "something else")
    rule, _ = find_rule(finding)
    assert rule.kind == "manual"


# --issues-only and --max-hosts on multi-host saves


def test_issues_only_uses_each_hosts_own_level(tmp_path):
    result = parse_file(PORT_FORMS)
    work = plan([result], fast_settings(tmp_path, issues_only=True))
    chosen = {(c.target.host, f.finding_id) for c in work.captures for f in c.findings}
    assert ("198.51.100.4", "SSH-001") in chosen  # LOW on this host, MEDIUM on .3
    assert not any(fid in ("SCOPE-001", "VER-001") for _, fid in chosen)


def test_max_hosts_counts_prefix_and_title_across_the_run(tmp_path):
    result = parse_file(PORT_ESTATE)
    work = plan([result], fast_settings(tmp_path, max_hosts=1, only=["EXPOSE-002", "SSH-001"]))
    assert sorted((c.target.host, c.findings[0].finding_id) for c in work.captures) == [
        ("127.0.0.2", "EXPOSE-002"),
        ("127.0.0.4", "SSH-001"),  # the one port with every SSH problem of the run
    ]
    skipped = [o for o in work.outcomes if o.result == Result.SKIPPED]
    assert len(skipped) == 3 and all("over --max-hosts 1" in o.reason for o in skipped)
    assert any(o.reason.endswith("; 127.0.0.4:22 shows the same") for o in skipped)


# The new ProbeGoblin rules


def admin_finding(observed="Status 401: asks for credentials"):
    finding = make_finding(
        "DSC-001", "Admin interface reachable", URL + "manager/html", Status.MEDIUM, observed
    )
    return finding


def probe_run(tmp_path, finding, responses):
    target = make_target()
    target.findings = [finding]
    settings = fast_settings(tmp_path)
    work = plan([ParseResult("probegoblin", [target])], settings)
    runner = FakeRunner(responses)
    outcomes, _ = run(work, settings, runner)
    return outcomes[0], runner


def test_admin_interface_401_is_boxed(tmp_path):
    response = http("401", 'www-authenticate: Basic realm="Tomcat Manager Application"')
    outcome, runner = probe_run(tmp_path, admin_finding(), {URL + "manager/html": response})
    assert outcome.result == Result.CAPTURED, outcome.reason
    assert runner.calls[0][:3] == ["curl", "-s", "-i"]


def test_admin_interface_login_form_is_boxed(tmp_path):
    body = http("200", "content-type: text/html") + '<title>Login</title><input type="password">'
    outcome, _ = probe_run(tmp_path, admin_finding(), {URL + "manager/html": body})
    assert outcome.result == Result.CAPTURED, outcome.reason


def test_admin_interface_gone_fails(tmp_path):
    outcome, _ = probe_run(tmp_path, admin_finding(), {URL + "manager/html": http("404")})
    assert outcome.result == Result.FAILED and "200 or 401" in outcome.reason


def test_remember_me_checkbox_is_grepped(tmp_path):
    observed = "Checkbox remember_me labelled 'Keep me signed in' on a form with a password field"
    finding = make_finding("COO-001", "Remember me option on login form", URL + "login")
    finding.observed = Field([observed], observed)
    page = '<form>\n<input type="checkbox" name="remember_me"> Keep me signed in\n</form>\n'
    outcome, runner = probe_run(tmp_path, finding, {URL + "login": page})
    assert outcome.result == Result.CAPTURED, outcome.reason
    outcome, _ = probe_run(tmp_path, finding, {URL + "login": "<form></form>\n"})
    assert outcome.result == Result.FAILED and "built by script" in outcome.reason


DIG_NX = ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 4242\n"
DIG_OK = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n"


def script_finding(title="Script loaded from an unregistered domain", host="cdn.old.example"):
    observed = f"https://{host}/w.js\n{host}: NXDOMAIN; old.example is not registered"
    return make_finding("JS-001", title, URL, Status.HIGH, observed)


def test_script_host_dns_is_checked_with_dig(tmp_path):
    outcome, runner = probe_run(tmp_path, script_finding(), {"cdn.old.example": DIG_NX})
    assert outcome.result == Result.CAPTURED, outcome.reason
    assert runner.calls == [["dig", "cdn.old.example"]]


def test_script_host_that_resolves_now_fails(tmp_path):
    finding = script_finding("Script host does not resolve")
    outcome, _ = probe_run(tmp_path, finding, {"cdn.old.example": DIG_OK})
    assert outcome.result == Result.FAILED and "resolves now (status NOERROR)" in outcome.reason


def test_script_host_must_be_a_dns_name(tmp_path):
    outcome, runner = probe_run(tmp_path, script_finding(host="-oevil"), {})
    assert outcome.result == Result.FAILED and runner.calls == []
