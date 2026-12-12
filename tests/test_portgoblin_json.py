"""PortGoblin --json (0.1.1 and later): the same targets, findings, IDs and planned commands as
the --save text of the same run."""

from __future__ import annotations

import io
import json
import re

import pytest
from rich.console import Console

from evidencegoblin import cli, engine
from evidencegoblin.engine import nmap_options, plan, run
from evidencegoblin.models import EVIDENCED, Result, Status
from evidencegoblin.parser import parse_file, parse_text
from evidencegoblin.rules import fill
from tests.conftest import FIXTURES, FakeRunner, fast_settings

SAMPLE = FIXTURES / "portgoblin_sample_report"  # PortGoblin 0.1.1's own docs/sample-report
ONE_HOST = FIXTURES / "portgoblin_json_onehost"
HOSTS = FIXTURES / "portgoblin_json_hosts"
PAIRS = [SAMPLE, ONE_HOST, HOSTS]
PREFIX = re.compile(r"^\S+:\d+: ")  # the host:port the single host text puts before each line


@pytest.fixture(autouse=True)
def tools_installed(monkeypatch):
    monkeypatch.setattr(engine, "find_tool", lambda tool: tool)


def read(stem, suffix=".json"):
    result = parse_file(stem.with_suffix(suffix))
    assert result.problems == []
    return result


def rows(result):
    """Each evidenced finding as the rules see it."""
    out = []
    for target in result.targets:
        for f in target.findings:
            if f.status not in EVIDENCED:
                continue
            observed = " ".join(PREFIX.sub("", line) for line in f.observed.lines)
            out.append(
                (
                    target.host,
                    f.finding_id,
                    f.title,
                    f.status,
                    f.url.replace("udp://", "tcp://"),
                    " ".join(observed.split()),
                    tuple(f.reproduce),
                    " ".join(f.why.split()),
                )
            )
    return sorted(out)


def commands(result, tmp_path):
    """Every planned capture with the argv it would run, and every other outcome."""
    planned = plan([result], fast_settings(tmp_path))
    captures = []
    for capture in planned.captures:
        values = capture.values
        argv = (
            list(values["argv"])
            if "argv" in values
            else [fill(p, values) for p in capture.rule.command]
        )
        if argv[0] == "nmap":
            argv = nmap_options(argv, values, capture.target.max_rate)
        captures.append((capture.target.host, capture.id_label, tuple(argv)))
    outcomes = [(o.finding.finding_id, o.target.host, o.result, o.reason) for o in planned.outcomes]
    return sorted(captures), sorted(outcomes)


# The attached lab export


def test_sample_reads_one_target_per_host_with_findings():
    result = read(SAMPLE)
    assert result.tool == "portgoblin"
    assert [t.host for t in result.targets] == ["127.0.0.2", "127.0.0.3", "127.0.0.4"]
    assert [len(t.findings) for t in result.targets] == [4, 4, 8]
    assert all(t.url == t.host and t.max_rate is None for t in result.targets)
    fs01 = {f.finding_id: f for f in result.targets[2].findings}
    assert fs01["REDIS-001"].status == Status.CRITICAL
    assert fs01["REDIS-001"].url == "tcp://127.0.0.4:6379"
    assert fs01["TLS-002"].url == "tcp://127.0.0.4:8443"
    assert fs01["SSH-001"].observed.lines[1] == "2. LOW SSH 64-bit block ciphers offered: 3des-cbc"
    assert not fs01["SSH-001"].observed.cut
    assert fs01["FTP-001"].reproduce[1] == "ftp 127.0.0.4 21  (user anonymous)"


def test_sample_takes_sni_from_each_findings_own_reproduce(tmp_path):
    captures, _ = commands(read(SAMPLE), tmp_path)
    tls = {(host, label): argv for host, label, argv in captures if label.startswith("TLS-002")}
    assert "tls.servername=web.lab" in " ".join(tls[("127.0.0.2", "TLS-002")])
    assert "tls.servername=fs01.lab" in " ".join(tls[("127.0.0.4", "TLS-002")])


@pytest.mark.parametrize("stem", PAIRS, ids=lambda s: s.name)
def test_text_and_json_of_one_run_give_the_same_findings(stem):
    assert rows(read(stem, ".txt")) == rows(read(stem, ".json"))
    text, data = read(stem, ".txt"), read(stem, ".json")
    assert [t.host for t in text.targets] == [t.host for t in data.targets]
    assert [t.max_rate for t in text.targets] == [t.max_rate for t in data.targets]


@pytest.mark.parametrize("stem", PAIRS, ids=lambda s: s.name)
def test_text_and_json_of_one_run_plan_the_same_commands(stem, tmp_path):
    assert commands(read(stem, ".txt"), tmp_path) == commands(read(stem, ".json"), tmp_path)


# One host


def test_one_title_at_two_levels_on_one_host_keeps_both_ids():
    (target,) = read(ONE_HOST).targets
    ssh = [(f.finding_id, f.status, f.url) for f in target.findings if f.title.startswith("Weak")]
    assert ssh == [
        ("SSH-001", Status.MEDIUM, "tcp://192.0.2.9:22"),
        ("SSH-002", Status.LOW, "tcp://192.0.2.9:2222"),
    ]


def test_max_rate_from_the_json_reaches_every_nmap_rerun(tmp_path):
    (target,) = read(ONE_HOST).targets
    assert target.max_rate == 50
    captures, _ = commands(read(ONE_HOST), tmp_path)
    nmap = [argv for _, _, argv in captures if "nmap" in argv]
    assert nmap and all(argv[argv.index("--max-rate") + 1] == "50" for argv in nmap)
    assert not any("-T" in a or "--min-rate" in argv for argv in nmap for a in argv)


def test_udp_finding_is_udp_and_needs_root(tmp_path, monkeypatch):
    (target,) = read(ONE_HOST).targets
    snmp = next(f for f in target.findings if f.finding_id == "SNMP-001")
    assert snmp.url == "udp://192.0.2.9:161"
    monkeypatch.setattr(engine.os, "geteuid", lambda: 1000)
    planned = plan([read(ONE_HOST)], fast_settings(tmp_path))
    (outcome,) = [o for o in planned.outcomes if o.finding.finding_id == "SNMP-001"]
    assert outcome.result == Result.FAILED and "root" in outcome.reason


# Skipped hosts, run-wide findings, OK and NOT ASSESSED


def test_skipped_hosts_and_run_wide_findings_are_left_out():
    document = json.loads(HOSTS.with_suffix(".json").read_text())
    reasons = {t["host"]: t["skipped_reason"] for t in document["targets"]}
    assert reasons["192.0.2.7"] and reasons["192.0.2.8"] and reasons["192.0.2.9"]
    assert [f["finding_id"] for f in document["findings"]] == ["VER-001"]
    result = read(HOSTS)
    assert [t.host for t in result.targets] == ["192.0.2.1", "192.0.2.2"]
    assert not any(f.prefix == "VER" for t in result.targets for f in t.findings)


def test_ok_results_are_read_but_never_evidenced(tmp_path):
    result = read(HOSTS)
    ok = [f for t in result.targets for f in t.findings if f.status == Status.OK]
    assert [(f.finding_id, f.title) for f in ok] == [("TLS-002", "TLS 1.0 offered")]
    planned = plan([result], fast_settings(tmp_path))
    assert planned.ignored == 1
    assert all(f.status != Status.OK for c in planned.captures for f in c.findings)


def test_max_hosts_still_keys_on_prefix_and_title(tmp_path):
    planned = plan([read(SAMPLE)], fast_settings(tmp_path, max_hosts=1))
    skipped = {(o.finding.finding_id, o.target.host) for o in planned.outcomes}
    assert ("SSH-001", "127.0.0.3") in skipped and ("SSH-001", "127.0.0.4") in skipped
    kept = {(c.id_label, c.target.host) for c in planned.captures}
    assert ("SSH-001", "127.0.0.2") in kept and ("REDIS-001", "127.0.0.4") in kept


def test_capture_runs_from_the_json(tmp_path):
    result = read(SAMPLE)
    for target in result.targets:
        target.findings = [f for f in target.findings if f.finding_id == "REDIS-001"]
    settings = fast_settings(tmp_path)
    nmap = (
        "6379/tcp open  redis   Redis key-value store 7.0.15\n| redis-info:\n|   Version: 7.0.15\n"
    )
    outcomes, _ = run(plan([result], settings), settings, FakeRunner({"redis-info": nmap}))
    (outcome,) = outcomes
    assert outcome.result == Result.CAPTURED, outcome.reason
    assert outcome.file.parent.name == "127.0.0.4"


# Problems


def port_document(**changes):
    document = json.loads(ONE_HOST.with_suffix(".json").read_text())
    document.update(changes)
    return json.dumps(document)


def test_other_tools_json_is_a_problem():
    result = parse_text(port_document(tool="SomeGoblin"))
    assert result.targets == [] and "not ProbeGoblin or PortGoblin" in result.problems[0].message


def test_another_schema_is_read_with_a_problem():
    result = parse_text(port_document(schema=2))
    assert len(result.targets) == 1 and "schema 2" in result.problems[0].message


def test_a_bad_target_is_reported_and_the_rest_read():
    document = json.loads(HOSTS.with_suffix(".json").read_text())
    document["targets"][0]["modules"][0]["findings"][0]["status"] = "severe"
    result = parse_text(json.dumps(document), "hosts.json")
    assert [t.host for t in result.targets] == ["192.0.2.2"]
    assert "target 1" in result.problems[0].message and "severe" in result.problems[0].message


def test_bad_max_rate_is_ignored():
    for rate in ("50", True, -1, 0):
        (target,) = parse_text(port_document(max_rate=rate)).targets
        assert target.max_rate is None


def test_preflight_lists_nmap_runs_and_no_curl_requests(tmp_path):
    settings = fast_settings(tmp_path)
    buffer = io.StringIO()
    original = cli.console
    cli.console = Console(file=buffer, width=140, color_system=None)
    try:
        cli.preflight(plan([read(SAMPLE)], settings), settings, [])
    finally:
        cli.console = original
    tools = next(line for line in buffer.getvalue().splitlines() if "Tools" in line)
    assert "nmap, 16 runs" in tools and "curl" not in tools
