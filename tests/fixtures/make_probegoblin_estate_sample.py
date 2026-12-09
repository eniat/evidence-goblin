"""Builds probegoblin_estate_sample.txt and .json: one ProbeGoblin run over several targets,
as --save and --json write it.

With two or more targets scanned, ProbeGoblin reports them as one assessment
(probegoblin/output/terminal.py, report): an Overview rule and matrix, "Findings across N
targets" with each finding once (IDs numbered across the run), Shared infrastructure, then a
Targets section with each target's summary panel. Under a finding, fields every target shares
sit above (Observed, Expected) or below (Why, Fix, Reproduce, Manual, Ref) the targets; each
target has its name (with its level when lower) and a grid with its URL and the fields that
differ. --json holds the same results per target. Run from the repository root to regenerate:

    python tests/fixtures/make_probegoblin_estate_sample.py
"""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlsplit

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

WIDTH = 100
ORDER = ["critical", "high", "medium", "low", "info", "manual_check", "observation", "ok"]
LABELS = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
    "manual_check": "MANUAL CHECK",
    "observation": "OBSERVATION",
    "not_assessed": "NOT ASSESSED",
    "ok": "OK",
}
FIELDS = (
    ("Observed", "observed"),
    ("Expected", "expected"),
    ("Why", "why_it_matters"),
    ("Fix", "remediation"),
    ("Reproduce", "reproduce"),
    ("Manual", "manual_steps"),
    ("Ref", "references"),
)
ABOVE = ("observed", "expected")
CSP_WHY = "Without an enforced policy, injected script runs with the page's full access."
CSP_FIX = "Send a Content-Security-Policy header that restricts script sources."
CACHE_WHY = (
    "A shared cache may serve one user's authenticated response to another, or keep it on a "
    "shared computer after logout."
)


def finding(module, fid, title, status, url, observed="", **extra) -> dict:
    return {
        "finding_id": fid,
        "module": module,
        "title": title,
        "status": status,
        "affected_url": url,
        "observed": observed or None,
        "expected": extra.get("expected"),
        "why_it_matters": extra.get("why", "Reason it matters."),
        "remediation": extra.get("fix"),
        "reproduce": extra.get("reproduce", [f"curl -s -I '{url}'"]),
        "manual_steps": extra.get("manual", []),
        "references": extra.get("refs", []),
    }


def target(url, host, ips, modules, cdn=None, pinned=None, skipped=None) -> dict:
    return {
        "target": url,
        "host": host,
        "ips": ips,
        "cdn": cdn,
        "pinned_ip": pinned,
        "skipped_reason": skipped,
        "tech_summary": ["nginx 1.24.0"] if not skipped else [],
        "waf_summary": None,
        "tls_summary": "TLSv1.2, TLSv1.3" if not skipped else None,
        "requests_sent": 40 if not skipped else 0,
        "pages_browsed": 0,
        "blocked": 0,
        "duration": 61.0,
        "modules": [
            {"module": name, "findings": found, "tables": [], "not_assessed_reason": None}
            for name, found in modules.items()
        ],
        "skipped_urls": [],
        "interrupted": False,
    }


APP = "https://app.example.com/"
ADMIN = "https://app.example.com:8443/admin/"
SHOP = "https://shop.example.com/"
LONG = (
    "https://app.example.com:8443/admin/account/sign-in?return=%2Fadmin%2Fsettings%2Fusers%2F"
    "permissions%2Fedit"
)


def results() -> list[dict]:
    csp = {
        "observed": "Content-Security-Policy is not sent",
        "expected": "A policy that restricts script sources",
        "why": CSP_WHY,
        "fix": CSP_FIX,
    }
    remember = "Checkbox remember_me labelled 'Keep me signed in' on a form with a password field"
    return [
        target(
            APP,
            "app.example.com",
            ["192.0.2.10"],
            {
                "HeaderGoblin": [
                    finding(
                        "HeaderGoblin",
                        "HDR-001",
                        "Content-Security-Policy not enforced",
                        "medium",
                        APP,
                        **csp,
                    ),
                ],
                "CacheGoblin": [
                    finding(
                        "CacheGoblin",
                        "CCH-001",
                        "Caching differs between authenticated and anonymous responses",
                        "medium",
                        APP + "account",
                        "Cache-Control: public, max-age=600 with the session",
                        why=CACHE_WHY,
                    ),
                ],
                "JSGoblin": [
                    finding(
                        "JSGoblin",
                        "JS-001",
                        "Script host does not resolve",
                        "info",
                        APP,
                        "https://cdn.gone-widgets.example.net/w.js\n"
                        "cdn.gone-widgets.example.net: NXDOMAIN",
                        reproduce=[
                            "dig +short cdn.gone-widgets.example.net",
                            "dig cdn.gone-widgets.example.net | grep status",
                        ],
                    ),
                    finding("JSGoblin", "JS-002", "No inline event handlers", "ok", APP),
                ],
                "CookieGoblin": [
                    finding(
                        "CookieGoblin",
                        "COO-001",
                        "Remember me option on login form",
                        "low",
                        APP + "login",
                        remember,
                        reproduce=[
                            f"curl -s '{APP}login' | grep -ioE "
                            "'.{0,80}(remember|keep me|stay (signed|logged)).{0,80}'"
                        ],
                        manual=[
                            "Log in with the option ticked and note the lifetime of the cookie.",
                            "Log out and check the remember-me token no longer logs you in.",
                        ],
                    ),
                ],
            },
        ),
        target(
            ADMIN,
            "app.example.com",
            ["192.0.2.10"],
            {
                "HeaderGoblin": [
                    finding(
                        "HeaderGoblin",
                        "HDR-001",
                        "Content-Security-Policy not enforced",
                        "medium",
                        ADMIN,
                        **csp,
                    ),
                ],
                "DisclosureGoblin": [
                    finding(
                        "DisclosureGoblin",
                        "DSC-001",
                        "Admin interface reachable",
                        "medium",
                        "https://app.example.com:8443/manager/html",
                        "Tomcat Manager at https://app.example.com:8443/manager/html\n"
                        'Status 401: asks for credentials (Basic realm="Tomcat Manager '
                        'Application")',
                        expected="Not reachable from the tester's network",
                        reproduce=[
                            "curl -s -L -o /dev/null -D - "
                            "'https://app.example.com:8443/manager/html'"
                        ],
                        manual=[
                            "Confirm with the client whether this interface should be reachable "
                            "from here.",
                            "Test default or weak credentials only if the engagement allows it.",
                        ],
                        refs=["https://tomcat.apache.org/tomcat-9.0-doc/manager-howto.html"],
                    ),
                ],
                "CookieGoblin": [
                    finding(
                        "CookieGoblin",
                        "COO-001",
                        "Remember me option on login form",
                        "low",
                        LONG,
                        remember,
                        reproduce=[
                            f"curl -s '{LONG}' | grep -ioE "
                            "'.{0,80}(remember|keep me|stay (signed|logged)).{0,80}'"
                        ],
                        manual=[
                            "Log in with the option ticked and note the lifetime of the cookie.",
                            "Log out and check the remember-me token no longer logs you in.",
                        ],
                    ),
                ],
                "JSGoblin": [
                    finding(
                        "JSGoblin",
                        "JS-001",
                        "DNS for third-party script hosts",
                        "not_assessed",
                        ADMIN,
                        "Not assessed: no resolver configured",
                    ),
                ],
            },
        ),
        target(
            SHOP,
            "shop.example.com",
            ["192.0.2.20"],
            {
                "HeaderGoblin": [
                    finding(
                        "HeaderGoblin",
                        "HDR-001",
                        "Content-Security-Policy not enforced",
                        "medium",
                        SHOP,
                        **csp,
                    ),
                ],
                "JSGoblin": [
                    finding(
                        "JSGoblin",
                        "JS-001",
                        "Script loaded from an unregistered domain",
                        "high",
                        SHOP,
                        "https://cdn.old-widgets.example/w.js\n"
                        "cdn.old-widgets.example: NXDOMAIN; old-widgets.example is not registered",
                        reproduce=[
                            "dig +short cdn.old-widgets.example",
                            "dig cdn.old-widgets.example | grep status",
                            "whois old-widgets.example",
                        ],
                        manual=[
                            "Confirm with whois or a registrar search that old-widgets.example "
                            "can be registered. Do not register it without the client's "
                            "agreement."
                        ],
                    ),
                ],
                "CacheGoblin": [
                    finding(
                        "CacheGoblin",
                        "CCH-001",
                        "Caching differs between authenticated and anonymous responses",
                        "low",
                        SHOP + "basket",
                        "Cache-Control: private, max-age=60 with the session",
                        why=CACHE_WHY,
                    ),
                ],
            },
            cdn="Cloudflare",
            pinned="192.0.2.20",
        ),
        target(
            "https://gone.example.com/", "gone.example.com", [], {}, skipped="DNS lookup failed"
        ),
    ]


# The save, as ProbeGoblin's renderer prints it


def labels(items: list[dict]) -> list[str]:
    hosts = [r["host"] for r in items]
    out = []
    for result in items:
        if hosts.count(result["host"]) == 1:
            out.append(result["host"])
            continue
        parts = urlsplit(result["target"])
        out.append((parts.netloc + parts.path).rstrip("/") or result["target"])
    return out


def groups(items: list[dict]) -> list[dict]:
    found: dict[tuple, dict] = {}
    for index, result in enumerate(items):
        if result["skipped_reason"]:
            continue
        for module in result["modules"]:
            for item in module["findings"]:
                if item["status"] == "not_assessed":
                    continue
                key = (module["module"], item["title"])
                found.setdefault(key, {"title": item["title"], "instances": []})
                found[key]["instances"].append((index, item))
    seen = list(found.values())
    for group in seen:
        group["status"] = min((f["status"] for _, f in group["instances"]), key=ORDER.index)
        group["targets"] = sorted({i for i, _ in group["instances"]})
    ordered = sorted(
        seen, key=lambda g: (ORDER.index(g["status"]), -len(g["targets"]), seen.index(g))
    )
    numbers: dict[str, int] = {}
    for group in ordered:
        prefix = group["instances"][0][1]["finding_id"].rsplit("-", 1)[0]
        numbers[prefix] = numbers.get(prefix, 0) + 1
        group["id"] = f"{prefix}-{numbers[prefix]:03d}"
        for _, item in group["instances"]:
            item["finding_id"] = group["id"]
    return ordered


def grid(item: dict, attrs) -> Table:
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True, min_width=10)
    table.add_column(overflow="fold")
    if "affected_url" in attrs:
        table.add_row("URL", item["affected_url"])
    if "observed" in attrs and item["observed"]:
        table.add_row("Observed", item["observed"])
    if "expected" in attrs and item["expected"]:
        table.add_row("Expected", item["expected"])
    if "why_it_matters" in attrs and item["status"] != "ok":
        table.add_row("Why", item["why_it_matters"])
    if "remediation" in attrs and item["remediation"]:
        table.add_row("Fix", item["remediation"])
    if "reproduce" in attrs:
        for index, command in enumerate(item["reproduce"]):
            table.add_row("Reproduce" if index == 0 else "", Text(command))
    if "manual_steps" in attrs:
        for index, step in enumerate(item["manual_steps"]):
            table.add_row("Manual" if index == 0 else "", f"{index + 1}. {step}")
    if "references" in attrs:
        for index, ref in enumerate(item["references"]):
            table.add_row("Ref" if index == 0 else "", Text(ref))
    return table


def section(console: Console, title: str) -> None:
    console.print()
    console.print(Rule(Text(title), align="left"))


def summary_panel(result: dict) -> Panel:
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column()
    table.add_row("Target", result["target"])
    ips = ", ".join(result["ips"]) + (f" ({result['cdn']})" if result["cdn"] else "")
    table.add_row("Pinned" if result["pinned_ip"] else "Resolved", ips or "-")
    table.add_row("Tech", ", ".join(result["tech_summary"]))
    table.add_row("WAF", "not assessed in this run")
    table.add_row("TLS", result["tls_summary"] or "not assessed in this run")
    table.add_row("Requests", "40 sent | 0 pages browsed | 0 blocked | 1m 01s")
    return Panel(table, title=f"[bold]{result['host']}[/]")


def save(items: list[dict]) -> str:
    console = Console(record=True, width=WIDTH, highlight=False, color_system=None)
    console.print("                    ProbeGoblin 0.3.0 | Poking around where it matters")
    console.print()
    names = labels(items)
    found = groups(items)
    scanned = [i for i, r in enumerate(items) if not r["skipped_reason"]]
    section(console, "Overview")
    matrix = Table()
    matrix.add_column("ID", no_wrap=True)
    matrix.add_column("Finding", overflow="fold", min_width=24)
    for index in scanned:
        matrix.add_column(names[index], justify="center")
    for group in found:
        if group["status"] == "ok":
            continue
        cells = []
        for index in scanned:
            statuses = [f["status"] for i, f in group["instances"] if i == index]
            cells.append(LABELS[statuses[0]][:4] if statuses else "·")
        matrix.add_row(group["id"], group["title"], *cells)
    console.print(Padding(matrix, (1, 0, 0, 2)))
    for index, result in enumerate(items):
        if result["skipped_reason"]:
            console.print(f"  Skipped  {names[index]}: {result['skipped_reason']}")
    total = len(scanned)
    section(console, f"Findings across {total} targets")
    hidden = 0
    for group in found:
        kept = [(i, f) for i, f in group["instances"] if f["status"] != "ok"]
        hidden += len(group["instances"]) - len(kept)
        if not kept:
            continue
        observed = [f["observed"] for _, f in kept]
        spread = f"   {len({i for i, _ in kept})} of {total} targets"
        if len({i for i, _ in kept}) > 1 and all(o == observed[0] for o in observed):
            spread += ", same result"
        status = min((f["status"] for _, f in kept), key=ORDER.index)
        head = Text(f" {LABELS[status]}   {group['id']}  {group['title']}{spread}")
        if len(kept) == 1:
            same, differ = [], [attr for _, attr in FIELDS]
        else:
            same, differ = [], []
            for _, attr in FIELDS:
                values = [f[attr] for _, f in kept]
                (same if all(v == values[0] for v in values) else differ).append(attr)
        first = kept[0][1]
        console.print()
        console.print(Padding(head, (0, 0, 0, 2)))
        above = grid(first, [a for a in same if a in ABOVE])
        if above.row_count:
            console.print(Padding(above, (0, 0, 0, 4)))
        for index, item in kept:
            name = Text(names[index])
            if item["status"] != status:
                name.append(f"   {LABELS[item['status']]} ")
            console.print(Padding(name, (0, 0, 0, 4)))
            console.print(Padding(grid(item, ["affected_url", *differ]), (0, 0, 0, 6)))
        below = grid(first, [a for a in same if a not in ABOVE])
        if below.row_count:
            console.print(Padding(below, (0, 0, 0, 4)))
    if hidden:
        console.print(Padding(Text(f"{hidden} ok (use --verbose to list)"), (1, 0, 0, 2)))
    section(console, "Shared infrastructure")
    shared = Table.grid(padding=(0, 2))
    shared.add_column(no_wrap=True)
    shared.add_column(overflow="fold")
    shared.add_row("Targets", f"{names[0]}, {names[1]}")
    shared.add_row("IP", "192.0.2.10")
    console.print()
    console.print(
        Padding(Panel(shared, title="[bold]Shared by 2 targets[/]", expand=False), (0, 0, 0, 2))
    )
    section(console, "Targets")
    for result in items:
        if result["skipped_reason"]:
            continue
        console.print()
        console.print(summary_panel(result))
        for module in result["modules"]:
            for item in module["findings"]:
                if item["status"] == "not_assessed":
                    console.print("Not assessed")
                    reason = item["observed"].removeprefix("Not assessed: ")
                    console.print(f"  {module['module']}   {item['title']}: {reason}")
    console.print()
    console.print(f"{total} targets poked")
    console.print("Evidence gathering is over to you.")
    return console.export_text(clear=False)


def document(items: list[dict]) -> str:
    return (
        json.dumps(
            {
                "tool": "ProbeGoblin",
                "version": "0.3.0",
                "schema": 1,
                "generated": "2026-12-01T10:00:00+00:00",
                "levels": [*ORDER[:-1], "not_assessed", "ok"],
                "login": None,
                "proxy": None,
                "targets": items,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )


if __name__ == "__main__":
    items = results()
    text = save(items)  # numbers the findings across the run, as the save does before --json
    here = Path(__file__).parent
    (here / "probegoblin_estate_sample.txt").write_text(text, encoding="utf-8")
    (here / "probegoblin_estate_sample.json").write_text(document(items), encoding="utf-8")
    print(f"wrote {here / 'probegoblin_estate_sample.txt'} and .json")
