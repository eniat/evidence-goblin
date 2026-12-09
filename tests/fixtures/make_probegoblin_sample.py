"""Builds probegoblin_sample.txt: anonymised ProbeGoblin --save output for the parser tests.

The layout follows ProbeGoblin's renderer (probegoblin/output/terminal.py): the same rich
panels, rules, grids and padding, exported as text the way --save does. Run it from the
repository root to regenerate the fixture:

    python tests/fixtures/make_probegoblin_sample.py
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

WIDTH = 100
LABELS = {
    "critical": " CRITICAL ",
    "high": " HIGH ",
    "medium": " MEDIUM ",
    "low": " LOW ",
    "info": " INFO ",
    "manual": " MANUAL CHECK ",
    "observation": " OBSERVATION ",
    "not_assessed": " NOT ASSESSED ",
    "ok": " OK ",
}


def panel(console: Console, title: str, rows: list[tuple[str, str]], expand: bool = True):
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold green3", no_wrap=True)
    grid.add_column()
    for label, value in rows:
        grid.add_row(label, value)
    console.print(Panel(grid, title=f"[bold]{title}[/]", border_style="green4", expand=expand))


def module(console: Console, name: str, counts: str, not_assessed: str | None = None):
    header = Text(name, style="bold green3")
    if counts:
        header.append("   ")
        header.append(counts)
    console.print()
    console.print(Rule(header, align="left", style="green4"))
    if not_assessed:
        console.print(Padding(Text(f"Not assessed: {not_assessed}", "grey62"), (0, 0, 0, 2)))


def finding(console: Console, status: str, fid: str, title: str, **fields):
    head = Text()
    head.append(LABELS[status], style="bold")
    head.append(f"  {fid}", style="bold")
    head.append(f"  {title}", style="bold")
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="grey62", no_wrap=True, min_width=10)
    grid.add_column(overflow="fold")
    grid.add_row("URL", fields["url"])
    for key, label in (("observed", "Observed"), ("expected", "Expected")):
        if fields.get(key):
            grid.add_row(label, fields[key])
    if status != "ok":
        grid.add_row("Why", fields.get("why", "Reason it matters."))
    if fields.get("fix"):
        grid.add_row("Fix", fields["fix"])
    for index, command in enumerate(fields.get("reproduce", [])):
        grid.add_row("Reproduce" if index == 0 else "", Text(command, style="cyan"))
    for index, step in enumerate(fields.get("manual", [])):
        grid.add_row("Manual" if index == 0 else "", f"{index + 1}. {step}")
    for index, ref in enumerate(fields.get("refs", [])):
        grid.add_row("Ref" if index == 0 else "", Text(ref, style="grey62"))
    console.print()
    console.print(Padding(head, (0, 0, 0, 2)))
    console.print(Padding(grid, (0, 0, 0, 4)))


def table(console: Console, title: str, columns: list[str], rows: list[list[str]]):
    rich_table = Table(title=title, title_justify="left", header_style="bold")
    for column in columns:
        rich_table.add_column(column, overflow="fold")
    for row in rows:
        rich_table.add_row(*row)
    console.print(Padding(rich_table, (1, 0, 0, 2)))


def build() -> str:
    console = Console(record=True, width=WIDTH, highlight=False, color_system=None)
    for line in ("      ,      ,", '     /(.-""-.)\\', "     \\  o  o  /    ___  ____"):
        console.print(line, no_wrap=True, crop=True)
    console.print()
    console.print("                    ProbeGoblin 0.1.0 | Poking around where it matters")
    console.print()
    panel(
        console,
        "Pre-flight",
        [
            ("Target", "https://app.example.com/"),
            ("Resolved", "192.0.2.10, 192.0.2.11"),
            ("Target", "https://shop.example.com/"),
            ("Pinned", "192.0.2.20"),
            ("Target", "https://gone.example.com/"),
            ("Modules", "TechnologyGoblin, HeaderGoblin, CookieGoblin, CompressionGoblin"),
        ],
        expand=False,
    )
    console.print("Proceed? [y/n] (n): ")

    # Target 1: every status, multi-line fields, folded URL, wrapped title, tables.
    console.print()
    panel(
        console,
        "app.example.com",
        [
            ("Target", "https://app.example.com/"),
            ("Resolved", "192.0.2.10, 192.0.2.11 (Cloudflare)"),
            ("Tech", "nginx 1.18.0, jQuery 1.12.4 | favicon mmh3 -1234567890"),
            ("WAF", "Cloudflare (wafw00f, cf-ray header)"),
            ("TLS", "not assessed in this run"),
            ("Requests", "120 sent | 3 pages browsed | 0 blocked | 1m 02s"),
            (
                "Results",
                "1 high | 2 medium | 2 low | 2 info | 2 manual checks | 3 observations | "
                "2 not assessed | 2 ok",
            ),
        ],
    )
    module(console, "TechnologyGoblin", "1 low | 1 info | 1 observation")
    table(console, "Technologies", ["Technology", "Version"], [["nginx", "1.18.0"]])
    finding(
        console,
        "low",
        "TEC-001",
        "Version disclosed in server header",
        url="https://app.example.com/",
        observed="server: nginx/1.18.0",
        expected="No version in server",
        why="The exact server software lets an attacker look up known vulnerabilities.",
        fix="Remove the server header, or strip the version from it.",
        reproduce=["curl -sI 'https://app.example.com/' | grep -i '^server:'"],
    )
    finding(
        console,
        "observation",
        "TEC-002",
        "Favicon hash",
        url="https://app.example.com/favicon.ico",
        observed="mmh3 -1234567890, no match in the bundled favicon list",
        why="The hash can be searched to find the product or related hosts.",
        reproduce=[
            "curl -s 'https://app.example.com/favicon.ico' | python3 -c \"import "
            'sys,base64,mmh3;print(mmh3.hash(base64.encodebytes(sys.stdin.buffer.read())))"'
        ],
        manual=["Search Shodan for http.favicon.hash:-1234567890"],
    )
    finding(
        console,
        "info",
        "TEC-003",
        "Timing headers disclose server processing time",
        url="https://app.example.com/",
        observed="Server-Timing (server timing breakdown) on 3 responses, e.g. Server-Timing: "
        "app;dur=12.5\nX-Runtime (application runtime) on 1 response, e.g. X-Runtime: 0.042\n"
        "Also on: https://app.example.com/login",
        why="Processing times can help an attacker tell valid from invalid input (for example "
        "usernames) by timing.",
        fix="Remove timing headers from production responses.",
        reproduce=[
            "curl -sI 'https://app.example.com/' | grep -iE '^(server-timing|x-runtime|"
            "x-envoy-upstream-service-time):'"
        ],
    )
    module(console, "HeaderGoblin", "1 high | 1 medium | 1 observation | 2 ok")
    finding(
        console,
        "medium",
        "HDR-001",
        "Content-Security-Policy not enforced",
        url="https://app.example.com/account/settings/notifications/preferences/very/long/path/"
        "that/keeps/going?tab=email&page=2",
        observed="Header absent, no meta policy\nAlso on: https://app.example.com/login, "
        "https://app.example.com/register",
        expected="Enforced policy with default-src, script-src, object-src 'none' and base-uri",
        why="No browser-enforced restriction on script sources if an injection point exists.",
        fix="Define and enforce a CSP, starting in Report-Only to tune it.",
        reproduce=[
            "curl -sI -L 'https://app.example.com/account' | grep -i '^content-security-policy'"
        ],
        refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy"],
    )
    finding(
        console,
        "high",
        "HDR-002",
        "Content-Security-Policy weaknesses",
        url="https://app.example.com/",
        observed="1. HIGH CSP allows scripts from any host or scheme: Script sources include *, "
        "https:\n2. MEDIUM CSP without object-src: object-src not set and default-src is not "
        "'none'\nPolicy: [header] default-src 'self'; script-src 'self' * https:",
        why="1. Any site can supply script.\n2. Plugins can load from the policy's sources.\n"
        "Raised to HIGH because the worst problem is HIGH.",
        reproduce=["curl -sI -L 'https://app.example.com/' | grep -i '^content-security-policy'"],
    )
    finding(
        console,
        "observation",
        "HDR-003",
        "HSTS max-age below one year",
        url="https://app.example.com/",
        observed="Strict-Transport-Security: max-age=86400 (86400 seconds, about 1 days)",
        expected="max-age=31536000 or more",
        why="The policy lapses sooner for visitors who do not return.",
        fix="Raise max-age to at least 31536000.",
        reproduce=["curl -sI -L 'https://app.example.com/' | grep -i '^strict-transport-security'"],
    )
    console.print(Padding(Text("2 ok (use --verbose to list)", "green"), (1, 0, 0, 2)))
    module(console, "CookieGoblin", "1 manual check | 1 observation")
    table(console, "Cookies", ["Name", "Purpose", "Secure"], [["sessionid", "session", "yes"]])
    finding(
        console,
        "manual",
        "COO-001",
        "Cookies issued after login not assessed",
        url="https://app.example.com/login",
        observed="Only cookies set before authentication were seen",
        why="Session cookies are often reissued at login with different attributes.",
        reproduce=[
            "curl -s -o /dev/null -D - 'https://app.example.com/login' | grep -i set-cookie"
        ],
        manual=[
            "Log in through Burp and inspect every Set-Cookie on the login response and the next "
            "few responses.",
            "Check the session cookie is replaced at login (no session fixation).",
            "Check Secure, HttpOnly and SameSite on the post-login session cookie.",
        ],
    )
    finding(
        console,
        "observation",
        "COO-002",
        "Cookie sessionid without SameSite",
        url="https://app.example.com/login",
        observed="sessionid=8f3a...; Path=/; Secure; HttpOnly (session cookie)",
        expected="SameSite=Lax or SameSite=Strict",
        why="Chrome treats it as Lax; Firefox and Safari do not apply Lax by default.",
        fix="Set SameSite=Lax or Strict explicitly.",
        reproduce=[
            "curl -s -o /dev/null -D - 'https://app.example.com/login' | grep -i 'set-cookie: "
            "sessionid='"
        ],
        refs=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"],
    )
    module(console, "CacheGoblin", "1 low")
    finding(
        console,
        "low",
        "CCH-001",
        "Landing page without no-store",
        url="https://app.example.com/",
        observed="Cache-Control: private, max-age=0 (no sensitive page found, landing page "
        "checked)",
        expected="Cache-Control: no-store",
        why="Browsers may keep a copy on disk.",
        reproduce=["curl -sI 'https://app.example.com/' | grep -i '^cache-control:'"],
    )
    module(console, "JavaScriptGoblin", "1 not assessed")
    finding(
        console,
        "not_assessed",
        "JS-001",
        "Some JavaScript files not scanned",
        url="https://app.example.com/",
        observed="Not assessed: 2 of 14 files over the size limit",
        why="This check did not run, so the result is unknown.",
    )
    module(console, "CompressionGoblin", "1 info | 1 manual check | 1 not assessed")
    finding(
        console,
        "info",
        "CMP-001",
        "A deliberately long finding title that keeps going so rich has to wrap it onto a "
        "second line of the head",
        url="https://app.example.com/",
        observed="Content-Encoding: gzip",
        why="Not a problem by itself.",
        reproduce=[
            "curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip, br' 'https://app.example.com/' "
            "| grep -i '^content-encoding:'",
            "curl -s 'https://app.example.com/' | head -c 100",
        ],
    )
    finding(
        console,
        "manual",
        "CMP-002",
        "BREACH conditions may be present",
        url="https://app.example.com/login",
        observed="Compressed (gzip) response contains a secret token (form field csrf_token)",
        why="If attacker-controlled input is reflected, the token may be recoverable.",
        reproduce=[
            "curl -s -o /dev/null -D - -H 'Accept-Encoding: gzip, br' "
            "'https://app.example.com/login' | grep -i '^content-encoding:'"
        ],
        manual=[
            "Check whether any request input is reflected in this response.",
            "Check whether the token changes on every response.",
        ],
        refs=["https://www.breachattack.com/"],
    )
    finding(
        console,
        "not_assessed",
        "CMP-003",
        "Compression on API responses",
        url="https://app.example.com/api",
        observed="Not assessed: no API responses",
        why="This check did not run, so the result is unknown.",
    )
    console.print()
    console.print(
        "Summary    1 high | 2 medium | 2 low | 2 info | 2 manual checks | 3 observations | "
        "2 not assessed | 2 ok"
    )

    # Target 2: pinned IP, verbose run (OK lines shown), a module with nothing to report.
    console.print()
    panel(
        console,
        "shop.example.com",
        [
            ("Target", "https://shop.example.com/"),
            ("Pinned", "192.0.2.20"),
            ("Tech", "nothing identified"),
            ("Results", "1 critical | 1 high | 1 ok"),
        ],
    )
    module(console, "RedirectGoblin", "1 high | 1 ok")
    finding(
        console,
        "high",
        "RED-001",
        "Site served over plain HTTP without redirect",
        url="http://shop.example.com/",
        observed="200 with content, no redirect to HTTPS",
        expected="301 to https://shop.example.com/",
        why="Visitors who type the hostname use the site unencrypted.",
        fix="Redirect every plain HTTP request to HTTPS with a 301.",
        reproduce=["curl -sI -H 'Cookie: <cookie>' 'http://shop.example.com/'"],
    )
    finding(
        console,
        "ok",
        "RED-002",
        "No mixed content seen by the browser",
        url="https://shop.example.com/",
    )
    module(console, "TLSGoblin", "1 critical")
    finding(
        console,
        "critical",
        "TLS-001",
        "Vulnerabilities: Heartbleed",
        url="https://shop.example.com/",
        observed="VULNERABLE (NOT ok)",
        why="Server memory, including keys and session data, can be read remotely.\nRating: "
        "testssl.sh CRITICAL (red), raised here as CRITICAL.",
        fix="Upgrade OpenSSL and replace the certificate and keys.",
        reproduce=["testssl.sh -H --ip 192.0.2.20 'https://shop.example.com/'"],
    )
    module(console, "MethodsGoblin", "", not_assessed="no API paths")

    # Target 3: skipped by ProbeGoblin.
    console.print()
    console.print(
        Panel(
            Text("https://gone.example.com/\nDNS lookup failed"),
            title="[bold]Skipped[/]",
            border_style="red3",
        )
    )
    combined = Table(title="All targets", title_justify="left")
    for column in ("Target", "Critical", "High", "Medium", "Low", "Info", "Manual checks"):
        combined.add_column(column)
    combined.add_row("https://app.example.com/", "0", "1", "2", "2", "2", "2")
    combined.add_row("https://shop.example.com/", "1", "1", "0", "0", "0", "0")
    console.print()
    console.print(combined)
    console.print()
    console.print("2 targets poked")
    console.print("Evidence gathering is over to you.")
    return console.export_text(clear=False)


if __name__ == "__main__":
    out = Path(__file__).with_name("probegoblin_sample.txt")
    out.write_text(build(), encoding="utf-8")
    print(f"wrote {out}")
