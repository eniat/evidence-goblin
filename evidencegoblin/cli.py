"""evidencegoblin command line."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import typer
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from evidencegoblin import TAGLINE, __version__, art
from evidencegoblin.browser import chromium_path
from evidencegoblin.capture import run_command
from evidencegoblin.config import Settings
from evidencegoblin.engine import Capture, Plan, plan, run
from evidencegoblin.models import Outcome, ParseResult, Result, Status
from evidencegoblin.parser import parse_file
from evidencegoblin.render import font_path
from evidencegoblin.rules import MANUAL, SKIP, Rule, all_rules, find_tool

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help=f"EvidenceGoblin {__version__}: {TAGLINE.lower()}.",
)
console = Console(highlight=False)
err = Console(stderr=True, highlight=False)

# The Goblins' own label colours.
LEVEL_STYLE = {
    Status.CRITICAL: "bold white on dark_red",
    Status.HIGH: "bold white on red3",
    Status.MEDIUM: "bold black on dark_orange",
    Status.LOW: "bold black on yellow3",
    Status.INFO: "bold white on dodger_blue3",
    Status.ISSUE: "bold white on red3",
    Status.MANUAL_CHECK: "bold black on gold1",
    Status.OBSERVATION: "bold black on grey70",
}
RESULT_STYLE = {
    Result.CAPTURED: "bold green",
    Result.MANUAL: "bold gold1",
    Result.FAILED: "bold red",
    Result.SKIPPED: "grey62",
}


def _version(value: bool) -> None:
    if value:
        typer.echo(f"EvidenceGoblin {__version__}")
        raise typer.Exit()


@app.callback()
def root(
    version: bool = typer.Option(
        False, "--version", callback=_version, is_eager=True, help="Show the version and exit."
    ),
) -> None:
    """EvidenceGoblin: report-ready PoC images from ProbeGoblin and PortGoblin output."""


def fail(message: str, code: int = 2) -> None:
    err.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(code)


def split_list(value: str | None) -> list[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def parse_header(value: str) -> tuple[str, str]:
    name, colon, rest = value.partition(":")
    if not colon or not name.strip():
        fail(f"--header must look like 'Name: value', got {value!r}")
    return name.strip(), rest.strip()


TITLE_SHADES = [
    "#b6f07a",
    "#9be564",
    "#86d856",
    "#6fc947",
    "#5ab83a",
    "#47a52f",
    "#389326",
    "#2c821e",
]
# Top to bottom, lighter at the hat; 35 rows of mascot.
GOBLIN_SHADES = (
    ["#a8ec6c"] * 5
    + ["#93e05c"] * 6
    + ["#7fd24f"] * 6
    + ["#6cc544"] * 6
    + ["#5ab83a"] * 6
    + ["#4aa832"] * 6
)
CAMERA_STYLE = "#9a94ea"
FLASH_STYLE = "bold #ffa516"
TITLE_GAP = 2


def _goblin_row(row: int) -> Text:
    line = art.GOBLIN_CAMERA[row].ljust(art.ART_WIDTH)
    text = Text()
    for col, char in enumerate(line):
        kind = art.colour(row, col)
        if char == " ":
            text.append(char)
        elif kind == "f":
            text.append(char, FLASH_STYLE)
        elif kind == "c":
            text.append(char, CAMERA_STYLE)
        else:
            text.append(char, GOBLIN_SHADES[min(row, len(GOBLIN_SHADES) - 1)])
    return text


def art_lines(width: int) -> list[Text]:
    """The goblin with the title beside it if it fits: one line, then Evidence over Goblin,
    then the goblin alone. Narrower than the goblin, no art at all."""
    if width < art.ART_WIDTH:
        return []
    # (line, shade) per title row; each word gets its own top to bottom gradient.
    title: list[tuple[str, str]] = []
    for blocks in ([art.TITLE_WIDE], [art.TITLE_EVIDENCE, art.TITLE_GOBLIN]):
        widest = max(len(line) for block in blocks for line in block)
        if art.ART_WIDTH + TITLE_GAP + widest <= width:
            for number, block in enumerate(blocks):
                if number:
                    title.append(("", ""))
                title += [
                    (line, TITLE_SHADES[i % len(TITLE_SHADES)]) for i, line in enumerate(block)
                ]
            break
    rows = len(art.GOBLIN_CAMERA)
    start = (rows - len(title)) // 2
    lines = []
    for row in range(rows):
        text = _goblin_row(row)
        index = row - start
        if 0 <= index < len(title) and title[index][0]:
            line, shade = title[index]
            text.append(" " * TITLE_GAP + line, f"bold {shade}")
        text.rstrip()
        lines.append(text)
    return lines


def banner(out: Console | None = None) -> None:
    """The art on an interactive colour terminal, then the name and tagline line."""
    out = out or console
    if out.is_terminal and out.color_system and not out.no_color:
        for line in art_lines(out.width):
            out.print(line, no_wrap=True, crop=True)
        if out.width >= art.ART_WIDTH:
            out.print()
    line = Text(f"EvidenceGoblin {__version__}", style="bold green3")
    line.append(" | ", style="grey50")
    line.append(TAGLINE, style="italic grey70")
    out.print(line)
    out.print()


# capture


@app.command()
def capture(
    files: list[Path] = typer.Argument(
        ..., help="ProbeGoblin or PortGoblin --save or --json output."
    ),
    issues_only: bool = typer.Option(
        False, "--issues-only", help="Only CRITICAL to INFO (no MANUAL CHECK or OBSERVATION)."
    ),
    only: str | None = typer.Option(None, "--only", help="IDs, e.g. HDR-001,host:TLS-005"),
    skip: str | None = typer.Option(None, "--skip", help="Module prefixes or IDs, e.g. WAF,TEC"),
    out: Path = typer.Option(Path("evidence"), "--out", help="Base folder for images."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip prompts (keeps existing files)."),
    overwrite: bool = typer.Option(False, "--overwrite", help="Replace existing images."),
    login: list[str] = typer.Option(
        [], "--login", help="Login page path or URL to use for the clickjacking PoC. Repeatable."
    ),
    cookie: str | None = typer.Option(None, "--cookie", help="Cookie header to send."),
    header: list[str] = typer.Option(None, "--header", help="Extra header 'Name: value'."),
    wrap: int = typer.Option(140, "--wrap", min=40, help="Characters before lines wrap."),
    max_hosts: int | None = typer.Option(
        None, "--max-hosts", min=1, help="PortGoblin: ports shown per finding."
    ),
) -> None:
    """Capture PoC images for the findings in saved ProbeGoblin or PortGoblin output."""
    settings = Settings(
        out_dir=out,
        wrap=wrap,
        max_hosts=max_hosts,
        login=tuple(login),
        cookie=cookie,
        headers=dict(parse_header(h) for h in header or []),
        issues_only=issues_only,
        only=split_list(only),
        skip=split_list(skip),
        assume_yes=yes,
        overwrite=overwrite,
    )
    banner()
    parsed = [parse_file(path) for path in files]
    show_problems(parsed)
    if not any(p.targets for p in parsed):
        fail("no targets found in the input", code=1)
    work = plan(parsed, settings)
    existing = [c for c in work.captures if any(path.exists() for path in c.paths)]
    preflight(work, settings, existing)
    if existing and not settings.overwrite:
        keep_existing(work, existing, settings)
    if work.captures and not yes and not Confirm.ask("Proceed?", default=False, console=console):
        console.print("Aborted. Nothing was sent.")
        raise typer.Exit(1)
    status = console.status("Gathering evidence", spinner="dots12", spinner_style="green3")

    def progress(item: Capture) -> None:
        status.update(f"[green3]{item.target.host}[/] [grey62]>[/] [bold]{item.id_label}[/]")

    with status:
        outcomes, interrupted = run(work, settings, progress=progress)
    summary(outcomes, settings)
    if interrupted:
        console.print("[bold red]Interrupted.[/] Images already made are kept.")
        raise typer.Exit(130)


def show_problems(parsed: list[ParseResult]) -> None:
    for result in parsed:
        for problem in result.problems:
            err.print(
                f"[gold1]{problem.source}:{problem.line}[/] {problem.message}", highlight=False
            )


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" + ("" if count == 1 else "s")


def preflight(work: Plan, settings: Settings, existing: list[Capture]) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold green3", no_wrap=True)
    grid.add_column()
    bare = [t.host for t in work.targets if t.url == t.host]  # PortGoblin hosts
    for target in work.targets:
        if target.url == target.host:
            continue
        grid.add_row("Target", Text(target.url, style="bold"))
        label = "Pinned" if target.pinned_ip else "Resolved"
        grid.add_row(label, ", ".join(target.ips) or "-")
    if bare:
        shown = ", ".join(bare[:12]) + (f" (+{len(bare) - 12} more)" if len(bare) > 12 else "")
        grid.add_row("Hosts", f"{len(bare)}: {shown}")
    requests = sum(c.requests for c in work.runs if c.rule.runner == "curl")
    grid.add_row(
        "Captures",
        f"{len(work.captures)} images from "
        f"{len({id(f) for c in work.captures for f in c.all_findings})} findings",
    )
    tools = []
    if requests:
        tools.append(f"curl, up to {_plural(requests, 'request')}")
    loads = sum(1 for c in work.captures if c.rule.runner == "browser")
    tool_runs: dict[str, int] = {}
    for capture in work.tools:
        name = capture.values.get("argv", capture.rule.command or ["?"])[0]
        name = os.path.basename(str(name))
        tool_runs[name] = tool_runs.get(name, 0) + 1
    for name, count in tool_runs.items():
        tools.append(f"{name}, {_plural(count, 'run')}")
    if loads:
        tools.append(f"Chromium, {_plural(loads, 'page load')} (target hosts only)")
    if work.tls:
        runs = sum(len(c.ips) for c in work.tls)
        tools.append(f"testssl, {_plural(runs, 'run')} (one per IP, only the flags needed)")
    grid.add_row("Tools", "; ".join(tools) + ", one at a time, 1 s apart" if tools else "none")
    counts = {r: sum(1 for o in work.outcomes if o.result == r) for r in Result}
    grid.add_row(
        "Not captured",
        f"{counts[Result.MANUAL]} manual, {counts[Result.SKIPPED]} skipped, "
        f"{counts[Result.FAILED]} failed before sending",
    )
    for note in work.notes:
        grid.add_row("Note", Text(note))
    if work.ignored:
        grid.add_row("Ignored", f"{work.ignored} OK, NOT ASSESSED or filtered out")
    if existing:
        if settings.overwrite:
            action = "replaced (--overwrite)"
        else:
            action = "kept (--yes)" if settings.assume_yes else "you choose below"
        grid.add_row("Existing", f"{len(existing)} images already exist, {action}")
    minutes, seconds = divmod(int(work.estimate(settings)), 60)
    grid.add_row("Estimate", f"about {minutes}m {seconds:02d}s")
    grid.add_row("Output", str(settings.out_dir))
    console.print(Panel(grid, title="[bold]Pre-flight[/]", border_style="green4", expand=False))


def keep_existing(work: Plan, existing: list[Capture], settings: Settings) -> None:
    """--yes keeps existing images; otherwise ask once for all of them."""
    choice = "s"
    if not settings.assume_yes:
        choice = Prompt.ask(
            f"{len(existing)} images already exist. Overwrite, skip them or abort",
            choices=["o", "s", "a"],
            default="s",
            console=console,
        )
    if choice == "a":
        console.print("Aborted. Nothing was sent.")
        raise typer.Exit(1)
    if choice == "o":
        return
    for item in existing:
        work.captures.remove(item)
        work.outcomes += [
            Outcome(f, item.target, Result.SKIPPED, "image exists", item.path)
            for f in item.all_findings
        ]


def summary(outcomes: list[Outcome], settings: Settings) -> None:
    hosts = {o.target.host for o in outcomes}
    table = Table(header_style="bold green3", border_style="grey42", title_justify="left")
    if len(hosts) > 1:
        table.add_column("Host", no_wrap=True)
    for column in ("ID", "Level", "Title", "Result", "File"):
        table.add_column(column, overflow="fold")
    ordered = sorted(outcomes, key=lambda o: (o.target.host, o.finding.line))
    for item in ordered:
        result = Text(item.result.value, style=RESULT_STYLE[item.result])
        if item.reason:
            result.append(f": {item.reason}", style="grey70")
        files = "\n".join(_relative(f) for f in [item.file, *item.extra_files] if f) or "-"
        level = Text(item.finding.status.label, style=LEVEL_STYLE.get(item.finding.status, ""))
        row = [item.finding.finding_id, level, item.finding.title, result, files]
        if len(hosts) > 1:
            row.insert(0, item.target.host)
        table.add_row(*row)
    console.print()
    console.print(table)
    manual = [o for o in ordered if o.result == Result.MANUAL and o.finding.manual]
    if manual:
        console.print()
        console.print(Text("Manual steps", style="bold gold1"))
        for item in manual:
            console.print(Text(f"  {item.finding.finding_id}  {item.finding.title}", "bold"))
            for number, step in enumerate(item.finding.manual, start=1):
                console.print(f"    {number}. {step}", highlight=False)
    counts = {r: sum(1 for o in outcomes if o.result == r) for r in Result}
    line = Text()
    for index, result in enumerate(Result):
        if index:
            line.append(" | ", style="grey50")
        style = RESULT_STYLE[result] if counts[result] else "grey50"  # no alarm for 0 failed
        line.append(f"{counts[result]} {result.value}", style=style)
    console.print()
    console.print(line)


def _relative(path: Path | None) -> str:
    if path is None:
        return "-"
    try:
        return str(path.resolve().relative_to(Path.cwd()))
    except ValueError:
        return str(path)


# doctor


def _first_line(argv: list[str]) -> str | None:
    if shutil.which(argv[0]) is None:
        return None
    result = run_command(argv, 20)
    text = (result.stdout.decode("utf-8", "replace") + "\n" + result.stderr).strip()
    for line in text.splitlines():
        if line.strip():
            return line.strip()
    return "installed"


def _testssl() -> tuple[str | None, str | None]:
    for name in ("testssl", "testssl.sh"):
        path = shutil.which(name)
        if path:
            result = run_command([path, "--version"], 20)
            text = result.stdout.decode("utf-8", "replace") + result.stderr
            version = next(
                (part for part in text.split() if part[:1].isdigit() and "." in part), "installed"
            )
            return path, version
    return None, None


def _chromium() -> tuple[bool, str]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False, "Playwright not installed (pip install playwright)"
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(executable_path=chromium_path())
            version = browser.version
            browser.close()
        where = f" ({chromium_path()})" if chromium_path() else ""
        return True, f"Chromium {version}{where}"
    except Exception as exc:  # any launch failure is a doctor result, not a crash
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
        return False, (
            f"{first[:120]} (python -m playwright install chromium, or set "
            "EVIDENCEGOBLIN_CHROMIUM to a Chromium binary)"
        )


@app.command()
def doctor() -> None:
    """Check curl, testssl, nmap, SMB tools, Playwright with Chromium, and fonts."""
    banner()
    table = Table(header_style="bold green3", border_style="grey42")
    for column in ("Check", "Status", "Detail"):
        table.add_column(column, overflow="fold")

    def row(name: str, ok: bool, detail: str, needed_for: str = "") -> None:
        status = Text("ok", "bold green") if ok else Text("missing", "bold red")
        table.add_row(name, status, detail + (f" (needed for {needed_for})" if needed_for else ""))

    curl = _first_line(["curl", "--version"])
    curl = " ".join(curl.split()[:2]) if curl else None
    row("curl", curl is not None, curl or "sudo apt install curl", "" if curl else "every capture")
    path, version = _testssl()
    row(
        "testssl",
        path is not None,
        f"{path} {version}" if path else "sudo apt install testssl.sh",
        "TLS captures",
    )
    hexdump = shutil.which("hexdump")
    row("hexdump", hexdump is not None, hexdump or "sudo apt install bsdextrautils", "testssl")
    dns = next(
        (shutil.which(t) for t in ("dig", "host", "drill", "nslookup") if shutil.which(t)), None
    )
    row("dig or host", dns is not None, dns or "sudo apt install dnsutils", "testssl")
    nmap = _first_line(["nmap", "--version"])
    row("nmap", nmap is not None, nmap or "sudo apt install nmap", "PortGoblin captures")
    smb = find_tool("netexec") or find_tool("smbclient")
    row(
        "netexec or smbclient",
        smb is not None,
        smb or "sudo apt install netexec smbclient",
        "PortGoblin SMB sessions",
    )
    ok, detail = _chromium()
    row("Playwright and Chromium", ok, detail, "browser PoCs")
    for style in ("regular", "bold"):
        try:
            row(f"Font ({style})", True, font_path(style))
        except FileNotFoundError:
            row(f"Font ({style})", False, "sudo apt install fonts-dejavu-core", "every image")
    console.print(table)


# setup


@app.command()
def setup() -> None:
    """Download Chromium for the browser PoCs (Playwright's own copy)."""
    banner()
    console.print("Downloading Chromium for Playwright. This can take a few minutes.")
    result = subprocess.run(
        [sys.executable, "-m", "playwright", "install", "chromium"], check=False
    )
    if result.returncode != 0:
        fail("Chromium download failed; see the output above", code=1)
    console.print("Done. Run evidencegoblin doctor to check everything else.")


# rules


def _command_text(rule: Rule) -> str:
    if rule.kind in (MANUAL, SKIP):
        return "-"
    if rule.runner == "testssl":
        return "testssl --color 0 --warnings batch --quiet <flag> --ip <ip> <url>"
    if rule.runner == "browser":
        return "Chromium (Playwright)"
    if rule.runner == "exec":
        if not rule.command:
            return "netexec or smbclient, exactly as PortGoblin ran it"
        return " ".join(rule.command).replace("<<", "<").replace(">>", ">")
    if not rule.command and rule.runner == "curl":
        return "one command per library or URL, as Boxed says"
    url = rule.url.replace("<<", "<").replace(">>", ">")
    text = " ".join([*rule.command, url]).replace("<<", "<").replace(">>", ">")
    if rule.grep:
        flags = "-n -i -F" if rule.grep_ignore_case else "-n -F"
        text += f" | grep {flags} " + rule.grep.replace("<<", "<").replace(">>", ">")
    if rule.pipe == "xxd":
        text += " | xxd -l 64"
    if rule.pipe == "favicon":
        text += " | python3 (mmh3 hash)"
    return text


@app.command("rules")
def rules_command() -> None:
    """Every capture rule: ID prefix, title pattern, command and what gets boxed."""
    banner()
    table = Table(header_style="bold green3", border_style="grey42", show_lines=True)
    for column in ("Tool", "Prefix", "Title pattern", "Command", "Boxed"):
        table.add_column(column, overflow="fold")
    for rule in all_rules():
        tool = "ProbeGoblin" if rule.tool == "probegoblin" else "PortGoblin"
        table.add_row(tool, rule.prefix, rule.title, _command_text(rule), rule.describe)
    console.print(table)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
