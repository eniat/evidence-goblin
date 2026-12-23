from __future__ import annotations

from pathlib import Path

from evidencegoblin.capture import CommandResult
from evidencegoblin.config import Settings
from evidencegoblin.models import Field, Finding, Status, Target

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = FIXTURES / "probegoblin_sample.txt"
URL = "https://app.example.com/"


def make_target(url: str = URL, **kwargs) -> Target:
    from urllib.parse import urlsplit

    kwargs.setdefault("ips", ["192.0.2.10"])
    return Target(url=url, host=urlsplit(url).hostname, **kwargs)


def make_finding(
    fid: str,
    title: str,
    url: str = URL,
    status: Status = Status.ISSUE,
    observed: str = "",
    reproduce: list[str] | None = None,
    line: int = 1,
) -> Finding:
    lines = observed.split("\n") if observed else []
    return Finding(
        tool="probegoblin",
        module="TestGoblin",
        finding_id=fid,
        title=title,
        status=status,
        line=line,
        url=url,
        observed=Field(lines, " ".join(lines)),
        reproduce=reproduce or [],
    )


def fast_settings(tmp_path: Path, **overrides) -> Settings:
    overrides.setdefault("request_gap", 0)
    return Settings(out_dir=tmp_path / "evidence", **overrides)


class FakeRunner:
    """Stands in for Runner: returns canned output per URL and records every argv."""

    def __init__(self, responses: dict[str, str], returncode: int = 0) -> None:
        self.responses = responses
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def curl(self, argv: list[str], max_bytes: int | None = None) -> CommandResult:
        self.calls.append(list(argv))
        text = self.responses.get(argv[-1], "")
        return CommandResult(list(argv), text.encode(), "", self.returncode)

    def testssl(self, argv: list[str]) -> CommandResult:
        self.calls.append(list(argv))
        ip = argv[argv.index("--ip") + 1] if "--ip" in argv else None
        text = self.responses.get(ip, self.responses.get(argv[-1], ""))
        return CommandResult(list(argv), text.encode(), "", self.returncode)

    def tool(self, argv: list[str], timeout: float) -> CommandResult:
        self.calls.append(list(argv))
        joined = " ".join(argv)
        text = next((v for k, v in self.responses.items() if k in joined), "")
        return CommandResult(list(argv), text.encode(), "", self.returncode)


def curl_sections(executor, capture):
    """(sections, findings not found, boxed text) of a capture that runs one command."""
    sections = executor.fetch(capture, [capture])
    missing, signature = executor.check(capture, sections)
    executor.finish(sections, capture.values.get("captions", []), [capture])
    return sections, missing, signature


def load_testssl(name: str) -> str:
    return (FIXTURES / "testssl" / f"{name}.txt").read_text(encoding="utf-8")


def http(status: str, *headers: str) -> str:
    return "\r\n".join([f"HTTP/2 {status}", *headers, "", ""])
