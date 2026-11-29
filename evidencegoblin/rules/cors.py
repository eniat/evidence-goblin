"""CORSGoblin: the probe Origin and the Access-Control-Allow-* lines it gets back.

The Origin header is never copied from the input file: it is rebuilt from the target host
as one of ProbeGoblin's four probe origins, and the one Observed names is chosen.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import HEADERS, Box, Rule, Unsupported, header_line

ACAO = header_line("access-control-allow-origin")
ACAC = header_line("access-control-allow-credentials")


def probe_origins(url: str) -> list[str]:
    parts = urlsplit(url)
    default = 443 if parts.scheme == "https" else 80
    netloc = (
        parts.hostname if (parts.port or default) == default else f"{parts.hostname}:{parts.port}"
    )
    return [
        "https://probegoblin.invalid",
        "null",
        f"https://{netloc}.probegoblin.invalid",
        f"https://probegoblin{netloc}",
    ]


def _origin(finding: Finding, target: Target) -> dict:
    probes = probe_origins(target.url)
    for line in finding.observed.lines:
        if line.strip().startswith("Origin: "):
            named = line.strip()[len("Origin: ") :].split(" -> ", 1)[0].strip()
            if named in probes:
                return {"origin": named, "origin_header": f"Origin: {named}"}
    if "wildcard" in finding.title or "status changes" in finding.title:
        return {"origin": probes[0], "origin_header": f"Origin: {probes[0]}"}
    raise Unsupported(Result.FAILED, "Observed names no ProbeGoblin probe origin")


def cors(title: str, describe: str, *boxes: Box) -> Rule:
    return Rule(
        "COR",
        title,
        describe,
        command=(*HEADERS, "-H", "<<origin_header>>"),
        arg_boxes=("<<origin_header>>",),
        values=_origin,
        boxes=boxes,
    )


RULES = [
    cors(
        r"CORS reflects any origin with credentials|CORS accepts the null origin with "
        r"credentials",
        "curl with the probe Origin; box it, the reflected ACAO and ACAC: true",
        Box(r"(?i)^access-control-allow-origin:\s*<<origin>>\s*$", "reflected origin"),
        Box(r"(?i)^access-control-allow-credentials:\s*true", "credentials true"),
    ),
    cors(
        r"CORS reflects any origin|CORS accepts the null origin|"
        r"CORS origin check can be bypassed with a crafted domain",
        "curl with the probe Origin; box it and the reflected ACAO (and ACAC if sent)",
        Box(r"(?i)^access-control-allow-origin:\s*<<origin>>\s*$", "reflected origin"),
        Box(ACAC, "credentials", required=False),
    ),
    cors(
        r"CORS allows any origin \(wildcard\)",
        "curl with the probe Origin; box the wildcard ACAO",
        Box(r"(?i)^access-control-allow-origin:\s*\*\s*$", "Access-Control-Allow-Origin: *"),
        Box(ACAC, "credentials", required=False),
    ),
    cors(
        "Reflected CORS response without Vary: Origin",
        "curl with the probe Origin; box the reflected ACAO and any Vary line",
        Box(r"(?i)^access-control-allow-origin:\s*<<origin>>\s*$", "reflected origin"),
        Box(header_line("vary"), "Vary", required=False),
    ),
    cors(
        "Response status changes with the Origin header",
        "curl with the probe Origin; box the status line",
        Box(r"^HTTP/\S+ \d{3}", "status line"),
    ),
]
