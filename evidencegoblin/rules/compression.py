"""CompressionGoblin: Content-Encoding on a request that offers gzip and br.

From ProbeGoblin 0.1.5 the BREACH finding names the secret and its page, so that image also
shows the secret in the compressed page, with its value blurred."""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import HEADERS, Box, Rule, header_line, observed_text

ACCEPT = "Accept-Encoding: gzip, br"
TOKEN = re.compile(r"contains a secret token \((?:meta|form field) (\S+)\): (https?://\S+)")


def _token(finding: Finding, _target: Target) -> dict:
    """The first secret listed; its tag is found by name, and the value is blurred."""
    name, url = TOKEN.search(observed_text(finding)).groups()
    tag = rf"<(?:input|meta)\b(?=[^>]*\bname=[\"']?{re.escape(name)}\b)"
    value = r"[^>]*\b(?:value|content)=[\"']([^\"']+)"
    return {"url": url, "name": name, "blur": [rf"(?i){tag}{value}"]}


RULES = [
    Rule(
        "CMP",
        "BREACH conditions may be present",
        "curl --compressed the page with the secret; box Content-Encoding and the secret's name, "
        "blur its value",
        command=("curl", "-s", "-i", "--compressed"),
        when=lambda f: TOKEN.search(observed_text(f)) is not None,
        values=_token,
        body_lines=3,
        boxes=(
            Box(header_line("content-encoding"), "Content-Encoding"),
            Box(r"(?i)\bname=[\"']?(<<name>>)\b", "secret <<name>>", whole_line=False),
        ),
    ),
    Rule(
        "CMP",
        r"HTTP compression enabled \((?P<encoding>[^)]+)\)|BREACH conditions may be present",
        "curl with Accept-Encoding: gzip, br; box that argument and the Content-Encoding line",
        command=(*HEADERS, "-H", ACCEPT),
        arg_boxes=(ACCEPT,),
        boxes=(Box(header_line("content-encoding"), "Content-Encoding"),),
        group="compression <<url>>",
        group_title="HTTP compression",
    ),
]
