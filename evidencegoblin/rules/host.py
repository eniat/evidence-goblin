"""HostGoblin: the made-up Host or X-Forwarded-Host header and where it comes back."""

from __future__ import annotations

from evidencegoblin.rules import Box, Rule

CANARY = "probegoblin.invalid"

RULES = [
    Rule(
        "HST",
        r"(?P<header>Host|X-Forwarded-Host) header reflected",
        "curl -s -D - with the made-up header; box the argument and every reflection",
        command=("curl", "-s", "-D", "-", "-H", f"<<header>>: {CANARY}"),
        arg_boxes=(f"<<header>>: {CANARY}",),
        boxes=(Box(r"(?i)probegoblin\.invalid", "reflected value", whole_line=False),),
    ),
]
