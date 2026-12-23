"""MethodsGoblin: what OPTIONS advertises. Only OPTIONS is ever sent."""

from __future__ import annotations

from evidencegoblin.rules import Box, Rule, listed_urls

RULES = [
    Rule(
        "MTH",
        "Risky methods advertised, not tested",
        "curl -s -i -X OPTIONS; box the Allow, Public, DAV and CORS methods lines",
        command=("curl", "-s", "-i", "-X", "OPTIONS"),
        urls="urls",
        values=listed_urls,
        boxes=(
            Box(
                r"(?i)^(?:allow|public|dav|access-control-allow-methods):",
                "Allow, Public, DAV or Access-Control-Allow-Methods",
                scope="all",
            ),
        ),
    ),
]
