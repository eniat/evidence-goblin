"""CompressionGoblin: Content-Encoding on a request that offers gzip and br."""

from __future__ import annotations

from evidencegoblin.rules import HEADERS, Box, Rule, header_line

ACCEPT = "Accept-Encoding: gzip, br"

RULES = [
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
