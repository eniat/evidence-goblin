"""GradeGoblin: the header grade sums up the other findings, which have their own images."""

from __future__ import annotations

from evidencegoblin.rules import SKIP, Rule

RULES = [
    Rule(
        "GRD",
        "Header grade",
        "no image: a grade made from the other findings, which have their own images",
        kind=SKIP,
        reason="a summary grade; the findings it is made from have their own images",
    ),
]
