"""CookieGoblin: each cookie's Set-Cookie line, with the value blurred, and remember me
checkboxes on login forms.

Findings about the same cookie on the same URL share one image.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, HEADERS, MANUAL, Box, Rule, Unsupported

REMEMBER = re.compile(r"^Checkbox (\S+)(?: labelled (['\"])(.+?)\2)? on a form")


def _remember(finding: Finding, _target: Target) -> dict:
    """The checkbox name ProbeGoblin found, or its label when it has no name."""
    found = REMEMBER.match(finding.observed.text)
    if not found:
        raise Unsupported(Result.FAILED, "no checkbox named in Observed")
    name, _, label = found.groups()
    if name != "(no name)":
        return {"needle": name}
    if label:
        return {"needle": label}
    raise Unsupported(Result.MANUAL, "the checkbox has no name or label; check the form")


COOKIE_TITLE = (
    r"(?:Session cookie|Cookie) (?P<name>\S+) "
    r"(?:without Secure|without HttpOnly|has an invalid SameSite value|"
    r"has SameSite=None without Secure|sent on cross-site requests \(SameSite=None\)|"
    r"without SameSite|is persistent|scoped to the parent domain|breaks its prefix rules|"
    r"set with different attributes)"
)

RULES = [
    Rule(
        "COO",
        "Cookies issued after login not assessed",
        "manual: needs a login, follow ProbeGoblin's manual steps",
        kind=MANUAL,
        reason="needs a login; follow the manual steps",
    ),
    Rule(
        "COO",
        COOKIE_TITLE,
        "manual: the cookie was set by JavaScript in the browser, curl cannot show it",
        kind=MANUAL,
        when=lambda f: any(step.startswith("Open ") for step in f.reproduce),
        reason="set by JavaScript in the browser; check it in DevTools",
    ),
    Rule(
        "COO",
        COOKIE_TITLE,
        "curl the URL that set the cookie; box its Set-Cookie line, blur the value",
        command=HEADERS,
        boxes=(Box(r"(?i)^set-cookie:\s*<<name>>=", "Set-Cookie for <<name>>"),),
        group="cookie <<name>> <<url>>",
        group_title="cookie <<name>>",
    ),
    Rule(
        "COO",
        "Remember me option on login form",
        "curl the page | grep -n -i -F '<checkbox name>'; box the checkbox",
        command=BODY,
        grep="<<needle>>",
        grep_ignore_case=True,
        grep_reason="<<needle>> is not in the page source (the form may be built by script)",
        http=False,
        values=_remember,
        boxes=(Box("(?i)<<needle>>", "checkbox <<needle>>", whole_line=False, scope="all"),),
    ),
]
