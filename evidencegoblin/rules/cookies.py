"""CookieGoblin: each cookie's Set-Cookie line, with the value blurred.

Findings about the same cookie on the same URL share one image.
"""

from __future__ import annotations

from evidencegoblin.rules import HEADERS, MANUAL, Box, Rule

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
]
