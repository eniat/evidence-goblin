"""CookieGoblin: each cookie's Set-Cookie line, with the value blurred, remember me
checkboxes and password fields on login forms, and session tokens in URLs.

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


PASSWORD_FIELD = re.compile(r"Password field (\(no name\)|\S+?): ")
PASSWORD_INPUT = r"(?i)<input\b(?=[^>]*\btype\s*=\s*[\"']?password\b)"
TOKEN = re.compile(
    r"(?P<param>[A-Za-z_][\w-]*)=(?P<prefix>\S{4})\.\.\.\((?P<length>\d+) chars\) in "
    r"(?P<where>URL|redirect Location|link|form action|request made by the browser) on "
    r"(?P<page>https?://\S+)"
)
TOKEN_VALUE = r"[^&#\"' <>]"
MAX_PAGES = 3


def _password_fields(finding: Finding, _target: Target) -> dict:
    """The password inputs Observed lists, by name (or id); unnamed ones by their type."""
    items = []
    for name in dict.fromkeys(PASSWORD_FIELD.findall(finding.observed.text)):
        if name == "(no name)":
            items.append(PASSWORD_INPUT + r"[^>]*>")
        else:
            named = rf"(?=[^>]*\b(?:name|id)\s*=\s*[\"']?{re.escape(name)}(?![\w-]))"
            items.append(PASSWORD_INPUT + named + r"[^>]*>")
    if not items:
        raise Unsupported(Result.FAILED, "no password fields named in Observed")
    return {"items": items}


def _tokens(finding: Finding, _target: Target) -> dict:
    """Session tokens from lines such as 'jsessionid=A1B2...(32 chars) in link on <page>'. A
    token is found by its first 4 characters and length, as ProbeGoblin showed it; the
    parameter name is boxed and the value blurred, in the command and in the output."""
    found = [m.groupdict() for m in TOKEN.finditer(finding.observed.text)]
    if not found:
        raise Unsupported(Result.FAILED, "no session tokens listed in Observed")
    seen = [t for t in found if t["where"] != "request made by the browser"]
    if not seen:
        raise Unsupported(
            Result.MANUAL, "seen only in requests the browser made; check them in DevTools"
        )
    pages = list(dict.fromkeys(t["page"] for t in seen))[:MAX_PAGES]
    items, blur = [], []
    for token in seen:
        if token["page"] not in pages:
            continue
        name = rf"(?i:{re.escape(token['param'])})"
        rest = rf"{TOKEN_VALUE}{{{max(int(token['length']) - 4, 0)}}}(?!{TOKEN_VALUE})"
        value = re.escape(token["prefix"]) + rest
        items.append(rf"[;?&]({name})={value}")
        blur.append(rf"[;?&]{name}=({value})")
    in_output = any(t["where"] != "URL" for t in seen if t["page"] in pages)
    return {"pages": pages, "items": items, "blur": blur, "in_output": in_output}


def _token_seen(lines, values) -> str | None:
    """A token ProbeGoblin saw in a link, form or redirect must still be in a response; one
    in the page URL itself shows in the command."""
    if not values["in_output"] or any(line.boxes for line in lines):
        return None
    return "none of the listed tokens is in the responses now"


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
    Rule(
        "COO",
        "Password field allows autocomplete",
        "curl the page | grep -n -i -F password; box each listed password input",
        command=BODY,
        grep="password",
        grep_ignore_case=True,
        grep_reason="no password field in the page source (the form may be built by script)",
        http=False,
        values=_password_fields,
        boxes=(
            Box(
                "<<item>>",
                "listed password input",
                whole_line=False,
                scope="all",
                each="items",
                raw=True,
            ),
        ),
    ),
    Rule(
        "COO",
        "Session token in URL",
        "curl -s -D - each listed page (up to 3); box each token's name, blur its value",
        command=("curl", "-s", "-D", "-"),
        urls="pages",
        values=_tokens,
        boxes=(
            Box(
                "<<item>>",
                "session token",
                whole_line=False,
                scope="all",
                each="items",
                raw=True,
                required=False,
            ),
        ),
        verify=_token_seen,
    ),
]
