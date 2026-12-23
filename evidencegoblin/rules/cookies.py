"""CookieGoblin: each cookie's Set-Cookie line, with the value blurred, remember me
checkboxes and password fields on login forms, and session tokens in URLs.

Findings about the same cookie on the same URL share one image.
"""

from __future__ import annotations

import re
from dataclasses import replace

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.render import merge
from evidencegoblin.rules import (
    BODY,
    HEADERS,
    MANUAL,
    SKIP,
    Box,
    Rule,
    Unsupported,
    observed_text,
    per_url,
)

REMEMBER = re.compile(r"^Checkbox (\S+)(?: labelled (['\"])(.+?)\2)? on a form")


def _remember(finding: Finding, _target: Target) -> dict:
    """The checkbox name ProbeGoblin found, or its label when it has no name, on each page."""
    listed = per_url(finding)
    if len(listed) == 1:
        return {"url": listed[0][0], **_checkbox(listed[0][1])}
    parts = []
    for url, text in listed[:MAX_PAGES]:
        parts.append(
            {"part": url, "rule": REMEMBER_PART, "values": {"url": url, **_checkbox(text)}}
        )
    return {"parts": parts + left_over(listed[MAX_PAGES:])}


def left_over(listed: list[tuple[str, str]]) -> list[dict]:
    """The outcome for listed URLs over the limit shown."""
    if not listed:
        return []
    names = ", ".join(url for url, _ in listed)
    reason = f"not captured, the first {MAX_PAGES} are shown: {names}"
    return [{"part": "other pages", "rule": MORE_PAGES, "values": {"reason": reason}}]


def _checkbox(text: str) -> dict:
    found = REMEMBER.match(text)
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
    listed = per_url(finding)
    if len(listed) == 1:
        return {"url": listed[0][0], "items": _password_inputs(listed[0][1])}
    parts = []
    for url, text in listed[:MAX_PAGES]:
        values = {"url": url, "items": _password_inputs(text)}
        parts.append({"part": url, "rule": PASSWORD_PART, "values": values})
    return {"parts": parts + left_over(listed[MAX_PAGES:])}


def _password_inputs(text: str) -> list[str]:
    items = []
    for name in dict.fromkeys(PASSWORD_FIELD.findall(text)):
        if name == "(no name)":
            items.append(PASSWORD_INPUT + r"[^>]*>")
        else:
            named = rf"(?=[^>]*\b(?:name|id)\s*=\s*[\"']?{re.escape(name)}(?![\w-]))"
            items.append(PASSWORD_INPUT + named + r"[^>]*>")
    if not items:
        raise Unsupported(Result.FAILED, "no password fields named in Observed")
    return items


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


# "Session cookies with missing or weak attributes" (ProbeGoblin 0.1.5): a line per cookie,
# "sid (session cookie): no Secure, persistent (365 days)", and a Reproduce command per cookie.
# What is there is boxed on the cookie's Set-Cookie line; what is missing is captioned.
COOKIE_LINE = re.compile(
    r"(?:^|\s)(?P<name>[^\s:=;,]+)(?: \([^()]* cookie\))?: "
    r"(?P<problems>(?:no Secure|no HttpOnly|invalid SameSite value|SameSite=None|no SameSite|"
    r"persistent|scoped to the parent domain|breaks its prefix rules|"
    r"set with different attributes).*?)(?=\s(?P=name)=)"
)
ATTRIBUTES = [  # problem, the attribute on the line, whether the line must have it
    ("no Secure", r"(?i);\s*(secure)\s*(?:;|$)", False),
    ("no HttpOnly", r"(?i);\s*(httponly)\s*(?:;|$)", False),
    ("no SameSite", r"(?i);\s*(samesite\s*=[^;]*)", False),
    ("SameSite=None", r"(?i);\s*(samesite\s*=\s*none)", True),
    ("invalid SameSite value", r"(?i);\s*(samesite\s*=[^;]*)", True),
    ("persistent", r"(?i);\s*((?:max-age|expires)\s*=[^;]*)", True),
    ("scoped to the parent domain", r"(?i);\s*(domain\s*=[^;]*)", True),
    ("breaks its prefix rules", r"(?i)^set-cookie:\s*(__(?:Host|Secure)-[^=]*)", True),
    ("set with different attributes", r"(?i)^set-cookie:[^;]*;\s*(\S.*)$", True),
]


def _cookie_parts(finding: Finding, _target: Target) -> dict:
    """One part per cookie: its own page, and the problems ProbeGoblin lists for it."""
    text = observed_text(finding)
    pages, by_hand = {}, set()
    for step in finding.reproduce:
        if found := re.search(r"set-cookie: ([^\s'\"=]+)=", step):
            address = re.search(r"https?://[^\s'\"]+", step)
            pages[found.group(1)] = address.group(0) if address else finding.url
        elif found := re.search(r"> Cookies > (\S+)$", step):
            by_hand.add(found.group(1))
    parts = []
    for match in COOKIE_LINE.finditer(text):
        name, problems = match.group("name"), match.group("problems")
        wanted = [p for p, _, _ in ATTRIBUTES if re.search(rf"(?:^|, ){re.escape(p)}", problems)]
        if name in by_hand and name not in pages:
            reason = "set by JavaScript in the browser; check it in DevTools"
            parts.append({"part": name, "rule": BY_SCRIPT, "values": {"reason": reason}})
            continue
        values = {"url": pages.get(name, finding.url), "name": name, "problems": wanted}
        rule = COOKIE_PART
        if "set with different attributes" in wanted:  # on different pages, so show those
            found = re.match(r".*?\bSet on: ((?:https?://[^\s,]+(?:, )?)+)", text[match.end() :])
            listed = re.findall(r"https?://[^\s,]+", found.group(1)) if found else []
            listed = [re.sub(r";[^/?#]*", "", url) for url in listed]  # no ;jsessionid=
            values["urls"] = list(dict.fromkeys([values["url"], *listed]))[:MAX_PAGES]
            rule = COOKIE_PAGES_PART
        parts.append({"part": name, "rule": rule, "values": values})
    if not parts:
        raise Unsupported(Result.FAILED, "no cookies listed in Observed")
    return {"parts": parts}


def _cookie_now(lines, values) -> str | None:
    """Which of the cookie's problems its Set-Cookie lines still show."""
    name = re.escape(values["name"])
    found = [line for line in lines if re.match(rf"(?i)set-cookie:\s*{name}=", line.text)]
    if not found:
        return f"the response does not set {values['name']} now"
    still, boxes = [], []
    for problem, pattern, there in ATTRIBUTES:
        if problem not in values["problems"]:
            continue
        hits = [(line, m.span(1)) for line in found if (m := re.search(pattern, line.text))]
        shown = len(hits) < len(found) if not there else bool(hits)
        if problem == "set with different attributes":
            shown = len({line.text.split(";", 1)[-1] for line in found}) > 1
        if not shown:
            values["gone"].append(problem)
            continue
        still.append(problem)
        boxes += hits if there else []
    if not still:
        return f"no longer reported: {', '.join(values['gone'])}"
    for line, span in boxes:
        line.boxes = merge([*line.boxes, span])
    absent = [p for p in still if p.startswith("no ")]
    values["captions"] = [f"{values['name']}: {', '.join(absent)}"] if absent else []
    return None


COOKIE_TITLE = (
    r"(?:Session cookie|Cookie) (?P<name>\S+) "
    r"(?:without Secure|without HttpOnly|has an invalid SameSite value|"
    r"has SameSite=None without Secure|sent on cross-site requests \(SameSite=None\)|"
    r"without SameSite|is persistent|scoped to the parent domain|breaks its prefix rules|"
    r"set with different attributes)"
)

COOKIE_PART = Rule(
    "COO",
    "",
    "one cookie's Set-Cookie line",
    command=HEADERS,
    boxes=(Box(r"(?i)^set-cookie:\s*(<<name>>)=", "Set-Cookie for <<name>>", whole_line=False),),
    verify=_cookie_now,
)
COOKIE_PAGES_PART = replace(
    COOKIE_PART,
    urls="urls",
    boxes=tuple(replace(box, scope="all") for box in COOKIE_PART.boxes),
)
BY_SCRIPT = Rule("COO", "", "manual: set by JavaScript", kind=MANUAL)
MORE_PAGES = Rule("COO", "", f"skipped: over the {MAX_PAGES} pages shown per finding", kind=SKIP)
REMEMBER_PART = Rule(
    "COO",
    "Remember me option on login form",
    "curl each listed page (up to 3) | grep -n -i -F '<checkbox name>'; box the checkbox",
    command=BODY,
    grep="<<needle>>",
    grep_ignore_case=True,
    grep_reason="<<needle>> is not in the page source (the form may be built by script)",
    http=False,
    values=_remember,
    boxes=(Box("(?i)<<needle>>", "checkbox <<needle>>", whole_line=False, scope="all"),),
)
PASSWORD_PART = Rule(
    "COO",
    "Password field allows autocomplete",
    "curl each listed page (up to 3) | grep -n -i -F password; box each listed password input",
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
)

RULES = [
    Rule(
        "COO",
        "(?:Session|Other) cookies with missing or weak attributes",
        "curl the URL that set each cookie; box its name and the weak attributes, caption the "
        "missing ones, blur the value",
        values=_cookie_parts,
    ),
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
    REMEMBER_PART,
    PASSWORD_PART,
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
