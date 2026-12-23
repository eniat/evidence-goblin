"""HeaderGoblin: CSP, HSTS, X-Content-Type-Options, X-XSS-Protection, Referrer-Policy, and
site isolation against Spectre (COOP, COEP, CORP).

ProbeGoblin judged these on the response after redirects, so the rules follow redirects
(one request per hop, each shown, each checked against scope) and box in the last one.

A policy can come from a header or a <meta> tag. ProbeGoblin marks which with [header] or
[meta], but rich reads those as markup and drops them from saved output, so CSP rules try
the header first and fall back to the <meta> tag when no CSP header is there.

Two or more CSP or HSTS problems on one page arrive grouped as "Content-Security-Policy
weaknesses" or "Strict-Transport-Security weaknesses"; the group's image boxes the whole header.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, HEADERS, Box, Rule, Unsupported, header_line

CSP = "content-security-policy"
STS = "strict-transport-security"
CSP_TOKEN = r"(?i)^content-security-policy:.*?(?<![\w.*:/-])(<<item>>)(?![\w.-])"


def _csp_items(finding: Finding, _target: Target) -> dict:
    """Script sources named in Observed: 'Script sources include *, https:' and similar."""
    text = finding.observed.text
    for marker in ("Script sources include ", "Wildcard sources: ", "Allowlisted: "):
        if marker in text:
            listed = text.split(marker, 1)[1].split(" Policy: ", 1)[0]
            items = [re.sub(r"\s*\([^)]*\)$", "", item).strip() for item in listed.split(", ")]
            items = [item.split()[0] for item in items if item]
            if items:
                return {"items": items}
    raise Unsupported(Result.FAILED, "could not read the script sources from Observed")


def missing(title: str, header: str, label: str, when=None) -> Rule:
    return Rule(
        "HDR",
        title,
        f"curl the page following redirects; box the URL; {label} must be absent",
        command=HEADERS,
        follow=True,
        absent=((header_line(header), f"{label} is present now"),),
        values=lambda _f, _t: {"captions": [f"{label}: not set"]},
        when=when,
    )


def header(title: str, name: str, describe: str, fallback: Rule | None = None) -> Rule:
    return Rule(
        "HDR",
        title,
        f"curl the page following redirects; box the {describe} line",
        command=HEADERS,
        follow=True,
        boxes=(Box(header_line(name), describe),),
        fallback=fallback,
    )


def csp_token(title: str, token: str) -> Rule:
    return Rule(
        "HDR",
        title,
        f"curl the page following redirects; box {token} in the CSP header",
        command=HEADERS,
        follow=True,
        fallback=META_CSP,
        boxes=(Box(CSP_TOKEN.replace("<<item>>", re.escape(token)), token, whole_line=False),),
    )


def csp_listed(title: str) -> Rule:
    return Rule(
        "HDR",
        title,
        "curl the page following redirects; box each listed source in the CSP header",
        command=HEADERS,
        follow=True,
        fallback=META_CSP,
        values=_csp_items,
        boxes=(Box(CSP_TOKEN, "listed script source", whole_line=False, each="items"),),
    )


META_CSP = Rule(
    "HDR",
    "CSP directives ignored in meta policy",
    "curl the page body | grep -n -i -F content-security-policy; box the <meta> CSP tag",
    command=BODY,
    grep="content-security-policy",
    grep_ignore_case=True,
    http=False,
    boxes=(Box(r"(?i)<meta[^>]*content-security-policy[^>]*>", "<meta> CSP", whole_line=False),),
)

ISOLATION = re.compile(
    r"(Cross-Origin-(?:Opener|Embedder|Resource)-Policy) (?:(not set)|is ([^\s,]+))"
)


def _isolation(finding: Finding, _target: Target) -> dict:
    """The problems from '1. Cross-Origin-Opener-Policy not set', '2. ... is unsafe-none, not
    require-corp or credentialless'. A header with a wrong value is boxed; a missing one cannot
    be shown, so it is checked to be absent and captioned."""
    wrong, missing = {}, []
    for name, unset, value in ISOLATION.findall(finding.observed.text):
        if unset:
            missing.append(name)
        else:
            wrong[name] = rf"(?i)^{re.escape(name)}:\s*{re.escape(value)}(?![\w-])"
    if not wrong and not missing:
        raise Unsupported(Result.FAILED, "no COOP, COEP or CORP problems listed in Observed")
    captions = [f"{name}: not set" for name in missing]
    return {"items": list(wrong.values()), "wrong": wrong, "missing": missing, "captions": captions}


def _isolation_now(lines, values) -> str | None:
    """In the last response: missing headers still missing, wrong values still wrong."""
    starts = [i for i, line in enumerate(lines) if re.match(r"^HTTP/\S+ \d{3}", line.text)]
    last = lines[starts[-1] :] if starts else lines
    for name in values["missing"]:
        if any(line.text.lower().startswith(name.lower() + ":") for line in last):
            return f"{name} is set now"
    for name, pattern in values["wrong"].items():
        if not any(re.search(pattern, line.text) for line in last):
            return f"{name} no longer has the value ProbeGoblin saw"
    return None


RULES = [
    Rule(
        "HDR",
        "Content-Security-Policy not enforced",
        "curl the page following redirects; box the Report-Only header",
        command=HEADERS,
        follow=True,
        when=lambda f: f.observed.text.startswith("Report-Only only"),
        boxes=(Box(header_line(f"{CSP}-report-only"), "Content-Security-Policy-Report-Only"),),
        absent=((header_line(CSP), "an enforced Content-Security-Policy is present now"),),
    ),
    missing(
        "Content-Security-Policy not enforced",
        CSP,
        "Content-Security-Policy",
    ),
    META_CSP,
    csp_token("CSP allows inline scripts", "'unsafe-inline'"),
    csp_token("CSP allows eval", "'unsafe-eval'"),
    csp_listed("CSP allows scripts from any host or scheme"),
    csp_listed("CSP allows wildcard subdomains for scripts"),
    csp_listed("CSP allowlists hosts with known bypasses"),
    header(
        r"CSP does not restrict scripts|CSP object-src is not 'none'|CSP has no base-uri|"
        r"CSP has duplicate directives|Multiple enforced CSP policies|"
        r"Content-Security-Policy weaknesses",
        CSP,
        "Content-Security-Policy",
        fallback=META_CSP,
    ),
    header("HSTS sent over plain HTTP", STS, "Strict-Transport-Security"),
    missing("Strict-Transport-Security not set", STS, "Strict-Transport-Security"),
    header(
        "Multiple HSTS headers|HSTS header is invalid|HSTS without includeSubDomains|"
        "Strict-Transport-Security weaknesses",
        STS,
        "Strict-Transport-Security",
    ),
    Rule(
        "HDR",
        "HSTS max-age is 0|HSTS max-age below one year",
        "curl the page following redirects; box the max-age value",
        command=HEADERS,
        follow=True,
        boxes=(
            Box(
                r"(?i)^strict-transport-security:.*?\b(max-age\s*=\s*\"?\d+\"?)",
                "max-age",
                whole_line=False,
            ),
        ),
    ),
    missing("X-Content-Type-Options not set", "x-content-type-options", "X-Content-Type-Options"),
    header(
        "X-Content-Type-Options has an unexpected value",
        "x-content-type-options",
        "X-Content-Type-Options",
    ),
    header("Deprecated X-XSS-Protection filter enabled", "x-xss-protection", "X-XSS-Protection"),
    missing("Referrer-Policy not set", "referrer-policy", "Referrer-Policy"),
    header(
        "Referrer-Policy value not recognised|"
        "Referrer-Policy (?:unsafe-url|no-referrer-when-downgrade)",
        "referrer-policy",
        "Referrer-Policy",
    ),
    missing(
        "Permissions-Policy header",
        "permissions-policy",
        "Permissions-Policy",
        when=lambda f: "not set" in f.observed.text,
    ),
    header("Permissions-Policy header", "permissions-policy", "Permissions-Policy"),
    Rule(
        "HDR",
        "Cross-origin and permissions headers",
        "curl the page following redirects; box whichever of the four headers are set",
        command=HEADERS,
        follow=True,
        boxes=tuple(
            Box(header_line(name), name, required=False)
            for name in (
                "permissions-policy",
                "cross-origin-opener-policy",
                "cross-origin-resource-policy",
                "cross-origin-embedder-policy",
            )
        ),
    ),
    Rule(
        "HDR",
        "Insufficient site isolation against Spectre",
        "curl the page following redirects; box COOP, COEP or CORP with a wrong value, "
        "caption the missing ones",
        command=HEADERS,
        follow=True,
        values=_isolation,
        boxes=(Box("<<item>>", "isolation header", raw=True, each="items", required=False),),
        verify=_isolation_now,
    ),
]
