"""Builds probegoblin_013_sample.txt and .json: one target in ProbeGoblin 0.1.3's formats.

- The findings added in 0.1.0: password autocomplete, session tokens in URLs, Basic and Digest
  authentication over plain HTTP, site isolation against Spectre, and the header grade.
- Secrets grouped per kind and place (0.1.2): one Observed line per value, "and N more".
- JavaScript libraries as one "Outdated JavaScript libraries" finding (0.1.3): a library line,
  indented advisory lines and "and N more" per library, and one Reproduce command per
  library. The JSON adds the finding's "markdown" table and JSGoblin's CVE table.

The text is saved at 100 columns, so long lines wrap as ProbeGoblin's --save wraps them. Run
from the repository root to regenerate:

    python tests/fixtures/make_probegoblin_013_sample.py
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from make_probegoblin_estate_sample import document
from make_probegoblin_estate_sample import finding as json_finding
from make_probegoblin_estate_sample import target as json_target
from make_probegoblin_sample import WIDTH, finding, module, panel
from rich.console import Console

APP = "https://app.example.com/"
JQUERY = APP + "static/js/jquery.min.js"
LODASH = "https://cdn.example.net/lodash/4.17.15/lodash.min.js"
MOMENT = APP + "static/js/moment.min.js"
HANDLEBARS = APP + "static/js/handlebars.min.js"
BOOTSTRAP = APP + "lib/bootstrap/4.6.0/js/bootstrap.min.js"
BANNER = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */"
LODASH_TEXT = "var VERSION = '4.17.15';"
HANDLEBARS_TEXT = 'Handlebars.VERSION="4.7.7"'
# The file the tests serve for moment.min.js; its SHA-1 is the one ProbeGoblin matched.
MOMENT_BODY = "//! moment.js\n//! version : 2.29.1\n!function(e,t){}(this);\n"
MOMENT_SHA1 = hashlib.sha1(MOMENT_BODY.encode(), usedforsecurity=False).hexdigest()
CONSOLE = (
    "Open {page} in a private window with extensions off and run in the DevTools console (top "
    "frame selected): {expr} (typeof {detect} should not be 'undefined')"
)
LONG_PAGE = APP + "account/settings/notifications/preferences?tab=email&view=full&sort=newest"
LONG_API = APP + "api/v2/customers/00000000-0000-0000-0000-000000000042/payment-methods/default"
LIBRARIES = "\n".join(
    [
        "jQuery 1.12.4 in /static/js/jquery.min.js (latest 3.7.1, fixed in 3.5.0)",
        "  CVE-2020-11022  MEDIUM 6.1  Passing HTML from untrusted sources to jQuery's DOM "
        "manipulation methods may execute untrusted code",
        "  CVE-2020-11023  MEDIUM 6.1  Passing HTML containing option elements may execute "
        "untrusted code",
        "  CVE-2019-11358  MEDIUM 6.1  Prototype pollution in jQuery.extend",
        "  and 2 more (see the JavaScript library CVEs table)",
        f"Lodash 4.17.15 in {LODASH} (latest 4.17.21, fixed in 4.17.21)",
        "  CVE-2021-23337  HIGH 7.2  Command injection via template",
        "  GHSA-29mw-wpgm-hmr9  MEDIUM 5.3  Regular expression denial of service in toNumber",
        "Moment.js 2.29.1 in /static/js/moment.min.js (latest 2.30.1, fixed in 2.29.4)",
        "  CVE-2022-31129  HIGH 7.5  Inefficient parsing algorithm in string-to-date parsing",
        "AngularJS 1.8.2 in / (latest 1.8.3, end of life)",
        "  No CVE (RetireJS)  LOW  Regular expression denial of service in angular.copy",
        "Handlebars 4.7.7 in /static/js/handlebars.min.js (latest 4.7.8, no known CVEs)",
        "Bootstrap 4.6.0 in /lib/bootstrap/4.6.0/js/bootstrap.min.js (latest 5.3.3, no known "
        "CVEs, version unconfirmed)",
    ]
)
LIBRARY_STEPS = [
    f"curl -s '{JQUERY}' | grep -oF '{BANNER}'",
    f"curl -s '{LODASH}' | grep -oF \"{LODASH_TEXT}\"",
    f"curl -s '{MOMENT}' | sha1sum  # expect {MOMENT_SHA1}",
    CONSOLE.format(page=APP, expr="angular.version.full", detect="angular"),
    f"curl -s '{HANDLEBARS}' | grep -oF '{HANDLEBARS_TEXT}'",
    f"curl -s '{BOOTSTRAP}' | head -c 400",
]
MARKDOWN = (
    "| Library | Version | File | Facts | Advisory | Level |\n"
    "|---|---|---|---|---|---|\n"
    "| jQuery | 1.12.4 | /static/js/jquery.min.js | latest 3.7.1, fixed in 3.5.0 "
    "| CVE-2020-11022 | MEDIUM |\n"
)
CVE_TABLE = {
    "title": "JavaScript library CVEs",
    "columns": ["Library", "Advisory", "Level", "CVSS", "Fixed in"],
    "rows": [["jQuery 1.12.4", "CVE-2020-11022", "MEDIUM", "6.1", "3.5.0"]],
    "caption": None,
}

# (module, status as the save prints it, json status, id, title, fields)
FINDINGS = [
    (
        "CookieGoblin",
        "medium",
        "medium",
        "COO-001",
        "Session token in URL",
        {
            "url": APP,
            "observed": "\n".join(
                [
                    f"jsessionid=8F3A...(32 chars) in link on {APP}",
                    f"jsessionid=8F3A...(32 chars) in redirect Location on {LONG_PAGE}",
                    f"PHPSESSID=q1w2...(26 chars) in form action on {APP}checkout",
                    f"sid=Zx9Y...(24 chars) in request made by the browser on {APP}",
                    f"jsessionid=8F3A...(32 chars) in link on {APP}catalog",
                    "and 2 more",
                ]
            ),
            "why": "A session token in a URL leaks through logs, history and Referer headers.",
            "reproduce": [
                f"curl -s -D - '{APP}' | grep -oiE \"[;?&](jsessionid|phpsessid|"
                'aspsessionid[a-z]*|sessionid|session_id|sessid|sid|cfid|cftoken)=[^&#\\"\' <>]+"'
            ],
        },
    ),
    (
        "CookieGoblin",
        "info",
        "info",
        "COO-002",
        "Password field allows autocomplete",
        {
            "url": APP + "login",
            "observed": "Password field password: no autocomplete\nPassword field confirm: "
            'autocomplete="on" (form autocomplete="on")',
            "why": "A browser may store the password on a shared computer.",
            "reproduce": [f"curl -s '{APP}login' | grep -ioE '<input[^>]*type=.?password[^>]*>'"],
        },
    ),
    (
        "RedirectGoblin",
        "high",
        "high",
        "RED-001",
        "Basic authentication over unencrypted HTTP",
        {
            "url": "http://app.example.com/admin/",
            "observed": "401 with WWW-Authenticate: Basic on http://app.example.com/admin/, "
            "http://app.example.com/reports/, http://app.example.com/backup/, "
            "http://app.example.com/status/, http://app.example.com/metrics/, and 3 more",
            "why": "Basic credentials cross the network in the clear, base64 encoded.",
            "reproduce": ["curl -sI 'http://app.example.com/admin/' | grep -i '^www-authenticate'"],
        },
    ),
    (
        "RedirectGoblin",
        "medium",
        "medium",
        "RED-002",
        "Digest authentication over unencrypted HTTP",
        {
            "url": "http://app.example.com/dav/",
            "observed": "401 with WWW-Authenticate: Digest on http://app.example.com/dav/",
            "why": "Digest exchanges can be captured and cracked offline.",
            "reproduce": ["curl -sI 'http://app.example.com/dav/' | grep -i '^www-authenticate'"],
        },
    ),
    (
        "HeaderGoblin",
        "low",
        "low",
        "HDR-001",
        "Insufficient site isolation against Spectre",
        {
            "url": APP,
            "observed": "1. Cross-Origin-Opener-Policy not set\n2. Cross-Origin-Embedder-Policy "
            "is unsafe-none, not require-corp or credentialless\n3. "
            "Cross-Origin-Resource-Policy not set",
            "why": "Without these headers the page shares a process with other sites.",
            "reproduce": [
                f"curl -sI -L '{APP}' | grep -iE '^cross-origin-(opener|embedder|resource)-policy'"
            ],
        },
    ),
    (
        "GradeGoblin",
        "observation",
        "observation",
        "GRD-001",
        "Header grade",
        {
            "url": APP,
            "observed": "Grade C (55/100): CSP not enforced, HSTS max-age below one year",
            "why": "A summary of the header findings.",
        },
    ),
    (
        "LeakGoblin",
        "high",
        "high",
        "LEK-001",
        "JWT in headers",
        {
            "url": APP + "api/session",
            "observed": "\n".join(
                [
                    f"JWT eyJh...(164 chars) in X-Auth-Token header on {APP}api/session",
                    f"JWT eyJh...(171 chars) in X-Refresh-Token header on {APP}api/session",
                    f"JWT eyJh...(164 chars) in X-Auth-Token header on {APP}api/profile",
                    f"JWT eyJh...(158 chars) in X-Auth-Token header on {LONG_API}",
                    f"JWT eyJh...(160 chars) in X-Auth-Token header on {APP}api/orders",
                    "and 6 more on other URLs",
                ]
            ),
            "why": "A token in a response can be replayed by anyone who sees it.",
            "reproduce": [f"curl -s -o /dev/null -D - '{APP}api/session'"],
        },
    ),
    (
        "LeakGoblin",
        "high",
        "high",
        "LEK-002",
        "AWS access key ID in JavaScript",
        {
            "url": APP + "static/js/app.js",
            "observed": "\n".join(
                [
                    f"AWS access key ID AKIA...(20 chars) in line 12 on {APP}static/js/app.js",
                    f"AWS access key ID AKIA...(20 chars) in line 40 on {APP}static/js/app.js",
                    f"AWS access key ID ASIA...(20 chars) in line 3 on {APP}static/js/vendor.js",
                ]
            ),
            "why": "A cloud key in public JavaScript can be used by anyone.",
            "reproduce": [f"curl -s '{APP}static/js/app.js' | grep -n 'AKIA'"],
        },
    ),
    (
        "JSGoblin",
        "high",
        "high",
        "JS-001",
        "Outdated JavaScript libraries",
        {
            "url": APP,
            "observed": LIBRARIES,
            "why": "Old library versions miss security fixes; some have published advisories.",
            "reproduce": LIBRARY_STEPS,
        },
    ),
]
COUNTS = {
    "CookieGoblin": "1 medium | 1 info",
    "RedirectGoblin": "1 high | 1 medium",
    "HeaderGoblin": "1 low",
    "GradeGoblin": "1 observation",
    "LeakGoblin": "2 high",
    "JSGoblin": "1 high",
}


def save() -> str:
    console = Console(record=True, width=WIDTH, highlight=False, color_system=None)
    console.print()
    console.print("                    ProbeGoblin 0.1.3 | Poking around where it matters")
    console.print()
    panel(
        console,
        "app.example.com",
        [
            ("Target", APP),
            ("Resolved", "192.0.2.10"),
            ("Requests", "88 sent | 3 pages browsed | 0 blocked | 1m 05s"),
            ("Results", "4 high | 2 medium | 1 low | 1 info | 1 observation"),
        ],
    )
    current = None
    for name, status, _json_status, fid, title, fields in FINDINGS:
        if name != current:
            module(console, name, COUNTS[name])
            current = name
        finding(console, status, fid, title, **fields)
    console.print()
    console.print("1 target poked")
    console.print("Evidence gathering is over to you.")
    return console.export_text(clear=False)


def results() -> list[dict]:
    modules: dict[str, list[dict]] = {}
    for name, _status, json_status, fid, title, fields in FINDINGS:
        extra = {k: v for k, v in fields.items() if k in ("why", "reproduce")}
        extra.setdefault("reproduce", [])
        item = json_finding(
            name, fid, title, json_status, fields["url"], fields["observed"], **extra
        )
        if title == "Outdated JavaScript libraries":
            item["markdown"] = MARKDOWN
        modules.setdefault(name, []).append(item)
    items = [json_target(APP, "app.example.com", ["192.0.2.10"], modules)]
    for module_item in items[0]["modules"]:
        if module_item["module"] == "JSGoblin":
            module_item["tables"] = [CVE_TABLE]
    return items


if __name__ == "__main__":
    here = Path(__file__).parent
    (here / "probegoblin_013_sample.txt").write_text(save(), encoding="utf-8")
    (here / "probegoblin_013_sample.json").write_text(document(results()), encoding="utf-8")
    print(f"wrote {here / 'probegoblin_013_sample.txt'} and .json")
