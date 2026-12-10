"""Builds probegoblin_verified_sample.txt and .json: one target from a ProbeGoblin that checks
each JS library version a second time, and reports BEAST as one finding with its CBC ciphers.

Library findings have "Matched in <file>: <text>" (a banner or code signature exactly as it is
on one line of the file, or "SHA-1 <hex>" for a file hash), then "Unconfirmed:", "Confirmed:"
and "Not confirmed:" lines, before any advisory lines. A version that could not be confirmed is
MANUAL CHECK, and its Why names the level it would have had. The text uses the same rich
layout as make_probegoblin_sample.py; the JSON holds the same findings. Run from the
repository root to regenerate:

    python tests/fixtures/make_probegoblin_verified_sample.py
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
JQUERY = "https://app.example.com/static/js/jquery.min.js"
VENDOR = "https://app.example.com/static/js/vendor.bundle.js"
HANDLEBARS = "https://app.example.com/static/js/handlebars.runtime.min.js"
MOMENT = "https://app.example.com/static/js/moment.min.js"
BOOTSTRAP = "https://app.example.com/lib/bootstrap/4.6.0/js/bootstrap.min.js"
BANNER = "/*! jQuery v1.12.4 | (c) jQuery Foundation | jquery.org/license */"
LODASH = "var VERSION = '4.17.15';"
SIGNATURE = (
    'Handlebars.VERSION="4.0.11",Handlebars.COMPILER_REVISION=7,'
    'Handlebars.REVISION_CHANGES={1:"<=1.0.rc.2",2:"==1.0.0-rc.3",3:"==1.0.0-rc.4"}'
)
# The file the tests serve for moment.min.js; its SHA-1 is the one ProbeGoblin matched.
MOMENT_BODY = "//! moment.js\n//! version : 2.29.1\n!function(e,t){}(this);\n"
MOMENT_SHA1 = hashlib.sha1(MOMENT_BODY.encode(), usedforsecurity=False).hexdigest()
VULN_WHY = (
    "The detected version is inside the published affected range. Whether each issue is "
    "exploitable depends on how the library is used. Rated from the highest CVSS score or "
    "advisory severity listed."
)
NOT_RAISED = (
    " Not raised at HIGH because the detection could not be reproduced on a second check. "
    "Confirm the version with the reproduce steps; if it matches, report at HIGH."
)
OLD_WHY = (
    "No known vulnerability matched, but older releases miss fixes and stop receiving security "
    "updates."
)
CONSOLE = (
    "Open {page} in a private window with extensions off and run in the DevTools console (top "
    "frame selected): {expr} (typeof {detect} should not be 'undefined')"
)
BEAST_SSL3 = "ECDHE-RSA-AES256-SHA DHE-RSA-AES256-SHA AES256-SHA DES-CBC3-SHA EXP-RC2-CBC-MD5"
BEAST_TLS1 = "ECDHE-RSA-AES128-SHA AES128-SHA CAMELLIA128-SHA IDEA-CBC-SHA EDH-RSA-DES-CBC3-SHA"

# (module, status as the save prints it, json status, id, title, fields)
FINDINGS = [
    (
        "JSGoblin",
        "high",
        "high",
        "JS-001",
        "jQuery 1.12.4 has known vulnerabilities",
        {
            "url": JQUERY,
            "observed": "Detected by version banner\n"
            f"Matched in {JQUERY}: {BANNER}\n"
            f"Confirmed: Version banner found again: {BANNER}\n"
            "CVE-2020-11022  CVSS 6.1  affected >=1.2 <3.5.0  fixed in 3.5.0  EPSS 0.012  osv\n"
            "    Passing HTML from untrusted sources to jQuery's DOM manipulation methods may "
            "execute untrusted code.\n"
            "CVE-2019-11358  CVSS 6.1  affected <3.4.0  fixed in 3.4.0  osv",
            "why": VULN_WHY,
            "reproduce": [f"curl -s '{JQUERY}' | grep -oF '{BANNER}'"],
        },
    ),
    (
        "JSGoblin",
        "high",
        "high",
        "JS-002",
        "Handlebars 4.0.11 has known vulnerabilities",
        {
            "url": HANDLEBARS,
            "observed": "Detected by code signature\n"
            f"Matched in {HANDLEBARS}: {SIGNATURE}\n"
            "Confirmed: Code signature found again on a second visit\n"
            "CVE-2019-19919  CVSS 9.8  affected <4.3.0  fixed in 4.3.0  osv",
            "why": VULN_WHY,
            "reproduce": [f"curl -s '{HANDLEBARS}' | grep -oF '{SIGNATURE}'"],
        },
    ),
    (
        "JSGoblin",
        "high",
        "high",
        "JS-003",
        "Moment.js 2.29.1 has known vulnerabilities",
        {
            "url": MOMENT,
            "observed": "Detected by file hash\n"
            f"Matched in {MOMENT}: SHA-1 {MOMENT_SHA1}\n"
            "Confirmed: File hash matched again on a second visit\n"
            "CVE-2022-31129  CVSS 7.5  affected >=2.18.0 <2.29.4  fixed in 2.29.4  osv",
            "why": VULN_WHY,
            "reproduce": [f"curl -s '{MOMENT}' | sha1sum  # expect {MOMENT_SHA1}"],
        },
    ),
    (
        "JSGoblin",
        "low",
        "low",
        "JS-004",
        "AngularJS 1.8.2 is end of life",
        {
            "url": APP,
            "observed": "Detected 1.8.2 by runtime; latest 1.8.3; EOL since 2021-12-31\n"
            "Confirmed: Runtime: angular.version.full returned 1.8.2 again on a second visit",
            "why": OLD_WHY,
            "reproduce": [CONSOLE.format(page=APP, expr="angular.version.full", detect="angular")],
        },
    ),
    (
        "JSGoblin",
        "info",
        "info",
        "JS-005",
        "Bootstrap 4.6.0 is outdated",
        {
            "url": BOOTSTRAP,
            "observed": "Detected 4.6.0 by url; latest 5.3.3\n"
            "Not confirmed: Version is from the URL path only; the file has no version banner",
            "why": OLD_WHY,
            "reproduce": [f"curl -s '{BOOTSTRAP}' | head -c 400"],
        },
    ),
    (
        "JSGoblin",
        "manual",
        "manual_check",
        "JS-006",
        "Lodash 4.17.15 has known vulnerabilities",
        {
            "url": VENDOR,
            "observed": "Detected by code signature\n"
            f"Matched in {VENDOR}: {LODASH}\n"
            "Unconfirmed: the detection could not be reproduced on a second check\n"
            "Not confirmed: Code signature not found again on a second visit\n"
            "CVE-2021-23337  CVSS 7.2  affected <4.17.21  fixed in 4.17.21  osv",
            "why": VULN_WHY + NOT_RAISED,
            "reproduce": [f"curl -s '{VENDOR}' | grep -oF \"{LODASH}\""],
        },
    ),
    (
        "JSGoblin",
        "not_assessed",
        "not_assessed",
        "JS-007",
        "Some JavaScript files not scanned",
        {
            "url": APP,
            "observed": "Not assessed: 2 of 9 files\n"
            "https://app.example.com/assets/app.js (returned HTML, not a script)\n"
            "https://app.example.com/assets/huge.js (over the size limit)",
            "why": "This check did not run, so the result is unknown.",
        },
    ),
    (
        "TLSGoblin",
        "low",
        "low",
        "TLS-001",
        "Vulnerabilities: BEAST",
        {
            "url": APP,
            "observed": "testssl LOW: VULNERABLE -- but also supports higher protocols  TLSv1.1 "
            "TLSv1.2 (likely mitigated)\n"
            f"CBC ciphers on SSLv3: {BEAST_SSL3}\n"
            f"CBC ciphers on TLS 1.0: {BEAST_TLS1}",
            "why": "CBC ciphers on SSLv3 and TLS 1.0 can be attacked to recover parts of the "
            "traffic.\nRating: testssl.sh LOW, raised here as LOW.",
            "reproduce": [f"testssl.sh -A --ip 192.0.2.10 '{APP}'"],
        },
    ),
]
COUNTS = {
    "JSGoblin": "3 high | 1 low | 1 info | 1 manual check | 1 not assessed",
    "TLSGoblin": "1 low",
}


def save() -> str:
    console = Console(record=True, width=WIDTH, highlight=False, color_system=None)
    console.print()
    console.print("                    ProbeGoblin 0.4.0 | Poking around where it matters")
    console.print()
    panel(
        console,
        "app.example.com",
        [
            ("Target", APP),
            ("Resolved", "192.0.2.10"),
            ("Tech", "nginx 1.24.0, jQuery 1.12.4"),
            ("TLS", "TLSv1, TLSv1.1, TLSv1.2"),
            ("Requests", "64 sent | 2 pages browsed | 0 blocked | 48s"),
            ("Results", "3 high | 2 low | 1 info | 1 manual check | 1 not assessed"),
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
        modules.setdefault(name, []).append(item)
    return [json_target(APP, "app.example.com", ["192.0.2.10"], modules)]


if __name__ == "__main__":
    here = Path(__file__).parent
    (here / "probegoblin_verified_sample.txt").write_text(save(), encoding="utf-8")
    (here / "probegoblin_verified_sample.json").write_text(document(results()), encoding="utf-8")
    print(f"wrote {here / 'probegoblin_verified_sample.txt'} and .json")
