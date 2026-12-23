"""Builds probegoblin_015_sample.txt and .json with ProbeGoblin 0.1.5's own modules and output
code: one target with the findings that version merges or adds. Sends no traffic. Run it with
the Python that ProbeGoblin 0.1.5 is installed in, and its tests folder on the path:

    PYTHONPATH=<probe-goblin> python tests/fixtures/make_probegoblin_015_sample.py
"""

from __future__ import annotations

import io
from pathlib import Path

from probegoblin.core.models import ORDER, Status, TargetResult
from probegoblin.intelligence.npm_registry import PackageInfo
from probegoblin.intelligence.osv import Vuln
from probegoblin.modules import tls
from probegoblin.modules.cache import CacheGoblin
from probegoblin.modules.compression import CompressionGoblin
from probegoblin.modules.cookies import CookieGoblin
from probegoblin.modules.javascript import JSGoblin, Problem
from probegoblin.output import export
from probegoblin.output.terminal import Renderer
from rich.console import Console

from tests.conftest import fast_settings, make_ctx, make_page, run

HERE = Path(__file__).parent
APP = "https://app.example.com/"
FORM = (
    '<form action="/session" method="post"><input name="email"><input type="password" '
    'name="{0}"><input type="checkbox" name="{1}"><label>Remember me</label>'
    '<input type="hidden" name="csrf_token" value="f3a91c7be2d84c60a1"></form>'
)


def pages():
    gzip = ("Content-Encoding", "gzip")
    session = ("Set-Cookie", "sid=7d2f9a4c81be4f0f9a; Path=/; HttpOnly")
    return [
        make_page(
            APP,
            headers=[gzip, session, ("Set-Cookie", "lang=en; Path=/; Max-Age=63072000")],
            body="<title>Shop</title>",
            source="landing",
        ),
        make_page(
            f"{APP}login",
            headers=[gzip, ("Cache-Control", "public, max-age=600"), session],
            body=FORM.format("password", "remember_me"),
        ),
        make_page(
            f"{APP}account/login",
            headers=[gzip, ("Cache-Control", "no-cache"), session],
            body=FORM.format("pass", "stay"),
        ),
        make_page(f"{APP}account", headers=[("Cache-Control", "no-store")], body="<p>Hi</p>"),
    ]


def testssl_items():
    rows = [
        ("SSLv3", "CRITICAL", "offered"),
        ("cipherlist_3DES_IDEA", "MEDIUM", "offered"),
        ("SWEET32", "LOW", "uses 64 bit block ciphers"),
        ("RC4", "HIGH", "VULNERABLE, Detected ciphers: RC4-SHA"),
        ("FREAK", "HIGH", "VULNERABLE, uses EXPORT RSA ciphers"),
        ("LUCKY13", "LOW", "potentially vulnerable, uses TLS CBC ciphers"),
        ("POODLE_SSL", "HIGH", "VULNERABLE, uses SSLv3+CBC"),
        ("BEAST_CBC_TLS1", "MEDIUM", "AES128-SHA DES-CBC3-SHA"),
        ("BEAST", "LOW", "VULNERABLE -- but also supports higher protocols"),
        ("FS_KEMs", "LOW", "No KEMs offered"),
        ("brand_new_check", "HIGH", "broken"),
    ]
    return [tls.Item(name, "a/192.0.2.10", level, text) for name, level, text in rows]


def problem(name, version, path, **facts):
    known = {
        "latest": None,
        "eol": None,
        "vulns": [],
        "fix": None,
        "cves_from": "online",
        "confirmed": True,
        "status": Status.LOW,
    }
    source = f"{APP}static/js/{path}"
    return Problem(
        name,
        version,
        source,
        **{**known, "reproduce": [f"curl -s '{source}' | grep -oF 'v{version}'"], **facts},
    )


def libraries():
    xss = Vuln("GHSA-gxr4-xjj5-5px2", ["CVE-2020-11022"], "Potential XSS in htmlPrefilter")
    xss.cvss_score = 6.1
    known = PackageInfo("3.7.1", "2023-08-28", None)
    moment = PackageInfo("2.30.1", "2023-12-27", None, successor="luxon", successor_latest="3.5.0")
    old = PackageInfo("1.8.3", None, None, source="cdnjs", at_least=True, deprecated="end of life")
    return [
        problem(
            "jQuery",
            "1.12.4",
            "jquery.min.js",
            latest="3.7.1",
            fix="3.5.0",
            vulns=[xss],
            info=known,
            status=Status.MEDIUM,
            where="global",
            siblings=["3.7.1 in /static/js/vendor.js"],
        ),
        problem(
            "jQuery", "2.2.4", "legacy.js", latest="3.7.1", info=known, global_version="1.12.4"
        ),
        problem("Moment.js", "2.18.1", "moment.min.js", latest="2.30.1", info=moment),
        problem(
            "AngularJS", "1.5.8", "angular.min.js", latest="1.8.3", info=old, eol="EOL 2021-12-31"
        ),
        # Seen only by the browser: no file, so the finding names the page.
        Problem(
            "Knockout",
            "3.4.0",
            APP,
            "3.5.1",
            None,
            [],
            None,
            "online",
            True,
            Status.LOW,
            [f"Open {APP} and run in the DevTools console: ko.version"],
        ),
    ]


def target() -> TargetResult:
    ctx = make_ctx(pages(), target=APP)
    goblins = [CookieGoblin(), CacheGoblin(), CompressionGoblin(), JSGoblin(), tls.TLSGoblin()]
    modules = [run(goblin.run(ctx)) for goblin in goblins[:3]]
    modules += [goblin.result() for goblin in goblins[3:]]
    modules[3].findings = goblins[3]._grouped(ctx, [], libraries())
    modules[4].findings = goblins[4]._findings(ctx, testssl_items())
    for goblin, module in zip(goblins, modules, strict=True):  # numbered as its engine does
        raised = sorted((f for f in module.findings), key=lambda f: ORDER.index(f.status))
        shown = [f for f in raised if f.status not in (Status.OK, Status.NOT_ASSESSED)]
        module.findings = raised
        for number, finding in enumerate(shown, 1):
            finding.finding_id = f"{goblin.prefix}-{number:03d}"
    return TargetResult(target=APP, host="app.example.com", ips=["192.0.2.10"], modules=modules)


def main() -> None:
    export._generated = lambda: "2026-12-22 09:00 UTC"
    results = [target()]
    console = Console(record=True, width=100, highlight=False, file=io.StringIO())
    renderer = Renderer(console, verbose=False)
    renderer.report(results)
    text = "\n".join(line.rstrip() for line in console.export_text().splitlines()) + "\n"
    (HERE / "probegoblin_015_sample.txt").write_text(text, encoding="utf-8")
    data = export.to_json(results, fast_settings(), renderer.mask)
    (HERE / "probegoblin_015_sample.json").write_text(data, encoding="utf-8")


if __name__ == "__main__":
    main()
