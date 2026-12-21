"""Every finding title ProbeGoblin can print (variables filled in) must hit a rule."""

from __future__ import annotations

import pytest

from evidencegoblin.engine import plan
from evidencegoblin.models import ParseResult, Status, Target
from evidencegoblin.rules import find_rule
from tests.conftest import fast_settings, make_finding

CATALOGUE = {
    "HDR": [
        "Content-Security-Policy not enforced",
        "Content-Security-Policy weaknesses",
        "CSP does not restrict scripts",
        "CSP allows inline scripts",
        "CSP allows scripts from any host or scheme",
        "CSP allowlists hosts with known bypasses",
        "CSP allows wildcard subdomains for scripts",
        "CSP allows eval",
        "CSP object-src is not 'none'",
        "CSP has no base-uri",
        "CSP directives ignored in meta policy",
        "CSP has duplicate directives",
        "Multiple enforced CSP policies",
        "HSTS sent over plain HTTP",
        "Strict-Transport-Security not set",
        "Strict-Transport-Security weaknesses",
        "Multiple HSTS headers",
        "HSTS header is invalid",
        "HSTS max-age is 0",
        "HSTS max-age below one year",
        "HSTS without includeSubDomains",
        "X-Content-Type-Options not set",
        "X-Content-Type-Options has an unexpected value",
        "Deprecated X-XSS-Protection filter enabled",
        "Referrer-Policy not set",
        "Referrer-Policy value not recognised",
        "Referrer-Policy unsafe-url",
        "Referrer-Policy no-referrer-when-downgrade",
        "Cross-origin and permissions headers",
        "Insufficient site isolation against Spectre",
    ],
    "COO": [
        "Cookies issued after login not assessed",
        "Cookie sid without Secure",
        "Session cookie sid without HttpOnly",
        "Cookie sid without HttpOnly",
        "Cookie sid has an invalid SameSite value",
        "Cookie sid has SameSite=None without Secure",
        "Cookie sid sent on cross-site requests (SameSite=None)",
        "Cookie sid without SameSite",
        "Session cookie sid is persistent",
        "Cookie sid scoped to the parent domain",
        "Cookie __Host-sid breaks its prefix rules",
        "Cookie sid set with different attributes",
        "Remember me option on login form",
        "Password field allows autocomplete",
        "Session token in URL",
    ],
    "CLK": [
        "Page can be framed (no clickjacking protection)",
        "Framing headers conflict",
        "Framing confirmed in Chromium",
    ],
    "CCH": [
        "Conflicting Cache-Control directives",
        "Sensitive page cacheable by shared caches",
        "Sensitive page cacheable for a long time",
        "no-cache used without no-store",
        "Only Pragma: no-cache set",
        "No Cache-Control on sensitive page",
        "Sensitive page without no-store",
        "Inconsistent caching policy across sensitive pages",
        "Landing page cacheable by shared caches",
        "Landing page cacheable for a long time",
        "No Cache-Control on landing page",
        "Landing page without no-store",
        "Caching on static resources (for comparison)",
        "Same response with and without the supplied session",
        "Caching differs between authenticated and anonymous responses",
    ],
    "CMP": ["HTTP compression enabled (gzip)", "BREACH conditions may be present"],
    "COR": [
        "CORS reflects any origin",
        "CORS reflects any origin with credentials",
        "CORS accepts the null origin",
        "CORS accepts the null origin with credentials",
        "CORS origin check can be bypassed with a crafted domain",
        "CORS allows any origin (wildcard)",
        "Reflected CORS response without Vary: Origin",
        "Response status changes with the Origin header",
    ],
    "RED": [
        "Target scanned over plain HTTP",
        "HTTP does not redirect to HTTPS",
        "HTTP redirects elsewhere before HTTPS",
        "HTTP redirects to HTTPS on another host",
        "HTTP to HTTPS redirect is not permanent",
        "Site served over plain HTTP without redirect",
        "HTTPS redirects to plain HTTP",
        "Redirect loop",
        "Long redirect chain",
        "Redirects to another hostname of the same site",
        "Redirects to other hosts (recorded, not followed)",
        "Active mixed content",
        "Form submits over plain HTTP",
        "Passive mixed content",
        "Basic authentication over unencrypted HTTP",
        "Digest authentication over unencrypted HTTP",
        "Active mixed content seen by the browser",
        "Passive mixed content seen by the browser",
        "Redirect-style parameter 'next'",
    ],
    "HST": ["Host header reflected", "X-Forwarded-Host header reflected"],
    "DSC": [
        "Git repository exposed",
        ".env file exposed",
        ".DS_Store file exposed",
        "Apache server-status exposed",
        "Apache server-info exposed",
        "phpinfo() page exposed",
        "web.config exposed",
        "crossdomain.xml allows any domain",
        "crossdomain.xml present",
        "clientaccesspolicy.xml allows any domain",
        "clientaccesspolicy.xml present",
        "Backup archive downloadable",
        "WordPress users listed by the REST API",
        "WordPress XML-RPC enabled",
        "WordPress debug log exposed",
        "Drupal changelog exposes the version",
        "Joomla manifest exposes the version",
        "Spring Boot Actuator endpoints exposed",
        "Spring Boot health endpoint",
        "Spring Boot health endpoint shows component details",
        "Spring Boot environment endpoint exposed",
        "Spring Boot heap dump downloadable",
        "Laravel Ignition exposed",
        "Laravel Telescope exposed",
        "Laravel log file exposed",
        "Symfony profiler exposed",
        "Symfony development front controller exposed",
        "ELMAH error log exposed",
        "ASP.NET trace viewer exposed",
        "Admin interface reachable",
        "/backup.tar.gz responded",
        "/.htpasswd exists but is forbidden",
        "security.txt not present",
        "security.txt has problems",
        "JavaScript source map publicly accessible",
        "Directory listing enabled",
        "Django debug page",
        "Laravel or Whoops debug page",
        "ASP.NET detailed error page",
        "Java stack trace",
        "Python traceback",
        "PHP error output",
        "Node.js stack trace",
        "Rails error page",
        "Spring Whitelabel error page",
        "Internal file path in response",
        "Default server page",
    ],
    "ROB": [
        "Interesting robots.txt entries",
        "Interesting sitemap entries",
        "Off-host URLs in robots.txt or sitemaps (not requested)",
    ],
    "API": [
        "API specification reachable",
        "API specification reachable without authentication",
        "Swagger UI reachable",
        "GraphiQL IDE reachable",
        "API discloses its version",
        "Verbose API error body",
        "GraphQL introspection enabled",
        "CORS results for API paths",
    ],
    "LEK": [
        "AWS access key ID in JavaScript",
        "Google API key in HTML",
        "JWT in headers",
        "Generic secret assignment in response",
        "Stripe publishable key in third-party JavaScript",
        "42 endpoints referenced in client code",
        "Cloud storage references",
        "Internal hostnames or private addresses",
        "Email addresses",
    ],
    "JS": [
        "jQuery 1.12.4 has known vulnerabilities",
        "jQuery 3.5.1 is outdated",
        "AngularJS 1.8.2 is end of life",
        "Lodash: version unknown",
        "Third-party scripts without Subresource Integrity",
        "Script loaded from an unregistered domain",
        "Script host does not resolve",
        "Outdated JavaScript libraries",
    ],
    "MTH": ["Risky methods advertised, not tested"],
    "GRD": ["Header grade"],
    "DIP": ["Direct IP access possible, serves the same application"],
    "TLS": [
        "SSLv2 offered",
        "TLS 1.1 offered",
        "Certificate expiry",
        "Weak certificate key",
        "Forward secrecy",
        "Secure renegotiation",
        "TLS compression (CRIME)",
        "Weaker ciphers offered",
        "Wildcard certificate in use",
        "Vulnerabilities: ROBOT",
        "Vulnerabilities: Heartbleed",
        "Vulnerabilities: POODLE (SSLv3)",
        "Vulnerabilities: BEAST CBC ciphers (TLS1)",
        "Ciphers: NULL ciphers (no encryption)",
        "Ciphers: Server picks the cipher",
        "Ciphers: Server picks the cipher (tls1_2)",
        "Certificate: Common name",
        "Certificate: cert_keySize <hostCert#2>",
        "Forward secrecy: ECDHE curves",
        "Protocols: TLS 1.0",
        "Protocols: NPN",
    ],
    "WAF": [
        "WAF identified: Cloudflare",
        "No WAF identified by wafw00f",
        "Cloudflare indicators in responses",
    ],
    "TEC": [
        "X-Debug-Token header present",
        "Timing headers disclose server processing time",
        "Version disclosed in Server header",
        "X-Powered-By header names the application framework or language",
        "nginx 1.18.0: 3 CVEs by version (unconfirmed)",
        "Favicon matches the default Jenkins favicon",
        "Favicon hash",
    ],
}
# Titles in output saved before the severities (still read, still mapped).
OLDER = {
    "TLS": ["Weaker cipher offered: DES-CBC3-SHA", "Ciphers: cipherlist_NULL"],
    "TEC": ["X-Runtime header discloses server processing time"],
    "DSC": ["Tomcat Manager present"],
}
# Statuses that never get an image, so their titles need no rule.
NO_IMAGE = {
    "CCH": ["Caching of landing page"],
    "JS": ["Some JavaScript files not scanned", "DNS for third-party script hosts"],
}
CASES = [
    (prefix, title)
    for catalogue in (CATALOGUE, OLDER)
    for prefix, titles in catalogue.items()
    for title in titles
]


@pytest.mark.parametrize(("prefix", "title"), CASES)
def test_every_probegoblin_title_has_a_rule(prefix, title):
    assert find_rule(make_finding(f"{prefix}-001", title)) is not None, title


@pytest.mark.parametrize(
    ("prefix", "title", "status"),
    [
        ("CCH", NO_IMAGE["CCH"][0], Status.OK),
        ("JS", NO_IMAGE["JS"][0], Status.NOT_ASSESSED),
        ("JS", NO_IMAGE["JS"][1], Status.NOT_ASSESSED),
    ],
)
def test_ok_and_not_assessed_titles_get_no_image(tmp_path, prefix, title, status):
    finding = make_finding(f"{prefix}-001", title)
    finding.status = status
    target = Target(url="https://app.example.com/", host="app.example.com", ips=["192.0.2.10"])
    target.findings = [finding]
    result = ParseResult(tool="probegoblin", targets=[target])
    settings = fast_settings(tmp_path)
    work = plan([result], settings)
    assert work.captures == [] and work.outcomes == []


def test_names_map_to_testssl_ids():
    from evidencegoblin.rules.tls import NAMES, id_for_name

    assert all(id_for_name(name) == testssl_id for name, testssl_id in NAMES.items())
    assert id_for_name("Server picks the cipher (tls1_2)") == "cipher_order-tls1_2"
    assert id_for_name("BEAST CBC ciphers (TLS1)") == "BEAST_CBC_TLS1"
    assert id_for_name("Key size <hostCert#2>") == "cert_keySize"
