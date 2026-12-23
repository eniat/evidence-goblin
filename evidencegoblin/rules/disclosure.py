"""DisclosureGoblin: exposed files, error pages, source maps and security.txt.

Files are fetched with a byte range and a hard cap (Settings.max_file), never in full.
Binary files (ZIP, .DS_Store) are shown as an xxd dump of their first 64 bytes.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import BODY, SKIP, Box, Rule

STATUS = Box(r"^HTTP/\S+ \d{3}", "status line")
LOGIN = re.compile(r"(?i)type=[\"']?password\b|<title>")
FILE = ("curl", "-s", "-i", "-r", "0-4095")
MAX_FILE = 16384

# Title, and the content that proves it (the same markers ProbeGoblin confirmed on).
PROOF = {
    "Git repository exposed": r"^(ref: refs/\S+|[0-9a-f]{40})$",
    ".env file exposed": r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]+)\s*=",
    "Apache server-status exposed": r"Apache Server Status for",
    "Apache server-info exposed": r"Apache Server Information",
    r"phpinfo\(\) page exposed": r"phpinfo\(\)|PHP Version",
    "web.config exposed": r"<configuration",
    "crossdomain.xml allows any domain": r"<allow-access-from[^>]+domain=[\"']\*[\"']",
    "crossdomain.xml present": r"<cross-domain-policy",
    "clientaccesspolicy.xml allows any domain": r"<domain[^>]+uri=[\"']\*[\"']",
    "clientaccesspolicy.xml present": r"<access-policy",
    "WordPress users listed by the REST API": r"\"slug\"\s*:\s*\"[^\"]*\"",
    "WordPress XML-RPC enabled": r"XML-RPC server accepts POST requests only",
    "WordPress debug log exposed": r"PHP (?:Fatal error|Warning|Notice|Deprecated|Parse error)",
    "Drupal changelog exposes the version": r"Drupal \d+\.\d+(?:\.\d+)?",
    "Joomla manifest exposes the version": r"<version>[\d.]+</version>",
    "Spring Boot Actuator endpoints exposed": r"\"_links\"",
    "Spring Boot health endpoint shows component details": r"\"components\"|\"details\"",
    "Spring Boot health endpoint": r"\"status\"\s*:\s*\"[^\"]*\"",
    "Spring Boot environment endpoint exposed": r"\"propertySources\"",
    "Laravel Ignition exposed": r"\"can_execute_commands\"\s*:\s*\w+",
    "Laravel Telescope exposed": r"Laravel Telescope|telescope-app",
    "Laravel log file exposed": (
        r"^\[\d{4}-\d{2}-\d{2}[ T][\d:]+\] \w+\.(?:ERROR|INFO|WARNING|DEBUG)"
    ),
    "Symfony profiler exposed": r"Symfony Profiler|sf-toolbar",
    "Symfony development front controller exposed": (
        r"sf-toolbar|Symfony Exception|Symfony\\Component"
    ),
    "ELMAH error log exposed": r"Error Log for",
    "ASP.NET trace viewer exposed": r"Application Trace",
    "Prometheus metrics exposed": r"^# (?:HELP|TYPE) [a-zA-Z_:][\w:]* \S",
    "Mercurial repository exposed": (
        r"^\s*(?:revlogv[12]|store|fncache|dotencode|generaldelta|sparserevlog|share-safe|"
        r"dirstate-v2|persistent-nodemap)\s*$"
    ),
    "Go pprof debug endpoint exposed": r"/debug/pprof/|\bgoroutine\b|\bheap\b",
    "composer.lock exposed": r"\"(?:content-hash|packages)\"\s*:",
    "package.json exposed": r"\"(?:name|version|dependencies|devDependencies|scripts)\"\s*:",
}
# Files that can hold passwords under any name: only what is known to be harmless is shown (the
# pattern of what to blur starts with what to leave), and what proves the file is boxed.
SETTINGS = {
    r"docker-compose\.yml exposed": r"^services:|^\s+image:.*",
    "Dockerfile exposed": r"(?i)^FROM\s+\S+.*",
}
URL_LOGIN = r"://([^\s/@\"']+)@"
INLINE_SETTINGS = (URL_LOGIN, r"\b[A-Z][A-Z0-9_]+=([^\s\"\\]+)")
RESPONSE_HEAD = r"HTTP/|(?:content-[\w-]+|server|date|last-modified|connection|accept-ranges):"
COMPOSE_VALUES = (
    rf"(?i)^(?!{RESPONSE_HEAD})(?!\s*(?:-\s*)?(?:version|image|build|container_name|restart):)"
    r"(?!\s*-\s*[\"']?[\d.:]+(?:/tcp|/udp)?[\"']?\s*$)"  # - "443:443"
    r"\s*(?:-\s*)?[\"']?[\w.-]+[\"']?\s*[:=]\s*(\S.*)$",
    rf"(?i)^(?!{RESPONSE_HEAD})(?!\s*(?:-\s*)?[\"']?[\w.-]+[\"']?\s*[:=])\s*(\S.*)$",
    URL_LOGIN,
)
DOCKERFILE_VALUES = (
    rf"(?i)^(?!{RESPONSE_HEAD})(?!\s*(?:FROM|WORKDIR|COPY|EXPOSE|USER|VOLUME)\s)"
    r"\s*(?:(?:ENV|ARG)\s+[\w.-]+[=\s]\s*|[A-Z]+\s+)?(\S.*)$",
    URL_LOGIN,
)

# Error pages found on fetched pages: literals for grep -F, tried in order against Observed.
ERRORS = {
    "Directory listing enabled": ["Index of /", "Directory listing for /", "listing directory /"],
    "Django debug page": ["DEBUG = True"],
    "Laravel or Whoops debug page": [
        "Whoops, looks like something went wrong",
        "ignition-",
        "exception_title",
    ],
    "ASP.NET detailed error page": ["Server Error in", "Stack Trace:"],
    "Java stack trace": ["Exception in thread", ".java:"],
    "Python traceback": ["Traceback (most recent call last):"],
    "PHP error output": ["Fatal error", "Parse error", "Warning", "Notice", "Stack trace:"],
    "Node.js stack trace": [".js:", ".cjs:", ".mjs:", ".ts:"],
    "Rails error page": ["Action Controller: Exception caught", "ActionController::RoutingError"],
    "Spring Whitelabel error page": ["Whitelabel Error Page"],
    "Internal file path in response": [
        "/var/www/",
        "/home/",
        "/usr/local/",
        "/opt/",
        "C:\\inetpub\\",
        "C:\\Users\\",
        "C:\\Windows\\",
        "D:\\inetpub\\",
    ],
    "Default server page": [
        "Welcome to nginx!",
        "Default Page",
        "It works!",
        "IIS Windows Server",
        "Test Page for the Apache HTTP Server",
    ],
}


ERROR_TITLES = "|".join(re.escape(title) for title in ERRORS)


def _error_literal(finding: Finding, _target: Target) -> dict:
    candidates = ERRORS[finding.title]
    observed = finding.observed.text
    literal = next((c for c in candidates if c in observed), candidates[0])
    return {"literal": literal}


def exposed(title: str, proof: str, blur: tuple[str, ...] = INLINE_SETTINGS) -> Rule:
    return Rule(
        "DSC",
        title,
        "curl -s -i -r 0-4095 (16 KB cap); status, headers, first 15 body lines; box the proof",
        command=FILE,
        max_bytes=MAX_FILE,
        body_lines=15,
        boxes=(STATUS, Box(proof, "proving content", whole_line=False)),
        blur=blur,
    )


def _admin_reachable(lines, _values=None) -> str | None:
    """ProbeGoblin's test: 401 asks for credentials; 200 shows a login form or the product."""
    statuses = [m.group(1) for line in lines if (m := re.match(r"^HTTP/\S+ (\d{3})", line.text))]
    if not statuses:
        return "no HTTP response"
    if statuses[-1] == "401":
        return None
    if statuses[-1] != "200":
        return f"status {statuses[-1]}: the interface did not answer 200 or 401"
    if not any(line.boxes for line in lines if LOGIN.search(line.text)):
        return "status 200 without a login form or page title"
    return None


RULES = [
    *(exposed(title, proof) for title, proof in PROOF.items()),
    *(
        exposed(title, proof, blur)
        for (title, proof), blur in zip(
            SETTINGS.items(), (COMPOSE_VALUES, DOCKERFILE_VALUES), strict=True
        )
    ),
    Rule(
        "DSC",
        "Subversion repository exposed",
        "curl the first 64 bytes of wc.db | xxd; box the SQLite signature",
        command=("curl", "-s", "-r", "0-63"),
        max_bytes=MAX_FILE,
        pipe="xxd",
        http=False,
        boxes=(
            Box(
                r"^00000000: (5351 4c69 7465 2066 6f72 6d61 7420 3300)",
                "SQLite signature",
                whole_line=False,
            ),
        ),
    ),
    Rule(
        "DSC",
        "Admin interface reachable",
        "curl -s -i, following redirects in scope; box the status, WWW-Authenticate and the "
        "password field or title",
        command=("curl", "-s", "-i"),
        follow=True,
        max_bytes=MAX_FILE,
        body_lines=15,
        boxes=(
            STATUS,
            Box(r"(?i)^www-authenticate:", "WWW-Authenticate", required=False),
            Box(r"(?i)type=[\"']?password\b", "password field", required=False),
            Box(r"(?i)<title>", "page title", required=False),
        ),
        verify=_admin_reachable,
    ),
    Rule(
        "DSC",
        "Backup archive downloadable",
        "curl the first 64 bytes | xxd; box the ZIP signature",
        command=("curl", "-s", "-r", "0-63"),
        max_bytes=MAX_FILE,
        pipe="xxd",
        http=False,
        boxes=(Box(r"^00000000: (504b 0304)", "ZIP signature PK\\x03\\x04", whole_line=False),),
    ),
    Rule(
        "DSC",
        r"\.DS_Store file exposed",
        "curl the first 64 bytes | xxd; box the .DS_Store signature",
        command=("curl", "-s", "-r", "0-63"),
        max_bytes=MAX_FILE,
        pipe="xxd",
        http=False,
        boxes=(Box(r"^00000000: (0000 0001 4275 6431)", ".DS_Store signature", whole_line=False),),
    ),
    Rule(
        "DSC",
        "Spring Boot heap dump downloadable",
        "curl -s -I (HEAD, nothing downloaded); box the status, type and size",
        command=("curl", "-s", "-I"),
        boxes=(
            STATUS,
            Box(r"(?i)^content-(?:type|length):", "Content-Type or Content-Length"),
        ),
    ),
    Rule(
        "DSC",
        r"Tomcat Manager present|(?P<path>/\S*) responded|(?P<path2>/\S*) exists but is forbidden",
        "curl -s -i -r 0-4095 (16 KB cap); box the status line",
        command=FILE,
        max_bytes=MAX_FILE,
        body_lines=15,
        boxes=(STATUS,),
    ),
    Rule(
        "DSC",
        "security.txt not present",
        "skipped: an optional file that is not there, nothing to prove",
        kind=SKIP,
        reason="an optional file that is not there; nothing to prove",
    ),
    Rule(
        "DSC",
        "security.txt has problems",
        "curl the security.txt; box the status line and the Expires and Contact lines",
        command=("curl", "-s", "-i"),
        max_bytes=MAX_FILE,
        body_lines=15,
        boxes=(STATUS, Box(r"(?i)^(?:expires|contact):", "Expires or Contact", required=False)),
    ),
    Rule(
        "DSC",
        "JavaScript source map publicly accessible",
        "curl -s -i -r 0-1023; box the source map keys",
        command=("curl", "-s", "-i", "-r", "0-1023"),
        max_bytes=MAX_FILE,
        boxes=(
            STATUS,
            Box(r"\"(?:version|sources|mappings)\"", "source map keys", whole_line=False),
        ),
    ),
    Rule(
        "DSC",
        ERROR_TITLES,
        "curl the page | grep -n -F '<marker>'; box the marker",
        command=BODY,
        grep="<<literal>>",
        http=False,
        values=_error_literal,
        boxes=(Box("<<literal>>", "<<literal>>", whole_line=False, scope="all"),),
    ),
]
