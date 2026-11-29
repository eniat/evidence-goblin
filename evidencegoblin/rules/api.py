"""APIGoblin: API documentation, GraphQL introspection and verbose error bodies."""

from __future__ import annotations

from urllib.parse import quote, urlsplit, urlunsplit

from evidencegoblin.models import Finding, Target
from evidencegoblin.rules import BODY, SKIP, Box, Rule

STATUS = Box(r"^HTTP/\S+ \d{3}", "status line")
DOC = ("curl", "-s", "-i")
# The same minimal query ProbeGoblin sent, as a GET: it names the query type and nothing else.
INTROSPECTION = "{__schema{queryType{name}}}"


def _graphql(finding: Finding, _target: Target) -> dict:
    parts = urlsplit(finding.url)
    query = "query=" + quote(INTROSPECTION, safe="")
    return {"query_url": urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))}


RULES = [
    Rule(
        "API",
        "API specification reachable(?: without authentication)?",
        "curl -s -i the specification (first 15 body lines); box its title and version",
        command=DOC,
        body_lines=15,
        boxes=(
            STATUS,
            Box(
                r"\"(?:openapi|swagger|title|version)\"\s*:\s*\"[^\"]*\"|"
                r"^\s*(?:openapi|swagger|title|version):\s*\S.*$",
                "title or version",
                whole_line=False,
            ),
        ),
    ),
    Rule(
        "API",
        "API discloses its version",
        "curl -s -i the URL; box the version keys",
        command=DOC,
        body_lines=15,
        boxes=(
            STATUS,
            Box(
                r"(?i)\"(?:version|apiversion|api_version|build|release)\"\s*:\s*\"?[^,}\"]*\"?",
                "version key",
                whole_line=False,
            ),
        ),
    ),
    Rule(
        "API",
        "Verbose API error body",
        "curl -s -i the URL; box the stack or exception keys",
        command=DOC,
        body_lines=15,
        boxes=(
            STATUS,
            Box(
                r"(?i)\"(?:stack|stacktrace|stack_trace|trace|exception|traceback|exc_info)\"",
                "error detail key",
                whole_line=False,
            ),
        ),
    ),
    Rule(
        "API",
        "(?P<ui>Swagger UI|GraphiQL IDE) reachable",
        "curl the page | grep -n -i -F the UI name; box it",
        command=BODY,
        http=False,
        grep="<<marker>>",
        grep_ignore_case=True,
        values=lambda f, _t: {
            "marker": "swagger-ui" if f.title.startswith("Swagger") else "graphiql"
        },
        boxes=(Box(r"(?i)<<marker>>", "<<marker>>", whole_line=False, scope="all"),),
    ),
    Rule(
        "API",
        "GraphQL introspection enabled",
        "curl -s -i a GET introspection query for the query type name; box __schema",
        command=DOC,
        url="<<query_url>>",
        values=_graphql,
        boxes=(STATUS, Box(r"\"__schema\"|\"queryType\"", "__schema", whole_line=False)),
    ),
    Rule(
        "API",
        "CORS results for API paths",
        "skipped: a pointer to the CORSGoblin findings, which have their own images",
        kind=SKIP,
        reason="points to the CORSGoblin findings",
    ),
]
