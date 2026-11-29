"""TLSGoblin: testssl.sh, run once per resolved IP with only the flag a finding needs.

ProbeGoblin titles each finding from a testssl JSON id (fixed titles for common ids,
"<Group>: <id>" for the rest, "Weaker cipher offered: <OpenSSL name>" for ciphers). The id
gives the testssl flag that shows it and the label of its line in testssl's text output.
Findings that share a flag share one run and one image: all weak ciphers come from -E,
TLS 1.0 and 1.1 from -p, every BEAST line from -A.

Line labels were taken from testssl.sh 3.2.5 output.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import Box, Rule, Unsupported

FIXED_TITLES = {
    "SSLv2 offered": "SSLv2",
    "SSLv3 offered": "SSLv3",
    "TLS 1.0 offered": "TLS1",
    "TLS 1.1 offered": "TLS1_1",
    "Certificate chain not trusted": "cert_chain_of_trust",
    "Certificate does not match the hostname": "cert_trust",
    "Certificate has no subjectAltName": "cert_subjectAltName",
    "Certificate expiry": "cert_expirationStatus",
    "Certificate expiry date": "cert_notAfter",
    "Weak certificate signature algorithm": "cert_signatureAlgorithm",
    "Weak certificate key": "cert_keySize",
    "No certificate revocation information": "cert_revocation",
    "Forward secrecy": "FS",
    "Secure renegotiation": "secure_renego",
    "Client-initiated renegotiation": "secure_client_renego",
    "TLS compression (CRIME)": "CRIME_TLS",
}
GROUPS = (
    "Protocols|Ciphers|Forward secrecy|Certificate|Renegotiation|TLS compression|Vulnerabilities"
)

# testssl id (exact, or a prefix ending in *), flag, and the regex of its output line.
CHECKS: list[tuple[str, tuple[str, ...], str]] = [
    ("SSLv2", ("-p",), r"^\s*SSLv2\s+offered"),
    ("SSLv3", ("-p",), r"^\s*SSLv3\s+offered"),
    ("TLS1", ("-p",), r"^\s*TLS 1\s+offered"),
    ("TLS1_1", ("-p",), r"^\s*TLS 1\.1\s+offered"),
    ("TLS1_2", ("-p",), r"^\s*TLS 1\.2\s"),
    ("TLS1_3", ("-p",), r"^\s*TLS 1\.3\s"),
    ("ALPN", ("-p",), r"^\s*ALPN/HTTP2\s"),
    ("NPN", ("-p",), r"^\s*NPN/SPDY\s"),
    ("cipherlist_NULL", ("-s",), r"^\s*NULL ciphers"),
    ("cipherlist_aNULL", ("-s",), r"^\s*Anonymous NULL Ciphers"),
    ("cipherlist_EXPORT", ("-s",), r"^\s*Export ciphers"),
    ("cipherlist_LOW", ("-s",), r"^\s*LOW: 64 Bit"),
    ("cipherlist_3DES_IDEA", ("-s",), r"^\s*Triple DES Ciphers"),
    ("cipherlist_OBSOLETED", ("-s",), r"^\s*Obsoleted CBC ciphers"),
    ("cipherlist_STRONG_NOFS", ("-s",), r"^\s*Strong encryption \(AEAD ciphers\) with no FS"),
    ("cipherlist_STRONG_FS", ("-s",), r"^\s*Forward Secrecy strong encryption"),
    ("cipher_order*", ("-P",), r"^\s*Has server cipher order\?"),
    ("FS", ("-f",), r"^\s*(?:FS is offered|No ciphers supporting Forward Secrecy)"),
    ("FS_ECDHE_curves", ("-f",), r"^\s*Elliptic curves offered"),
    ("DH_groups", ("-f",), r"^\s*(?:DH group offered|Finite field group)"),
    ("cert_chain_of_trust", ("-S",), r"^\s*Chain of trust\s"),
    ("cert_trust", ("-S",), r"^\s*Trust \(hostname\)"),
    ("cert_commonName", ("-S",), r"^\s*Common Name \(CN\)"),
    ("cert_subjectAltName", ("-S",), r"^\s*subjectAltName \(SAN\)"),
    ("cert_expirationStatus", ("-S",), r"^\s*Certificate Validity \(UTC\)"),
    ("cert_notAfter", ("-S",), r"^\s*Certificate Validity \(UTC\)"),
    ("cert_extlifeSpan", ("-S",), r"^\s*Certificate Validity \(UTC\)"),
    ("cert_signatureAlgorithm", ("-S",), r"^\s*Signature Algorithm\s"),
    ("cert_keySize", ("-S",), r"^\s*Server key size\s"),
    (
        "cert_revocation",
        ("-S",),
        r"^\s*(?:Certificate Revocation List|OCSP URI)\s|neither CRL nor OCSP URI",
    ),
    ("OCSP_stapling", ("-S",), r"^\s*OCSP stapling\s"),
    ("certificate_transparency", ("-S",), r"^\s*Certificate Transparency\s"),
    ("certs_list_ordering_problem", ("-S",), r"^\s*Certificates provided\s"),
    ("intermediate_cert_*", ("-S",), r"^\s*Intermediate (?:cert validity|Bad OCSP)"),
    ("secure_renego", ("-R",), r"^\s*Secure Renegotiation \(RFC 5746\)"),
    ("secure_client_renego", ("-R",), r"^\s*Secure Client-Initiated Renegotiation"),
    ("CRIME_TLS", ("-C",), r"^\s*CRIME, TLS"),
    ("heartbleed", ("-H",), r"^\s*Heartbleed \("),
    ("CCS", ("-I",), r"^\s*CCS \("),
    ("ticketbleed", ("-T",), r"^\s*Ticketbleed \("),
    ("ROBOT", ("--BB",), r"^\s*ROBOT\s"),
    ("POODLE_SSL", ("-O",), r"^\s*POODLE, SSL \("),
    ("fallback_SCSV", ("-Z",), r"^\s*TLS_FALLBACK_SCSV \(RFC 7507\)"),
    ("SWEET32", ("-W",), r"^\s*SWEET32 \("),
    ("FREAK", ("-F",), r"^\s*FREAK \("),
    ("DROWN", ("-D",), r"^\s*DROWN \("),
    ("LOGJAM*", ("-J",), r"^\s*LOGJAM \("),
    ("BEAST_CBC_SSL3", ("-A",), r"^\s*(?:BEAST \(CVE-2011-3389\)\s+)?SSL3:"),
    ("BEAST_CBC_TLS1", ("-A",), r"^\s*(?:BEAST \(CVE-2011-3389\)\s+)?TLS1:"),
    ("BEAST", ("-A",), r"^\s*BEAST \(|^\s+(?:VULNERABLE|not vulnerable)"),
    ("LUCKY13", ("-L",), r"^\s*LUCKY13 \("),
    ("winshock", ("-WS",), r"^\s*Winshock \("),
    ("RC4", ("-4",), r"^\s*RC4 \("),
    ("GREASE", ("-g",), r"^\s*GREASE\s"),
]
FLAG_TITLES = {
    "-p": "old protocols offered",
    "-E": "weak cipher suites",
    "-s": "cipher categories",
    "-P": "server cipher order",
    "-f": "forward secrecy",
    "-S": "certificate",
    "-R": "renegotiation",
    "-A": "BEAST",
}
SECONDS = {"-E": 150, "-p": 20, "-S": 30, "-s": 40, "-f": 40, "-P": 40, "-A": 40, "-L": 40}
# A result line that says the problem is not there (any more).
REFUTED = r"\bnot vulnerable\b|\(OK\)|^\s*\S+(?: \S+)?\s+not offered\b|\bOk via\b"
CIPHER_KEEP = (
    r"^Hexcode\s",
    r"^-{20,}$",
    r"^\s*(?:SSLv2|SSLv3|TLS 1(?:\.[123])?|TLSv1(?:\.[123])?)\s*$",
)


def testssl_id(title: str) -> str | None:
    if title in FIXED_TITLES:
        return FIXED_TITLES[title]
    match = re.fullmatch(rf"(?:{GROUPS}): (.+)", title)
    return match.group(1) if match else None


def check_for(item: str) -> tuple[tuple[str, ...], str] | None:
    for pattern, flag, label in CHECKS:
        if pattern.endswith("*") and item.startswith(pattern[:-1]) or item == pattern:
            return flag, label
    return None


def _values(finding: Finding, _target: Target) -> dict:
    item = testssl_id(finding.title)
    found = check_for(item) if item else None
    if found is None:
        raise Unsupported(
            Result.MANUAL,
            f"no single testssl check is known for {item or finding.title!r}; check it in "
            "a full testssl run",
        )
    flag, label = found
    return {
        "testssl_id": item,
        "flag": " ".join(flag),
        "flags": flag,
        "label": label,
        "group_title": FLAG_TITLES.get(flag[0], item),
        "seconds": SECONDS.get(flag[0], 25),
    }


def _cipher_values(finding: Finding, _target: Target) -> dict:
    name = finding.title.split(": ", 1)[1].strip()
    escaped = re.escape(name)
    # The row naming this OpenSSL cipher; box "CBC" in its IANA name, else the whole row.
    label = rf"^(?=.*\s{escaped}(?:\s|$))(?:.*?_(CBC)_)?"
    return {"cipher": name, "label": label, "flags": ("-E",), "seconds": SECONDS["-E"]}


RULES = [
    Rule(
        "TLS",
        r"Weaker cipher offered: (?P<cipher_name>\S+)",
        "testssl -E per IP; box CBC in each weak cipher's IANA name, else its row",
        runner="testssl",
        tools=("testssl",),
        http=False,
        values=_cipher_values,
        boxes=(
            Box(
                "<<label>>",
                "<<cipher>> row",
                whole_line=False,
                per_finding=True,
                raw=True,
                line_fallback=True,
            ),
        ),
        keep=CIPHER_KEEP,
        group="tls -E <<target>>",
        group_title="weak cipher suites",
    ),
    Rule(
        "TLS",
        "|".join(re.escape(title) for title in FIXED_TITLES) + rf"|(?:{GROUPS}): .+",
        "testssl with the one flag for the finding, per IP; box the finding's result line",
        runner="testssl",
        tools=("testssl",),
        http=False,
        values=_values,
        boxes=(
            Box(
                "<<label>>",
                "<<testssl_id>> line",
                per_finding=True,
                raw=True,
                refute=REFUTED,
            ),
        ),
        group="tls <<flag>> <<target>>",
        group_title="<<group_title>>",
    ),
]
