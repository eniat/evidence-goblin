"""TLSGoblin: testssl.sh, run once per resolved IP with only the flag a finding needs.

ProbeGoblin titles each finding from a testssl JSON id (fixed titles for common ids,
"<Group>: <id>" for the rest, "Weaker cipher offered: <OpenSSL name>" for ciphers). The id
gives the testssl flag that shows it and the label of its line in testssl's text output.
Findings that share a flag share one run and one image: all weak ciphers come from -E,
TLS 1.0 and 1.1 from -p, every BEAST line from -A. "Vulnerabilities: BEAST" lists the CBC
ciphers per protocol ("CBC ciphers on TLS 1.0: ..."); each is boxed in that protocol's part
of the -A output.

Line labels were taken from testssl.sh 3.2.5 output.
"""

from __future__ import annotations

import re

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.render import merge
from evidencegoblin.rules import MANUAL, Box, Rule, Unsupported, observed_entries, observed_text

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
    "Certificate names the host in its common name only": "cert_trust",
    "Intermediate certificate expiry": "intermediate_cert_expiration",
    "No DNS CAA record": "DNS_CAArecord",
    "TLS session ticket lifetime": "TLS_session_ticket",
    "Redirect to plain HTTP": "insecure_redirect",
    "Private IP address in a response header": "ipv4_in_header",
    "F5 BIG-IP cookie reveals an internal address": "cookie_bigip_f5",
}
GROUPS = (
    "Protocols|Ciphers|Forward secrecy|Certificate|Renegotiation|TLS compression|Vulnerabilities|"
    "HTTP response|Other"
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
    ("FS_KEMs", ("-f",), r"^\s*KEMs offered\s"),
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
    ("FS_TLS12_sig_algs", ("-f",), r"^\s*TLS 1\.2 sig_algs offered"),
    ("FS_TLS13_sig_algs", ("-f",), r"^\s*TLS 1\.3 sig_algs offered"),
    ("cert_keyUsage", ("-S",), r"^\s*Server key usage\s"),
    ("cert_extKeyUsage", ("-S",), r"^\s*Server extended key usage\s"),
    ("cert_serialNumberLen", ("-S",), r"^\s*Serial\s"),
    ("cert_eTLS", ("-S",), r"^\s*ETS/\"eTLS\""),
    ("cert_mustStapleExtension", ("-S",), r"^\s*OCSP must staple extension\s"),
    ("DNS_CAArecord", ("-S",), r"^\s*DNS CAA RR\s"),
    ("TLS_session_ticket", ("-S",), r"^\s*Session Ticket RFC 5077 hint\s"),
    ("insecure_redirect", ("-h",), r"Redirect to insecure URL"),
    ("ipv4_in_header", ("-h",), r"^\s*IPv4 address in header\s"),
    ("cookie_bigip_f5", ("-h",), r"\bF5 cookie\b"),
    ("HTTP_headerAge", ("-h",), r"^\s*HTTP Age\b"),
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
    "-h": "HTTP response headers",
}
SECONDS = {"-E": 150, "-p": 20, "-S": 30, "-s": 40, "-f": 40, "-P": 40, "-A": 40, "-L": 40}
# A result line that says the problem is not there (any more).
REFUTED = r"\bnot vulnerable\b|\(OK\)|^\s*\S+(?: \S+)?\s+not offered\b|\bOk via\b"
CIPHER_KEEP = (
    r"^Hexcode\s",
    r"^-{20,}$",
    r"^\s*(?:SSLv2|SSLv3|TLS 1(?:\.[123])?|TLSv1(?:\.[123])?)\s*$",
)


# ProbeGoblin's plain names for testssl ids (probegoblin/modules/tls.py LABELS). Titles read
# "<Group>: <name>", or "<Group>: <id>" for ids without a name and in output saved before them.
NAMES = {
    "TLS 1.0": "TLS1",
    "TLS 1.1": "TLS1_1",
    "TLS 1.2": "TLS1_2",
    "TLS 1.3": "TLS1_3",
    "NULL ciphers (no encryption)": "cipherlist_NULL",
    "Anonymous ciphers (no authentication)": "cipherlist_aNULL",
    "Export ciphers": "cipherlist_EXPORT",
    "Low strength ciphers (64 bit, DES)": "cipherlist_LOW",
    "Triple DES and IDEA ciphers": "cipherlist_3DES_IDEA",
    "Obsoleted ciphers (CBC, no AEAD)": "cipherlist_OBSOLETED",
    "Average strength ciphers": "cipherlist_AVERAGE",
    "Strong ciphers without forward secrecy": "cipherlist_STRONG_NOFS",
    "Strong ciphers with forward secrecy": "cipherlist_STRONG_FS",
    "Server picks the cipher": "cipher_order",
    "Forward secrecy": "FS",
    "ECDHE curves": "FS_ECDHE_curves",
    "Post-quantum key exchange": "FS_KEMs",
    "DH groups": "DH_groups",
    "Chain of trust": "cert_chain_of_trust",
    "Matches hostname": "cert_trust",
    "Common name": "cert_commonName",
    "Subject alternative names": "cert_subjectAltName",
    "Wildcard certificate": "cert_wildcard",
    "Expiry": "cert_expirationStatus",
    "Valid until": "cert_notAfter",
    "Signature algorithm": "cert_signatureAlgorithm",
    "Key size": "cert_keySize",
    "Revocation (CRL or OCSP)": "cert_revocation",
    "Lifetime": "cert_extlifeSpan",
    "OCSP stapling": "OCSP_stapling",
    "Certificate transparency": "certificate_transparency",
    "Chain order problem": "certs_list_ordering_problem",
    "Intermediate OCSP": "intermediate_cert_badOCSP",
    "Secure renegotiation": "secure_renego",
    "Client-initiated renegotiation": "secure_client_renego",
    "CRIME (TLS compression)": "CRIME_TLS",
    "Heartbleed": "heartbleed",
    "CCS injection": "CCS",
    "Ticketbleed": "ticketbleed",
    "Opossum": "opossum",
    "POODLE (SSLv3)": "POODLE_SSL",
    "Downgrade protection (SCSV)": "fallback_SCSV",
    "LOGJAM common primes": "LOGJAM-common_primes",
    "Winshock": "winshock",
    "TLS 1.2 signature algorithms": "FS_TLS12_sig_algs",
    "TLS 1.3 signature algorithms": "FS_TLS13_sig_algs",
    "Key usage": "cert_keyUsage",
    "Extended key usage": "cert_extKeyUsage",
    "Serial number length": "cert_serialNumberLen",
    "eTLS (ETS) visibility information": "cert_eTLS",
    "OCSP must staple": "cert_mustStapleExtension",
    "Intermediate expiry": "intermediate_cert_expiration",
    "Intermediate valid until": "intermediate_cert_notAfter",
    "DNS CAA record": "DNS_CAArecord",
    "Session ticket lifetime": "TLS_session_ticket",
    "Redirect to plain HTTP": "insecure_redirect",
    "Private IP address in a header": "ipv4_in_header",
    "F5 BIG-IP cookie": "cookie_bigip_f5",
    "Age header": "HTTP_headerAge",
}


def id_for_name(name: str) -> str:
    """testssl id for a plain name, a cipher-order or BEAST CBC label, or an id as it is.
    A second certificate's id keeps testssl's " <hostCert#2>", so it has no plain name."""
    name = name.split(" <", 1)[0]
    if name in NAMES:
        return NAMES[name]
    if match := re.fullmatch(r"Server picks the cipher \((\S+)\)", name):
        return f"cipher_order-{match.group(1)}"
    if match := re.fullmatch(r"BEAST CBC ciphers \((\S+)\)", name):
        return f"BEAST_CBC_{match.group(1)}"
    return name


def testssl_id(title: str) -> str | None:
    if title in FIXED_TITLES:
        return FIXED_TITLES[title]
    match = re.fullmatch(rf"(?:{GROUPS}): (.+)", title)
    return id_for_name(match.group(1)) if match else None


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


CIPHER_LINE = re.compile(r"(?:CRITICAL|HIGH|MEDIUM|LOW|INFO) \(testssl [A-Z]+\) (.+?): ")
# Attacks ProbeGoblin 0.1.5 lists with the ciphers they need instead of on their own.
ATTACKS = ("SWEET32", "FREAK", "BEAST", "LUCKY13", "RC4")


def cipher_row(name: str) -> str:
    """The -E row naming this OpenSSL cipher; group 1 is what is weak in its IANA name, if it
    says so: "anon" up to the end, or "CBC"."""
    return rf"^(?=.*\s{re.escape(name)}(?:\s|$))(?:.*?_(anon_\S+|CBC(?=_)))?"


def _weaker_values(finding: Finding, target: Target) -> dict:
    """One item per Observed line: a cipher category (-s line), an attack that needs these
    ciphers (its own flag's line) or a cipher (-E row)."""
    items, names, flags = [], [], []
    for name in dict.fromkeys(CIPHER_LINE.findall(observed_text(finding))):
        item = id_for_name(name)
        found = check_for(item) if item.startswith("cipherlist_") or item in ATTACKS else None
        if item in ATTACKS:
            items.append(rf"^(?!.*(?:{REFUTED}))((?:{found[1]}).*)$")
            flags.append(found[0][0])
        elif found:
            # The category's -s line, only while testssl still says it is offered.
            items.append(rf"^(?=.*(?<!not )\boffered\b)((?:{found[1]}).*)$")
            flags.append("-s")
        else:
            items.append(cipher_row(name))
            flags.append("-E")
        names.append(name)
    if not items:
        raise Unsupported(Result.FAILED, "no ciphers listed in Observed")
    first = [f for f in ("-s", "-E") if f in flags]
    order = tuple(dict.fromkeys([*first, *flags]))
    seconds = sum(SECONDS.get(f, 40) for f in order)
    ciphers = _beast_values(finding, target)["ciphers"] if "BEAST" in names else {}
    return {"items": items, "names": names, "flags": order, "seconds": seconds, "ciphers": ciphers}


def _sslv3_values(finding: Finding, target: Target) -> dict:
    """SSLv3 offered, with POODLE when ProbeGoblin lists it there."""
    values = _values(finding, target)
    if "POODLE" not in observed_text(finding):
        return {**values, "items": [values["label"]], "names": ["SSLv3"]}
    flag, label = check_for("POODLE_SSL")
    return {
        **values,
        "items": [values["label"], rf"^(?!.*(?:{REFUTED}))(?:{label})"],
        "names": ["SSLv3", "POODLE"],
        "flags": (*values["flags"], *flag),
        "seconds": values["seconds"] + 25,
    }


def _wildcard_values(finding: Finding, _target: Target) -> dict:
    names = re.findall(r"\*\.[A-Za-z0-9.-]+[A-Za-z0-9]", finding.observed.text)
    if not names:
        raise Unsupported(Result.FAILED, "no wildcard names in Observed")
    return {"items": list(dict.fromkeys(names)), "flags": ("-S",), "seconds": SECONDS["-S"]}


def _cipher_values(finding: Finding, _target: Target) -> dict:
    name = finding.title.split(": ", 1)[1].strip()
    return {"cipher": name, "label": cipher_row(name), "flags": ("-E",), "seconds": SECONDS["-E"]}


# ProbeGoblin's protocol names in "CBC ciphers on <protocol>:" and testssl's in -A output.
BEAST_PROTOCOLS = {"SSLv3": "SSL3", "TLS 1.0": "TLS1"}
BEAST_LIST = re.compile(r"^CBC ciphers on (.+?): (.+)$")
BEAST_ROW = re.compile(r"^\s*(?:BEAST \(CVE-2011-3389\)\s+)?(SSL3|TLS1):\s")
BEAST_END = re.compile(r"^\s*(?:VULNERABLE|not vulnerable)|^\s*\S+ \(CVE-|^\s*$")


def _beast_values(finding: Finding, target: Target) -> dict:
    values = _values(finding, target) if finding.title != "Weaker ciphers offered" else {}
    ciphers: dict[str, list[str]] = {}
    for line in observed_entries(finding):
        match = BEAST_LIST.match(line.strip())
        if match and match.group(1) in BEAST_PROTOCOLS:
            ciphers[BEAST_PROTOCOLS[match.group(1)]] = match.group(2).split()
    return {**values, "ciphers": ciphers}


def _beast_ciphers(lines, values) -> str | None:
    """Box each cipher Observed lists in its own protocol's rows (SSL3: or TLS1: and the rows
    under it), so a cipher offered on both is only boxed where ProbeGoblin named it."""
    wanted = values.get("ciphers") or {}
    protocol = None
    for line in lines:
        if row := BEAST_ROW.match(line.text):
            protocol = row.group(1)
        elif protocol and BEAST_END.match(line.text):
            protocol = None
        for name in wanted.get(protocol, ()) if protocol else ():
            for found in re.finditer(rf"(?<![\w-]){re.escape(name)}(?![\w-])", line.text):
                line.boxes = merge([*line.boxes, found.span()])
    return None


LISTED = re.compile(r"^\s*(?:KEMs|Elliptic curves|TLS 1\.[23] sig_algs) offered\b")


def _listed_rows(lines, _values) -> str | None:
    """testssl wraps long lists: box the rows under a boxed list too."""
    inside = False
    for line in lines:
        if LISTED.match(line.text):
            inside = bool(line.boxes)
        elif inside and re.match(r"^ {20,}\S", line.text):
            start = len(line.text) - len(line.text.lstrip())
            line.boxes = [(start, len(line.text.rstrip()))]
        else:
            inside = False
    return None


RULES = [
    Rule(
        "TLS",
        r"Vulnerabilities: BEAST(?:_CBC_\S+| CBC ciphers \(\S+\))?",
        "testssl -A per IP; box the BEAST lines and each CBC cipher Observed lists, in the rows "
        "of its protocol",
        runner="testssl",
        tools=("testssl",),
        http=False,
        values=_beast_values,
        boxes=(
            Box(
                "<<label>>",
                "<<testssl_id>> line",
                per_finding=True,
                raw=True,
                refute=REFUTED,
            ),
        ),
        verify=_beast_ciphers,
        group="tls <<flag>> <<target>>",
        group_title="<<group_title>>",
    ),
    Rule(
        "TLS",
        "Certificate revoked",
        "manual: asking the certificate authority contacts a host that is not in the scan",
        kind=MANUAL,
        reason="needs a request to the certificate authority, which is not in the input; run "
        "testssl -S --phone-out by hand",
    ),
    Rule(
        "TLS",
        "SSLv3 offered",
        "testssl -p, and -O when POODLE is listed, per IP; box the SSLv3 and POODLE lines",
        runner="testssl",
        tools=("testssl",),
        http=False,
        when=lambda f: "POODLE" in observed_text(f),
        values=_sslv3_values,
        boxes=(Box("<<item>>", "SSLv3 or POODLE line", raw=True, each="items"),),
    ),
    Rule(
        "TLS",
        "Weaker ciphers offered",
        "testssl -s, -E and a flag for each attack listed, per IP; box each category and attack "
        "line, and CBC in each listed cipher's IANA name (else its row)",
        runner="testssl",
        tools=("testssl",),
        http=False,
        values=_weaker_values,
        boxes=(
            Box(
                "<<item>>",
                "listed cipher or category",
                whole_line=False,
                raw=True,
                each="items",
                line_fallback=True,
            ),
        ),
        verify=_beast_ciphers,
        keep=CIPHER_KEEP,
        group="tls ciphers <<target>>",
        group_title="weaker ciphers offered",
    ),
    Rule(
        "TLS",
        "Wildcard certificate in use",
        "testssl -S per IP; box each wildcard name in the Common Name and SAN lines",
        runner="testssl",
        tools=("testssl",),
        http=False,
        values=_wildcard_values,
        boxes=(
            Box(
                r"^\s*(?:Common Name \(CN\)|subjectAltName \(SAN\))\s.*?(<<item>>)(?![\w.-])",
                "wildcard name",
                whole_line=False,
                each="items",
            ),
        ),
        group="tls wildcard <<target>>",
        group_title="wildcard certificate",
    ),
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
        verify=_listed_rows,
        group="tls <<flag>> <<target>>",
        group_title="<<group_title>>",
    ),
]
