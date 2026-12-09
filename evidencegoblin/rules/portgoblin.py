"""PortGoblin: one image per host, from the same read-only checks PortGoblin ran.

Commands follow PortGoblin's own Reproduce form, `nmap -Pn -sV --script <scripts> -p <port>
<ip>`, with only the NSE scripts and script arguments PortGoblin used. Interactive tools in
its Reproduce (ftp, ssh -vv, xdpyinfo, redis-cli) are replaced by that nmap form. UDP scans
need root; the SMB session checks repeat PortGoblin's netexec or smbclient call exactly.

Several problems of one kind on one host and port arrive as a group finding (for example
"Weak SSH algorithms offered") with one numbered line per problem; a single problem keeps its
own title. Both box the same evidence: a single title its own problem, a group the problems
its lines name, or all of that kind where PortGoblin cut Observed inside that host's lines.
IDs are numbered per report, so nothing here depends on the number.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import UTC, datetime
from functools import lru_cache
from urllib.parse import urlsplit

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.render import merge
from evidencegoblin.rules import (
    BODY,
    MANUAL,
    Box,
    Rule,
    Unsupported,
    find_tool,
    is_dns_name,
    observed_lines,
)

NMAP = ("nmap", "-Pn", "-sV")
PORT_LINE = r"^<<port>>/(?:tcp|udp)\s+open"
LDAP_ARGS = "ldap.maxobjects=1,ldap.attrib=distinguishedName"
NUMBERED = re.compile(r"(?:^|\s)\d+\. (?:CRITICAL|HIGH|MEDIUM|LOW|INFO|ISSUE) (.+?): ", re.M)


def nse(
    prefix: str,
    title: str,
    scripts: str,
    describe: str,
    *boxes: Box,
    args: str | None = None,
    udp: bool = False,
    need_any: bool = False,
    values=None,
    verify=None,
    when=None,
) -> Rule:
    command = [*NMAP, *(["-sU"] if udp else [])]
    if scripts.startswith("ssl-"):
        values = _with_sni(values)  # TLS scripts send the name PortGoblin sent
    if scripts:
        command += ["--script", scripts]
    if args:
        command += ["--script-args", args]
    command += ["-p", "<<port>>", "<<host>>"]
    return Rule(
        prefix,
        title,
        describe,
        tool="portgoblin",
        runner="exec",
        command=tuple(command),
        tools=("nmap",),
        http=False,
        root=udp,
        need_any=need_any,
        values=values,
        verify=verify,
        when=when,
        boxes=boxes,
        seconds=60 if udp else 25,
    )


SERVER_NAME = re.compile(r"(?:^|[\s',])tls\.servername=([^\s',]+)")


def server_name(finding: Finding, target: Target) -> str | None:
    """The SNI name PortGoblin's TLS check sent to this host and port (tls.servername in its
    nmap Reproduce), if it is a plain DNS name. Without it a server with several sites may
    answer with its default certificate and ciphers."""
    port = urlsplit(finding.url).port
    for step in finding.reproduce:
        words = step.split()
        if "nmap" not in words[:2] or target.host not in words or "-p" not in words[:-1]:
            continue
        ports = words[words.index("-p") + 1].split(",")
        found = SERVER_NAME.search(step)
        if found and (port is None or str(port) in ports) and is_dns_name(found.group(1)):
            return found.group(1)
    return None


def _with_sni(hook):
    def values(finding: Finding, target: Target) -> dict:
        found = dict(hook(finding, target)) if hook else {}
        name = server_name(finding, target)
        if name:
            found["script_args"] = f"tls.servername={name}"
        return found

    return values


def any_of(*patterns: str, label: str = "result line", scope: str = "last") -> tuple[Box, ...]:
    return tuple(Box(p, label, required=False, scope=scope) for p in patterns)


def alternatives(titles) -> str:
    """Titles as a regex alternation that still reads well in `evidencegoblin rules`."""
    return "|".join(re.escape(t).replace("\\ ", " ").replace("\\-", "-") for t in titles)


def titles_of(finding: Finding, known) -> list[str]:
    """Which known single titles a finding stands for: its own title, a group's numbered
    lines ('192.0.2.5:22: 1. LOW SSH CBC mode ciphers offered: aes128-cbc'), or all of them
    when Observed was cut or the output predates the single titles."""
    if finding.title in known:
        return [finding.title]
    if finding.observed.cut:
        return list(known)
    listed = [t for t in dict.fromkeys(NUMBERED.findall(finding.observed.text)) if t in known]
    return listed or list(known)


def any_line_boxed(lines) -> bool:
    return any(line.boxes for line in lines)


# Certificates (portgoblin/checks/tls.py)


def _field(lines, name: str):
    """(line, value) of the first 'name: value' in nmap ssl-cert output."""
    for line in lines:
        if f"{name}:" in line.text:
            return line, line.text.split(f"{name}:", 1)[1].strip()
    return None, ""


def _expired(lines, _values=None) -> str | None:
    _line, value = _field(lines, "Not valid after")
    try:
        when = datetime.fromisoformat(value.replace(" ", "T")).replace(tzinfo=UTC)
    except ValueError:
        return f"could not read the expiry date {value!r}"
    if when >= datetime.now(UTC):
        return f"no longer reported: certificate valid until {value}"
    return None


def _self_signed(lines, _values=None) -> str | None:
    _, subject = _field(lines, "Subject")
    _, issuer = _field(lines, "Issuer")
    if not subject or subject != issuer:
        return "no longer reported: subject and issuer differ"
    return None


CERT_TITLES = {
    "TLS certificate key under 2048 bits": "key",
    "TLS certificate signed with MD5": "md5",
    "TLS certificate signed with SHA-1": "sha1",
}


def _cert_problems(finding: Finding, _target: Target) -> dict:
    return {"cert_problems": [CERT_TITLES[t] for t in titles_of(finding, CERT_TITLES)]}


def _weak_cert(lines, values=None) -> str | None:
    """PortGoblin's test: RSA or DSA under 2048 bits, or an MD5 or SHA-1 signature. Each title
    is held to its own problem; a line that proves none of the wanted ones is not boxed."""
    wanted = (values or {}).get("cert_problems") or list(CERT_TITLES.values())
    _, key_type = _field(lines, "Public Key type")
    bits_line, bits = _field(lines, "Public Key bits")
    signature_line, signature = _field(lines, "Signature Algorithm")
    weak = {
        "key": key_type.lower() in ("rsa", "dsa") and bits.isdigit() and int(bits) < 2048,
        "md5": "md5" in signature.lower(),
        "sha1": "sha1" in signature.lower(),
    }
    if bits_line is not None and not (weak["key"] and "key" in wanted):
        bits_line.boxes = []
    if signature_line is not None and not any(weak[w] for w in ("md5", "sha1") if w in wanted):
        signature_line.boxes = []
    if not any(weak[w] for w in wanted):
        return f"no longer reported: {key_type} {bits}-bit key, {signature}"
    return None


# SSH (portgoblin/checks/ssh.py CATEGORIES): section, algorithm pattern, title. An algorithm
# counts in the first category that matches it, as in PortGoblin.
SSH_CATEGORIES: list[tuple[str, re.Pattern, str]] = [
    ("encryption_algorithms", re.compile(r"^none$"), "SSH none cipher offered"),
    ("mac_algorithms", re.compile(r"^none$"), "SSH none MAC offered"),
    ("encryption_algorithms", re.compile(r"^arcfour"), "SSH RC4 ciphers offered"),
    ("kex_algorithms", re.compile(r"group1-"), "SSH 1024-bit group key exchange offered"),
    (
        "encryption_algorithms",
        re.compile(r"^(3des|blowfish|cast128|des)"),
        "SSH 64-bit block ciphers offered",
    ),
    ("encryption_algorithms", re.compile(r"-cbc(@|$)"), "SSH CBC mode ciphers offered"),
    ("kex_algorithms", re.compile(r"-sha1(-|@|$)"), "SSH SHA-1 key exchange offered"),
    ("mac_algorithms", re.compile(r"md5"), "SSH MD5 MACs offered"),
    ("mac_algorithms", re.compile(r"-96(@|$)"), "SSH 96-bit MACs offered"),
    ("server_host_key_algorithms", re.compile(r"^ssh-dss$"), "SSH DSA host key offered"),
    (
        "server_host_key_algorithms",
        re.compile(r"^ssh-rsa$"),
        "SSH RSA SHA-1 host key signature offered",
    ),
]
SSH_TITLES = [title for _, _, title in SSH_CATEGORIES]
SSH_SECTION = re.compile(r"^\|_?\s+(\w+_algorithms):\s*\(\d+\)\s*$")
SSH_NAME = re.compile(r"^(\|_?\s+)(\S+)\s*$")


def _ssh_titles(finding: Finding, _target: Target) -> dict:
    return {"ssh_titles": titles_of(finding, SSH_TITLES)}


def _weak_ssh(lines, values=None) -> str | None:
    """Box each algorithm, in its own section, that falls in a wanted category."""
    wanted = set((values or {}).get("ssh_titles") or SSH_TITLES)
    section = None
    for line in lines:
        header = SSH_SECTION.match(line.text)
        if header:
            section = header.group(1)
            continue
        name = SSH_NAME.match(line.text)
        if not name or section is None:
            continue
        for category, pattern, title in SSH_CATEGORIES:
            if category == section and pattern.search(name.group(2)):
                if title in wanted:
                    start = len(name.group(1))
                    line.boxes = merge([*line.boxes, (start, start + len(name.group(2)))])
                break
    if not any_line_boxed(lines):
        return f"no longer reported: {', '.join(t for t in SSH_TITLES if t in wanted)}"
    return None


# TLS protocols (portgoblin/checks/tls.py PROTOCOLS)
PROTOCOL_TITLES = {
    "SSLv2 offered": "SSLv2",
    "SSLv3 offered": "SSLv3",
    "TLS 1.0 offered": "TLSv1.0",
    "TLS 1.1 offered": "TLSv1.1",
}


def _protocols(finding: Finding, _target: Target) -> dict:
    """A single title's protocol, else every legacy protocol Observed names, else all four."""
    if finding.title in PROTOCOL_TITLES:
        return {"items": [PROTOCOL_TITLES[finding.title]]}
    named = re.findall(r"\b(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1)\b", finding.observed.text)
    if finding.observed.cut or not named:
        return {"items": list(PROTOCOL_TITLES.values())}
    return {"items": list(dict.fromkeys(named))}


# TLS ciphers (portgoblin/checks/tls.py WARNINGS and SUITE_NAMES): the ssl-enum-ciphers
# warning each title comes from, and which suites it names.
CIPHER_TITLES: dict[str, tuple[str, str | None]] = {
    "Anonymous key exchange cipher suites offered": (r"Anonymous key exchange", r"_anon_"),
    "Export cipher suites offered": (r"Export key exchange", r"EXPORT"),
    "RC4 cipher suites offered": (r"Broken cipher RC4", r"_RC4_"),
    "64-bit block cipher suites offered": (r"64-bit block cipher", r"3DES|IDEA|_DES_"),
    "CBC cipher suites in SSLv3": (r"CBC-mode cipher in SSLv3", None),
    "Cipher suites with MD5 integrity offered": (r"Ciphersuite uses MD5", r"_MD5$"),
    "Key exchange weaker than the certificate offered": (
        r"Key exchange .* of lower strength than certificate key",
        None,
    ),
    "No forward secrecy": (r"Forward Secrecy not supported", None),
}
GRADED = re.compile(r"Cipher suites graded ([A-F]) by nmap offered")
GRADES = "CDEF"  # PortGoblin's weak grades
SUITE_LINE = re.compile(r"^\|_?\s+((?:TLS|SSL)_\S+).* - ([A-F])\s*$")
SCRIPT_LINE = re.compile(r"^\|_?\s+(\S.*?)\s*$")


def _cipher_titles(finding: Finding, _target: Target) -> dict:
    if finding.title in CIPHER_TITLES or GRADED.fullmatch(finding.title):
        return {"cipher_titles": [finding.title]}
    listed = [
        title
        for title in dict.fromkeys(NUMBERED.findall(finding.observed.text))
        if title in CIPHER_TITLES or GRADED.fullmatch(title)
    ]
    if finding.observed.cut:
        listed = []
    every = [*CIPHER_TITLES, "Cipher suites graded C by nmap offered"]
    return {"cipher_titles": listed or every}


def _weak_ciphers(lines, values=None) -> str | None:
    """Box the warning and the suites behind each wanted title; for a grade title, every
    suite nmap graded that low or lower and the least strength line."""
    titles = (values or {}).get("cipher_titles") or list(CIPHER_TITLES)
    warnings = [re.compile(rf"^{CIPHER_TITLES[t][0]}") for t in titles if t in CIPHER_TITLES]
    suites = [
        re.compile(CIPHER_TITLES[t][1])
        for t in titles
        if t in CIPHER_TITLES and CIPHER_TITLES[t][1]
    ]
    grades = [m.group(1) for t in titles if (m := GRADED.fullmatch(t)) and m.group(1) in GRADES]
    graded = GRADES[GRADES.index(min(grades)) :] if grades else ""
    for line in lines:
        suite = SUITE_LINE.match(line.text)
        if suite:
            if any(p.search(suite.group(1)) for p in suites) or suite.group(2) in graded:
                line.boxes = merge([*line.boxes, (0, len(line.text))])
            continue
        text = SCRIPT_LINE.match(line.text)
        if not text:
            continue
        least = re.match(r"least strength:\s*([A-F])", text.group(1))
        if (least and least.group(1) in graded) or any(p.search(text.group(1)) for p in warnings):
            line.boxes = merge([*line.boxes, (0, len(line.text))])
    if not any_line_boxed(lines):
        return f"no longer reported: {', '.join(titles)}"
    return None


# SMB signing (portgoblin/checks/smb.py signing_problems): the nmap text each title reads.
SIGNING_TITLES = {
    "SMB signing not required": r"Message signing enabled but not required",
    "SMB signing disabled": r"Message signing (?:is )?disabled",
    "SMBv1 signing not required": r"message_signing:\s*supported",
    "SMBv1 signing disabled": r"message_signing:\s*disabled",
}


def _signing(finding: Finding, _target: Target) -> dict:
    return {"items": [SIGNING_TITLES[t] for t in titles_of(finding, SIGNING_TITLES)]}


@lru_cache(maxsize=4)
def netexec_safe(name: str) -> bool:
    """PortGoblin's rule: only netexec builds with --file-write-check list shares read-only."""
    path = shutil.which(name)
    if path is None:
        return False
    try:
        result = subprocess.run(
            [path, "smb", "--help"], capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return "--file-write-check" in result.stdout + result.stderr


def _smb_session(finding: Finding, target: Target) -> dict:
    """Repeat PortGoblin's call: netexec if it used netexec (and this build is safe). Null or
    guest comes from the title, as IDs are numbered per report."""
    guest = " guest session" in finding.title
    host = target.host
    used = next(
        (r for r in finding.reproduce if host in r),
        finding.reproduce[0] if finding.reproduce else "",
    )
    netexec = find_tool("netexec")
    if used.startswith(("netexec", "nxc")) and netexec and netexec_safe(netexec):
        user = "guest" if guest else ""
        return {"argv": [netexec, "smb", host, "-u", user, "-p", "", "--shares"]}
    if find_tool("smbclient"):
        if guest:
            return {"argv": ["smbclient", "-L", f"//{host}", "-U", "guest%", "-g"]}
        return {"argv": ["smbclient", "-N", "-L", f"//{host}", "-g"]}
    if netexec and not netexec_safe(netexec):
        reason = "this netexec build may write to shares and smbclient is not installed"
        raise Unsupported(Result.MANUAL, reason)
    raise Unsupported(Result.FAILED, "netexec or smbclient not installed")


def _web_base(finding: Finding, target: Target) -> dict:
    """http or https as PortGoblin used it (its Reproduce names the scheme)."""
    port = finding.url.rsplit(":", 1)[-1]
    scheme = "http"
    for step in finding.reproduce:
        if f"https://{target.host}:{port}" in step:
            scheme = "https"
    base = f"{scheme}://{target.host}:{port}"
    return {"base": base, "urls": [f"{base}/", f"{base}/_cat/indices?h=index"]}


# Internet exposure and provider addresses (portgoblin/analysis/external.py)

EXPOSE_TITLES = (
    "File sharing or RPC service exposed to the internet",
    "Database service exposed to the internet",
    "Remote administration service exposed to the internet",
    "Container or orchestration API exposed to the internet",
    "SNMP exposed to the internet",
    "SSH exposed to the internet",
)
SCOPE_TITLE = "Address may belong to a CDN or hosting provider"
PROVIDER = re.compile(
    r"^(?:reverse DNS (?P<name>\S+)"
    r"|port (?P<port>\d+) (?P<kind>product|Server header) (?P<word>.+?))"
    r" \((?P<provider>[^()]+)\)$"
)


def provider_evidence(finding: Finding) -> re.Match | None:
    """Why PortGoblin thinks the address is a provider's: 'reverse DNS <name> (Provider)',
    'port N product <product> (Provider)' or 'port N Server header <value> (Provider)'.
    Single-host saves put the address first ('192.0.2.5: reverse DNS ...')."""
    address = urlsplit(finding.url).hostname or ""
    for line in observed_lines(finding):
        found = PROVIDER.match(line.removeprefix(f"{address}: "))
        if found:
            return found
    return None


def _provider_kind(kind: str):
    def when(finding: Finding) -> bool:
        found = provider_evidence(finding)
        if found is None:
            return kind == "unknown"
        return (found.group("kind") or "dns") == kind

    return when


def _provider_values(finding: Finding, _target: Target) -> dict:
    found = provider_evidence(finding)
    if found is None:
        raise Unsupported(Result.FAILED, "Observed does not say why (reverse DNS, product, header)")
    if found.group("name") and not is_dns_name(found.group("name").rstrip(".")):
        raise Unsupported(Result.FAILED, f"not a DNS name: {found.group('name')}")
    return {k: v for k, v in found.groupdict().items() if v is not None}


RULES = [
    nse(
        "CLEAR",
        r"Telnet exposed|rlogin, rsh or rexec exposed",
        "",
        "nmap -Pn -sV -p <port>; box the open port line",
        Box(PORT_LINE, "open port line"),
    ),
    nse(
        "CLEAR",
        r"TFTP exposed|TFTP possibly exposed",
        "",
        "nmap -Pn -sV -sU -p <port> (root); box the port line",
        Box(r"^<<port>>/udp\s+(?:open|open\|filtered)\s", "UDP port line"),
        udp=True,
    ),
    nse(
        "FTP",
        "Anonymous FTP login allowed",
        "ftp-anon",
        "nmap ftp-anon; box the anonymous login line",
        Box(r"Anonymous FTP login allowed", "Anonymous FTP login allowed"),
    ),
    nse(
        "SSH",
        "Weak SSH algorithms offered|" + alternatives(SSH_TITLES),
        "ssh2-enum-algos",
        "nmap ssh2-enum-algos; box the algorithms of the title's kind (a group: each listed)",
        values=_ssh_titles,
        verify=_weak_ssh,
    ),
    nse(
        "TLS",
        "Legacy SSL or TLS protocols? offered|" + alternatives(PROTOCOL_TITLES),
        "ssl-enum-ciphers",
        "nmap ssl-enum-ciphers; box the legacy protocol headings named",
        Box(r"^\|_?\s+(<<item>>):", "legacy protocol", whole_line=False, each="items"),
        values=_protocols,
    ),
    nse(
        "TLS",
        "Weak TLS cipher suites offered|Cipher suites graded [A-F] by nmap offered|"
        + alternatives(CIPHER_TITLES),
        "ssl-enum-ciphers",
        "nmap ssl-enum-ciphers; box the nmap warning and the suites behind the title",
        values=_cipher_titles,
        verify=_weak_ciphers,
    ),
    nse(
        "TLS",
        "Expired TLS certificate",
        "ssl-cert",
        "nmap ssl-cert; box the Not valid after line (checked to be in the past)",
        Box(r"Not valid after:", "Not valid after"),
        verify=_expired,
    ),
    nse(
        "TLS",
        "Self-signed TLS certificate",
        "ssl-cert",
        "nmap ssl-cert; box the Subject and Issuer lines (checked to be equal)",
        Box(r"Subject:", "Subject"),
        Box(r"Issuer:", "Issuer"),
        verify=_self_signed,
    ),
    nse(
        "TLS",
        "Weak TLS certificate key or signature|" + alternatives(CERT_TITLES),
        "ssl-cert",
        "nmap ssl-cert; box an RSA or DSA key under 2048 bits or an MD5 or SHA-1 signature",
        *any_of(r"Public Key bits:", r"(?i)Signature Algorithm:.*(?:md5|sha1)", label="weak"),
        need_any=True,
        values=_cert_problems,
        verify=_weak_cert,
    ),
    nse(
        "SMB",
        "SMB signing weaknesses|" + alternatives(SIGNING_TITLES),
        "smb2-security-mode,smb-security-mode",
        "nmap smb2-security-mode and smb-security-mode; box the signing results named",
        Box("(?i)<<item>>", "signing result", raw=True, each="items"),
        values=_signing,
    ),
    nse(
        "SMB",
        "SMBv1 enabled",
        "smb-protocols",
        "nmap smb-protocols; box the SMBv1 dialect",
        Box(r"NT LM 0\.12|SMBv1", "SMBv1 dialect"),
    ),
    Rule(
        "SMB",
        r"SMB (?:null|guest) session share listing|SMB (?:null|guest) session accepted",
        "netexec or smbclient exactly as PortGoblin ran it; box the shares or accepted session",
        tool="portgoblin",
        runner="exec",
        tools=(),
        http=False,
        merge_stderr=True,
        values=_smb_session,
        need_any=True,
        boxes=any_of(
            r"\s(?:READ|WRITE|READ,WRITE)\s",
            r"^(?:Disk|IPC|Printer)\|",
            r"\[\+\]",
            r"Anonymous login successful",
            label="share or accepted session",
        ),
        seconds=15,
    ),
    nse(
        "SNMP",
        "SNMP community public readable",
        "snmp-sysdescr",
        "nmap -sU snmp-sysdescr with community public (root); box the sysDescr line",
        Box(r"snmp-sysdescr:\s*\S", "sysDescr"),
        args="snmpcommunity=public",
        udp=True,
    ),
    nse(
        "IPMI",
        "IPMI cipher zero accepted",
        "ipmi-cipher-zero",
        "nmap -sU ipmi-cipher-zero (root); box State: VULNERABLE",
        Box(r"State: VULNERABLE", "State: VULNERABLE"),
        udp=True,
    ),
    nse(
        "IPMI",
        "IPMI exposed",
        "ipmi-version",
        "nmap -sU ipmi-version (root); box the version lines",
        *any_of(r"(?:Version|UserAuth|PassAuth|Level):", label="IPMI version"),
        udp=True,
        need_any=True,
    ),
    nse(
        "LDAP",
        "LDAP anonymous search allowed",
        "ldap-search",
        "nmap ldap-search (1 object, DN only, as PortGoblin); box the returned dn",
        Box(r"\bdn:\s*\S", "dn"),
        args=LDAP_ARGS,
    ),
    nse(
        "LDAP",
        "LDAP naming contexts readable",
        "ldap-rootdse",
        "nmap ldap-rootdse; box the namingContexts lines",
        Box(r"namingContexts:", "namingContexts"),
    ),
    nse(
        "NFS",
        "NFS exports visible",
        "nfs-showmount",
        "nmap nfs-showmount; box each export",
        Box(r"^\|_?\s+/\S*", "export"),
    ),
    nse(
        "RSYNC",
        "rsync modules listed",
        "rsync-list-modules",
        "nmap rsync-list-modules; box each module",
        Box(r"^\|_?\s{2,}[^\s:|][^:]*$", "module"),
    ),
    Rule(
        "RSYNC",
        "rsync daemon: module list not confirmed",
        "manual: PortGoblin could not confirm the module list",
        tool="portgoblin",
        kind=MANUAL,
        reason="module list not confirmed; follow the manual steps",
    ),
    nse(
        "RDP",
        "RDP without NLA",
        "rdp-enum-encryption",
        "nmap rdp-enum-encryption; box the non-NLA layers that succeeded",
        Box(r"(?:Native RDP|SSL|RDSTLS):\s*SUCCESS", "non-NLA layer"),
    ),
    nse(
        "RDP",
        "RDP discloses host and domain names",
        "rdp-ntlm-info",
        "nmap rdp-ntlm-info; box the name lines",
        Box(
            r"(?:Target_Name|NetBIOS_Domain_Name|NetBIOS_Computer_Name|DNS_Domain_Name|"
            r"DNS_Computer_Name|DNS_Tree_Name|Product_Version):",
            "host or domain name",
        ),
    ),
    nse(
        "VNC",
        "VNC with no authentication",
        "vnc-info",
        "nmap vnc-info; box the None security type",
        *any_of(r"None \(1\)", r"does not require authentication", label="no authentication"),
        need_any=True,
    ),
    nse(
        "X11",
        "Open X11 server",
        "x11-access",
        "nmap x11-access; box access granted",
        *any_of(r"access is granted", r"X11 \(open\)", label="access granted"),
        need_any=True,
    ),
    nse(
        "REDIS",
        "Unauthenticated Redis",
        "redis-info",
        "nmap redis-info; box the version and role",
        Box(r"Version:", "Version"),
        Box(r"Role:", "Role", required=False),
    ),
    nse(
        "MONGO",
        "Unauthenticated MongoDB",
        "mongodb-databases",
        "nmap mongodb-databases; box the database names",
        Box(r"name = \S+", "database name", whole_line=False),
    ),
    Rule(
        "ES",
        "Unauthenticated Elasticsearch",
        "curl / and /_cat/indices?h=index; box the cluster name, version and indices",
        tool="portgoblin",
        command=BODY,
        urls="urls",
        http=False,
        values=_web_base,
        need_any=True,
        boxes=any_of(
            r"\"cluster_name\"\s*:\s*\"[^\"]*\"",
            r"\"number\"\s*:\s*\"[^\"]*\"",
            r"^[a-z0-9][a-z0-9._-]*$|^\.[a-z0-9._-]+$",
            label="cluster name, version or index",
            scope="all",
        ),
    ),
    Rule(
        "DOCKER",
        "Unauthenticated Docker API",
        "curl /version; box Version and ApiVersion",
        tool="portgoblin",
        command=BODY,
        url="<<base>>/version",
        http=False,
        values=_web_base,
        boxes=(Box(r"\"(?:Version|ApiVersion)\"\s*:\s*\"[^\"]*\"", "version", whole_line=False),),
    ),
    Rule(
        "VER",
        ".+",
        "nmap -Pn -sV -p <port> (-sU for UDP, root); box the service version line",
        tool="portgoblin",
        runner="exec",
        command=(*NMAP, "-p", "<<port>>", "<<host>>"),
        tools=("nmap",),
        http=False,
        when=lambda f: f.url.startswith("tcp://"),
        boxes=(Box(PORT_LINE, "service version line"),),
    ),
    Rule(
        "VER",
        ".+",
        "nmap -Pn -sV -sU -p <port> (root); box the service version line",
        tool="portgoblin",
        runner="exec",
        command=(*NMAP, "-sU", "-p", "<<port>>", "<<host>>"),
        tools=("nmap",),
        http=False,
        root=True,
        boxes=(Box(PORT_LINE, "service version line"),),
        seconds=60,
    ),
    Rule(
        "EOL",
        "End-of-life software: .+",
        "nmap -Pn -sV -p <port>; box the service version line",
        tool="portgoblin",
        runner="exec",
        command=(*NMAP, "-p", "<<port>>", "<<host>>"),
        tools=("nmap",),
        http=False,
        when=lambda f: f.url.startswith("tcp://"),
        boxes=(Box(PORT_LINE, "service version line"),),
    ),
    Rule(
        "EOL",
        "End-of-life software: .+",
        "nmap -Pn -sV -sU -p <port> (root); box the service version line",
        tool="portgoblin",
        runner="exec",
        command=(*NMAP, "-sU", "-p", "<<port>>", "<<host>>"),
        tools=("nmap",),
        http=False,
        root=True,
        boxes=(Box(PORT_LINE, "service version line"),),
        seconds=60,
    ),
    nse(
        "EXPOSE",
        alternatives(EXPOSE_TITLES),
        "",
        "nmap -Pn -sV -sU -p <port> (root); box the open UDP port line",
        Box(r"^<<port>>/udp\s+open\s", "open UDP port line"),
        udp=True,
        when=lambda f: f.url.startswith("udp://"),
    ),
    nse(
        "EXPOSE",
        alternatives(EXPOSE_TITLES),
        "",
        "nmap -Pn -sV -p <port>; box the open port line and its service",
        Box(PORT_LINE, "open port line"),
    ),
    Rule(
        "SCOPE",
        SCOPE_TITLE,
        "nmap -sL <ip> (reverse DNS only, nothing sent to the host); box the name",
        tool="portgoblin",
        runner="exec",
        command=("nmap", "-sL", "<<host>>"),
        tools=("nmap",),
        http=False,
        when=_provider_kind("dns"),
        values=_provider_values,
        boxes=(Box(r"Nmap scan report for <<name>>", "reverse DNS <<name>>"),),
        seconds=5,
    ),
    nse(
        "SCOPE",
        SCOPE_TITLE,
        "",
        "nmap -Pn -sV -p <port>; box the port line with the provider's product",
        Box(r"(?i)^<<port>>/tcp\s+open\s.*<<word>>", "product <<word>>"),
        values=_provider_values,
        when=_provider_kind("product"),
    ),
    nse(
        "SCOPE",
        SCOPE_TITLE,
        "http-server-header",
        "nmap http-server-header -p <port>; box the provider's Server header",
        Box(r"(?i)http-server-header:.*<<word>>|^\|_?\s+<<word>>", "Server header <<word>>"),
        values=_provider_values,
        when=_provider_kind("Server header"),
    ),
    Rule(
        "SCOPE",
        SCOPE_TITLE,
        "manual: Observed does not say why the address looks like a provider's",
        kind=MANUAL,
        tool="portgoblin",
        when=_provider_kind("unknown"),
        reason="check reverse DNS and the service banners for the provider's name",
    ),
]
