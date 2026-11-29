"""PortGoblin: one image per host, from the same read-only checks PortGoblin ran.

Commands follow PortGoblin's own Reproduce form, `nmap -Pn -sV --script <scripts> -p <port>
<ip>`, with only the NSE scripts and script arguments PortGoblin used. Interactive tools in
its Reproduce (ftp, ssh -vv, xdpyinfo, redis-cli) are replaced by that nmap form. UDP scans
need root; the SMB session checks repeat PortGoblin's netexec or smbclient call exactly.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import UTC, datetime
from functools import lru_cache

from evidencegoblin.models import Finding, Result, Target
from evidencegoblin.rules import BODY, MANUAL, Box, Rule, Unsupported, find_tool

NMAP = ("nmap", "-Pn", "-sV")
PORT_LINE = r"^<<port>>/(?:tcp|udp)\s+open"
LDAP_ARGS = "ldap.maxobjects=1,ldap.attrib=distinguishedName"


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
) -> Rule:
    command = [*NMAP, *(["-sU"] if udp else [])]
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
        boxes=boxes,
        seconds=60 if udp else 25,
    )


def any_of(*patterns: str, label: str = "result line", scope: str = "last") -> tuple[Box, ...]:
    return tuple(Box(p, label, required=False, scope=scope) for p in patterns)


def _field(lines, name: str):
    """(line, value) of the first 'name: value' in nmap ssl-cert output."""
    for line in lines:
        if f"{name}:" in line.text:
            return line, line.text.split(f"{name}:", 1)[1].strip()
    return None, ""


def _expired(lines) -> str | None:
    _line, value = _field(lines, "Not valid after")
    try:
        when = datetime.fromisoformat(value.replace(" ", "T")).replace(tzinfo=UTC)
    except ValueError:
        return f"could not read the expiry date {value!r}"
    if when >= datetime.now(UTC):
        return f"no longer reported: certificate valid until {value}"
    return None


def _self_signed(lines) -> str | None:
    _, subject = _field(lines, "Subject")
    _, issuer = _field(lines, "Issuer")
    if not subject or subject != issuer:
        return "no longer reported: subject and issuer differ"
    return None


def _weak_cert(lines) -> str | None:
    """PortGoblin's test: RSA or DSA under 2048 bits, or an MD5 or SHA-1 signature."""
    _, key_type = _field(lines, "Public Key type")
    bits_line, bits = _field(lines, "Public Key bits")
    weak_key = key_type.lower() in ("rsa", "dsa") and bits.isdigit() and int(bits) < 2048
    _, signature = _field(lines, "Signature Algorithm")
    weak_signature = "md5" in signature.lower() or "sha1" in signature.lower()
    if bits_line is not None and not weak_key:
        bits_line.boxes = []  # a strong key is shown but not boxed
    if not weak_key and not weak_signature:
        return f"no longer reported: {key_type} {bits}-bit key, {signature}"
    return None


def _weak_ssh(finding: Finding, _target: Target) -> dict:
    """Algorithm names PortGoblin flagged: 'name (reason), name (reason)' after 'ip:port: '."""
    text = finding.observed.text.split(": ", 1)[-1]
    names = re.findall(r"(?:^|\), )([A-Za-z0-9@._+-]+) \(", text)
    if not names:
        raise Unsupported(Result.FAILED, "no algorithm names in Observed for this host")
    return {"items": names}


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
    """Repeat PortGoblin's call: netexec if it used netexec (and this build is safe)."""
    guest = finding.finding_id == "SMB-004"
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
        "Weak SSH algorithms offered",
        "ssh2-enum-algos",
        "nmap ssh2-enum-algos; box each weak algorithm PortGoblin listed",
        Box(r"^\|_?\s+(<<item>>)\s*$", "weak algorithm", whole_line=False, each="items"),
        values=_weak_ssh,
    ),
    nse(
        "TLS",
        "Legacy SSL or TLS protocol offered",
        "ssl-enum-ciphers",
        "nmap ssl-enum-ciphers; box each legacy protocol heading",
        Box(r"^\|_?\s+(SSLv2|SSLv3|TLSv1\.0|TLSv1\.1):", "legacy protocol", whole_line=False),
    ),
    nse(
        "TLS",
        "Weak TLS cipher suites offered",
        "ssl-enum-ciphers",
        "nmap ssl-enum-ciphers; box C to F grades, the least strength line and warnings",
        *any_of(
            r"least strength:\s*[C-F]\b",
            r"\s-\s[C-F]\s*$",
            r"(?i)vulnerable to|broken cipher|insecure|lower strength|weak",
            label="weak grade or warning",
        ),
        need_any=True,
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
        "Weak TLS certificate key or signature",
        "ssl-cert",
        "nmap ssl-cert; box an RSA or DSA key under 2048 bits and an MD5 or SHA-1 signature",
        *any_of(r"Public Key bits:", r"(?i)Signature Algorithm:.*(?:md5|sha1)", label="weak"),
        need_any=True,
        verify=_weak_cert,
    ),
    nse(
        "SMB",
        "SMB signing not required",
        "smb2-security-mode,smb-security-mode",
        "nmap smb2-security-mode and smb-security-mode; box the signing result",
        *any_of(
            r"(?i)signing enabled but not required",
            r"(?i)message signing disabled",
            r"message_signing:\s*(?:disabled|supported)",
            label="signing not required",
        ),
        need_any=True,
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
]
