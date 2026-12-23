# Changelog

All notable changes to EvidenceGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.3] - 2026-12-23

Reads every finding ProbeGoblin 0.1.5 and PortGoblin 0.1.5 can raise. Saves from earlier versions of both still work.

### Added

- PortGoblin 0.1.4 and 0.1.5 findings: `Mail login allowed without encryption`, `SMTP VRFY or EXPN offered`, `Basic authentication over plain HTTP`, `Java debug port reachable`, `Java RMI or AJP exposed`, `NTLM discloses host and domain names` (RDP included), `Open DNS recursion`, `NTP discloses version and host details`, `IKE VPN identified`, `Unauthenticated Memcached` (TCP and UDP), `Kubernetes API answers anonymous requests`, `etcd answers without a client certificate`, `Edge device identified`, `Edge device version not known` and the five new internet exposure titles.
- PortGoblin's merged findings: each port keeps its own level, and its image boxes only the problems listed for that port. `SMB shares listed without a password` and `SMB null or guest session accepted` rerun only the sessions that were accepted. SSLv3 and its CBC warning (POODLE) are boxed in one image. `End-of-life software` is matched per line.
- ProbeGoblin 0.1.4 and 0.1.5 findings: the two cookie findings per site, `Software disclosed in response headers`, the two combined caching findings, `Permissions-Policy header`, `Data returned without logging in`, `Sensitive fields returned without logging in`, the new disclosure paths, post-quantum key exchange and testssl's `Other` and `HTTP response` results. SWEET32, BEAST, LUCKY13, RC4, FREAK and POODLE are shown with the finding they were merged into.
- Endpoint images show field names only. Every value is replaced before the image is drawn, and an answer that is not JSON gets no image.
- `--login`: the login page to use for the clickjacking PoC, as a path or URL. Repeatable.
- Manual findings with their steps, and no command run: SMTP open relay, DNS zone transfer, NTP monlist, IKE aggressive mode, anonymous kubelet access and `Outdated services`.
- A test per Goblin that fails when one of its titles has no rule, manual reason or skip reason.

### Changed

- Fewer images. Findings that one command proves share an image, a finding on several URLs, libraries, cookies or ports is one image with a section for each (up to 6), and an exposed port already shown open in another image is not captured again.
- One clickjacking PoC per target instead of one per page: `--login` first, then a login page listed in the file, then the page ProbeGoblin reported.
- `--max-hosts` keeps at least one image of every different problem, end-of-life product, edge device and SMB session, going over the limit when it has to and saying so. Each port left out is listed with the reason.
- A problem that no longer shows is reported as `no longer there` and never boxed, and a closed port is reported as closed.
- nmap's raw answers of services it did not recognise are left out of the images.
- `Favicon hash`, `Caching on static resources` and `security.txt not present` get no image: they prove nothing on their own.

### Fixed

- One fact about a JavaScript library that EvidenceGoblin did not know (`global copy`, `also loaded`, `replaced by`, `deprecated by its maintainers`) made every library fall back to its file name. Lines are now read one library at a time.
- A library found only at runtime was reported under the target's host name, and one whose version came only from a script URL as found at runtime.
- Session IDs and tokens in a URL could be read in the command, title or file name. They are now hidden everywhere.
- Blurred text was drawn and then blurred. It is now replaced first, so the real value is never in the image.
- `Direct IP access possible` could box a redirect instead of the application.

## [0.1.2] - 2026-12-20

### Added

- ProbeGoblin 0.1.0 to 0.1.3 findings: `Password field allows autocomplete` (each listed password input boxed), `Session token in URL` (token names boxed, values blurred in the output and the command), `Basic authentication over unencrypted HTTP` and `Digest authentication over unencrypted HTTP` (the `WWW-Authenticate` line of each listed URL), and `Insufficient site isolation against Spectre` (wrong values boxed, missing headers captioned). `Header grade` gets no image.
- Grouped secrets (ProbeGoblin 0.1.2): one image per listed URL, up to 3, with every value for that URL boxed and blurred in its line or header.
- `Outdated JavaScript libraries` (ProbeGoblin 0.1.3): one image per library from its own Reproduce command, named `<name>_<library>.png`; third-party, runtime and URL-path versions are manual. ProbeGoblin's new `markdown` field and CVE table in `--json` are read without error and not evidenced.
- One finding can now give several images; the summary names the library or URL of each.

### Changed

- Saved text is split into ProbeGoblin's own Observed lines by how rich wraps: a row starts a new line when it is indented or its first word would have fitted on the row before.
- Pre-flight counts each finding once when it gives several images.

## [0.1.1] - 2026-12-12

### Added

- PortGoblin's `--json` as input, detected from the content like the other formats. It needs PortGoblin 0.1.1 or later, the first release with `--json`.
- The JSON gives the same targets, findings, IDs and commands as PortGoblin's `--save` of the same run: one target per host address, each finding on each host:port it lists, its port and protocol from the JSON, `max_rate` kept on every nmap rerun, and each finding's SNI name from its own Reproduce.
- Over the text, Observed is never cut, so grouped findings box exactly the problems named, and UDP findings say they are UDP.
- Hosts with no findings, hosts that were down or excluded, run-wide results that name no host, and OK and NOT ASSESSED results are read but not evidenced, as with the text.

### Fixed

- Pre-flight counted nmap, netexec, smbclient, dig and Chromium captures as curl requests, so a PortGoblin run showed curl requests it would never send.

## [0.1.0] - 2026-12-12

First release.

### Input

- Reads ProbeGoblin's `--save` text and `--json`, and PortGoblin's `--save` text. The tool and format are detected from the content, and several files can be given at once.
- Single-target and single-host saves, and multi-target and multi-host saves (read from their `Findings across N targets` or `Findings across N hosts` section, one entry per target or host:port with its own level, Observed and Reproduce).
- Levels CRITICAL, HIGH, MEDIUM, LOW and INFO, plus MANUAL CHECK and OBSERVATION. Saves from before the severity levels (`ISSUE`, PortGoblin's `CHECK` and `NOTE`) still read.
- A block that cannot be parsed is reported with its file and line number, and the rest carries on.

### Evidence

- One rule per finding title, matched on ID prefix and title, for every ProbeGoblin module (headers, cookies, clickjacking, caching, compression, CORS, redirects and mixed content, Host header, disclosure, robots, API, leaks, JavaScript libraries, methods, bare IP, TLS, WAF, technology) and every PortGoblin check (TLS, SSH, SMB, RDP, VNC, X11, FTP, LDAP, NFS, rsync, SNMP, IPMI, Redis, MongoDB, Elasticsearch, Docker, versions, exposure and provider addresses).
- curl, testssl, nmap NSE, netexec or smbclient, dig and Chromium, each rerun the way the Goblin ran it, with the proof boxed. If the proof is missing, or the output now says the problem is fixed, the finding fails and no image is saved.
- JavaScript library versions are shown with the text ProbeGoblin matched in the file, or the file's SHA-1. A version ProbeGoblin could not confirm is only captured when the evidence run finds it, and the log says which level to report it at.
- Clickjacking as a real Chromium screenshot with a saved PoC page, mixed content as Chromium's console messages.
- Grouped findings (CSP and HSTS weaknesses, weak SSH algorithms, weaker ciphers and others) box every problem their numbered lines name.
- `MANUAL CHECK` findings that cannot be evidenced automatically are listed with ProbeGoblin's manual steps.

### Images

- A dark terminal window per finding: the command with the target boxed, then the output with the proof boxed in red.
- Cookie values, Authorization values, JWTs and secrets are blurred; names stay readable.
- Long output is trimmed around the boxed lines, minified lines are cut around the match, and characters are drawn exactly as printed (no font ligatures).
- Findings shown by one command share one image; testssl results that differ per IP get one image per IP; PortGoblin findings get one image per host, capped with `--max-hosts`.

### Safety

- Commands are only built from EvidenceGoblin's own rules. Nothing from the input file is run, and every program runs as an argument list, never through a shell.
- Only hosts and IPs in the input are contacted, one request at a time. Redirects are followed one hop at a time and stop at another host. Chromium blocks every request to other hosts.
- PortGoblin reruns keep its SNI name and `--max-rate`, and never copy its timing template or min-rate.

### Project

- `capture`, `rules`, `doctor` and `setup` commands, and a banner with the EvidenceGoblin mascot.
- GitHub Actions CI on Python 3.11, 3.12 and 3.13: ruff, black and pytest.
- Releases are built from version tags by the release workflow.

[Unreleased]: https://github.com/eniat/evidence-goblin/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/eniat/evidence-goblin/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/eniat/evidence-goblin/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/eniat/evidence-goblin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/eniat/evidence-goblin/releases/tag/v0.1.0
