# Changelog

All notable changes to EvidenceGoblin are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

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

[Unreleased]: https://github.com/eniat/evidence-goblin/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/eniat/evidence-goblin/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/eniat/evidence-goblin/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/eniat/evidence-goblin/releases/tag/v0.1.0
