# EvidenceGoblin

[![CI](https://github.com/eniat/evidence-goblin/actions/workflows/ci.yml/badge.svg)](https://github.com/eniat/evidence-goblin/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/eniat/evidence-goblin)](https://github.com/eniat/evidence-goblin/releases)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](pyproject.toml)
[![Licence](https://img.shields.io/badge/licence-GPL--3.0--or--later-green)](LICENSE)

Report-ready PoC images from [ProbeGoblin](https://github.com/eniat/probe-goblin) and [PortGoblin](https://github.com/eniat/port-goblin) saved output. Give it the file from `--save` or `--json` and it reruns each finding the way the Goblin found it (curl, testssl, nmap, netexec or smbclient, dig, or Chromium), boxes the proof, blurs secrets and saves the images, grouped so one image covers what one command proves, ready to drop into the report. If the proof is gone, or the output now says the problem is fixed, the finding fails and no image is saved. Delete the images you don't need.

> **Authorised use only.** Run EvidenceGoblin only against systems you own or have written permission to test. It sends requests to every host in the input file. See [What it sends to targets](docs/usage.md#what-it-sends-to-targets) before using it on an engagement.

![The EvidenceGoblin banner and pre-flight](docs/images/terminal-banner.png)

![The results: each finding captured, manual or failed, with its image](docs/images/terminal-summary.png)

Images from that run:

![CSP allows inline scripts: the header with 'unsafe-inline' boxed](docs/images/evidence-csp.png)

![jQuery 1.12.4: the banner ProbeGoblin matched, grepped from the file](docs/images/evidence-jquery.png)

![TLS 1.0 offered: testssl -p with the TLS 1 line boxed](docs/images/evidence-tls.png)

![Clickjacking: the page framed in Chromium](docs/images/evidence-clickjacking.png)

The run is against a small local lab, `shop.lab.test`, built to have these weaknesses.

## Install on Kali

```bash
sudo apt install testssl.sh nmap smbclient fonts-dejavu-core pipx
```

```bash
pipx install git+https://github.com/eniat/evidence-goblin
```

```bash
evidencegoblin setup
```

```bash
evidencegoblin doctor
```

- `setup` downloads Chromium for the browser PoCs (clickjacking, mixed content).
- `doctor` checks curl, testssl, hexdump and dig (which testssl needs), nmap, netexec or smbclient, Playwright with Chromium, and the fonts.
- testssl is only needed for TLS findings, nmap and netexec or smbclient only for PortGoblin. A missing tool fails just the findings that need it, with the install command.
- Kali blocks plain `pip install` into the system Python, so use pipx. If the shell cannot find `evidencegoblin`, run `pipx ensurepath` and open a new terminal.
- Python 3.11 or later.

Upgrade:

```bash
pipx upgrade evidencegoblin
```

## Quick start

```bash
evidencegoblin capture probegoblin_results.txt
```

```bash
evidencegoblin capture results.txt --issues-only --out ./client_evidence
```

```bash
sudo "$(command -v evidencegoblin)" capture portgoblin_results.json --max-hosts 3
```

- Input is ProbeGoblin's or PortGoblin's `--save` or `--json`, single or multi-target, from ProbeGoblin 0.1.0 to 0.1.5 and PortGoblin 0.1.0 to 0.1.5 (`--json` from 0.1.1). The tool and format are detected from the content.
- Pre-flight shows the targets, how many images, which tools and a rough time estimate, then asks `Proceed? [y/N]`.
- Images go to `evidence/<host>/<ID>_<title>.png`. The summary lists each finding as `captured`, `manual`, `failed` (with the reason) or `skipped`.
- PortGoblin UDP findings need root. `~/.local/bin` is not on sudo's path, so call it by full path as above.
- Every option, what it sends, reading the results and the images: [docs/usage.md](docs/usage.md).

## What it evidences

| From | Evidence |
|---|---|
| ProbeGoblin headers, cookies, caching, compression, CORS, Host header | The response headers from curl, with the header or weak value boxed and cookie values blurred |
| ProbeGoblin disclosure, robots, API, leaks, technology | The file or page from curl, trimmed around the proving lines, with secrets boxed and blurred; endpoints that answer without a login show field names only |
| ProbeGoblin JavaScript libraries | One image with a section per library: `curl <file> \| grep -n -F '<matched text>'` or `\| sha1sum`, with the match or digest boxed |
| ProbeGoblin clickjacking and mixed content | One Chromium screenshot per target with the login page framed (`--login` to choose it), or Chromium's Mixed Content console messages |
| ProbeGoblin TLS | testssl with only the flag the finding needs, run per IP, with the result line boxed |
| PortGoblin services | nmap NSE output with the result boxed: TLS, SSH, SMB, RDP, VNC, X11, FTP, LDAP, NFS, rsync, SNMP, IPMI, Redis, MongoDB, Memcached, mail, DNS, NTP, IKE, NTLM, Java RMI and AJP, edge devices |
| PortGoblin shares, Elasticsearch, Docker, Kubernetes, etcd | netexec or smbclient's share listing, and the API answer from curl |
| PortGoblin versions, exposure, providers | `nmap -sV` service lines, the open port line, or the reverse DNS name |

- Commands are only built from EvidenceGoblin's own rules. Nothing from the input file is run.
- Each module's rules and how to add one: [docs/rules.md](docs/rules.md).

## Documentation

- [Usage](docs/usage.md): quick start, options, what it sends to targets, reading the results, the images, configuration, development and releases.
- [Rules](docs/rules.md): what each finding's image shows, per ProbeGoblin module and PortGoblin check, and how to add a rule.
- [Changelog](CHANGELOG.md) and [releases](https://github.com/eniat/evidence-goblin/releases).
- [Security policy](SECURITY.md): reporting a vulnerability in EvidenceGoblin.

## Licence

GPL-3.0-or-later. Copyright (C) 2026 Taine (github.com/eniat).

- testssl.sh (GPL-2.0), nmap (NPSL), netexec (BSD-2-Clause), smbclient (GPL-3.0), dig (MPL-2.0) and curl (curl licence) are run as separate programs, not bundled. Chromium is downloaded by Playwright at setup.
- Secret patterns follow ProbeGoblin's (same author, GPL-3.0-or-later).
