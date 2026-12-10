# EvidenceGoblin

Pics or it didn't happen.

```text
8888888888        d8b     888                                 .d8888b.         888     888d8b
888               Y8P     888                                d88P  Y88b        888     888Y8P
888                       888                                888    888        888     888
8888888   888  888888 .d88888 .d88b. 88888b.  .d8888b .d88b. 888        .d88b. 88888b. 88888888888b.
888       888  888888d88" 888d8P  Y8b888 "88bd88P"   d8P  Y8b888  88888d88""88b888 "88b888888888 "88b
888       Y88  88P888888  88888888888888  888888     88888888888    888888  888888  888888888888  888
888        Y8bd8P 888Y88b 888Y8b.    888  888Y88b.   Y8b.    Y88b  d88PY88..88P888 d88P888888888  888
8888888888  Y88P  888 "Y88888 "Y8888 888  888 "Y8888P "Y8888  "Y8888P88 "Y88P" 88888P" 888888888  888
```

Reads ProbeGoblin and PortGoblin saved output and makes a report-ready PoC image for every finding worth evidencing. Delete the ones you don't need.

## Install on Kali

```bash
pipx install git+https://github.com/eniat/evidence-goblin
```

```bash
evidencegoblin setup
```

```bash
sudo apt install testssl.sh nmap smbclient
```

```bash
evidencegoblin doctor
```

- `setup` downloads Chromium for the browser PoCs (clickjacking, mixed content).
- `doctor` checks curl, testssl, hexdump and dig (which testssl needs), nmap, netexec or smbclient, Playwright with Chromium, and the fonts.
- testssl is only needed for TLS findings, nmap and netexec or smbclient only for PortGoblin. A missing tool fails just the findings that need it, with the install command.
- Kali blocks plain `pip install` into the system Python, so use pipx.
- Python 3.11 or later.

## Use

```bash
evidencegoblin capture probegoblin_results.txt
```

```bash
evidencegoblin capture results.txt --issues-only
```

```bash
evidencegoblin capture results.txt --only HDR-001,TLS-005
```

```bash
evidencegoblin capture results.txt --skip WAF,TEC
```

```bash
evidencegoblin capture results.txt --out ./client_evidence --yes
```

```bash
sudo evidencegoblin capture portgoblin_results.txt --max-hosts 3
```

```bash
evidencegoblin capture results.txt --cookie "session=<value>" --header "X-Pentest: <value>"
```

- Input is the text file from ProbeGoblin's or PortGoblin's `--save`, or ProbeGoblin's `--json`. The tool and format are detected from the content, one file can hold several targets, and several files can be given at once.
- Multi-target and multi-host saves are read from their `Findings across N targets` or `Findings across N hosts` section only. Each finding is expanded to one entry per target or host:port, with that one's own level, Observed and Reproduce. IDs there are numbered across the run. Single-target and single-host saves, and saves from older versions, read as before.
- A block that can't be parsed is reported with its file and line number; the rest carries on.
- The pre-flight panel shows the targets, how many images, which tools and a rough time estimate, then asks `Proceed? [y/N]`.
- Ctrl+C stops cleanly. Images already made are kept and the rest are listed as `interrupted`.

### Options

- `--issues-only`: only `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `INFO` findings. By default those, `MANUAL CHECK` and `OBSERVATION` are evidenced; `NOT ASSESSED` and `OK` are ignored. Output saved before the severity levels (`ISSUE`, PortGoblin's `CHECK` and `NOTE`) still reads, with `ISSUE` counted as an issue.
- `--only`: IDs, for example `HDR-001,TLS-005`. ProbeGoblin numbers IDs per target, so `HDR-001` matches it on every target; use `host:HDR-001` for one target.
- `--skip`: module prefixes or IDs, for example `WAF,TEC` or `HDR-003`.
- `--out`: base folder for images (default `evidence`).
- `--yes`: no prompts. Existing images are kept and listed as `skipped: image exists`.
- `--overwrite`: replace existing images. Without it or `--yes`, you are asked once at pre-flight to overwrite, skip or abort.
- `--cookie`, `--header`: sent to the target only, and blurred in the images. Needed when ProbeGoblin ran with them; those findings fail until you give them.
- `--max-hosts N`: PortGoblin only, images for the first N hosts of each finding, counted by prefix and title (IDs are numbered per report). Hosts marked `same result` in a multi-host save still get one image each, so this is the way to cap them.
- `--wrap N`: characters before a line wraps (default 140).
- `--version`.

### Other commands

- `evidencegoblin rules`: every rule, with the ID prefix, title pattern, command and what gets boxed.
- `evidencegoblin doctor`: tools, Chromium and fonts.
- `evidencegoblin setup`: downloads Chromium for Playwright.

## What it sends

- Commands are only ever built from EvidenceGoblin's own rules. Nothing from the input file is run; Reproduce text is never used as a command. Every external program runs as an argument list, never through a shell.
- curl: `GET`, `HEAD` and `OPTIONS` only, one request at a time, 1 second apart, 30 seconds each.
- Only hosts and IPs in the input file are contacted. Redirects are followed one hop at a time, each shown in the image, and a hop to another host stops the capture.
- `-k` is added only after curl rejects the certificate, as the Goblins never verify certificates.
- Files are read with a byte range and a 16 KB cap, never downloaded in full. A heap dump is checked with `HEAD`.
- testssl: one run per flag group per IP, with `--color 0 --warnings batch --quiet` and only the flag the findings need. 10 minutes each.
- Chromium: only the target's own hosts. Third-party scripts, styles and fonts are blocked, so pages can look unstyled. The clickjacking PoC page is served by Playwright itself, not a local server. Chromium's Local Network Access checks are turned off so internal targets can be framed.
- nmap: PortGoblin's own command, NSE scripts and script arguments, one host and port at a time, 5 minutes each. UDP scans need root. TLS scripts send the SNI name PortGoblin sent (`--script-args tls.servername=<name>`, taken from its Reproduce only if it is a plain DNS name). When the save shows a `Max rate`, every nmap rerun adds `--max-rate N`; PortGoblin's timing template and min-rate are not copied.
- dig: one DNS query for a third-party script host that no longer resolves. Nothing is sent to that host.
- netexec or smbclient: PortGoblin's exact share listing call. netexec is used only if its `smb --help` offers `--file-write-check` (the build that lists shares without writing to them).
- The same probe values the Goblins used: ProbeGoblin's four CORS probe origins (rebuilt from the target host, never copied from the file), `probegoblin.invalid` for Host header tests, and the minimal GraphQL query for the query type name.

## Results

The summary table lists each finding's ID, Level (as the Goblin rated it), Title, Result and File.

- `captured`: the image is saved. The summary shows its path.
- `manual`: can't be evidenced automatically, for example cookies issued after login, or anything on another host. ProbeGoblin's manual steps are listed under the table.
- `failed`: with the reason, for example `timeout`, `curl exit 7 (could not connect)`, `testssl not installed`, or `no longer reported: not vulnerable (OK)`.
- `skipped`: nothing to show, filtered out, over `--max-hosts`, an existing image, or interrupted.
- Nothing is boxed that isn't in the captured output. If the proof is missing, or the output now says the problem is fixed, the finding fails and no image is saved.

## Images

- `evidence/<host>/<ID>_<slug>.png`, for example `evidence/test.example.com/HDR-001_content-security-policy-not-enforced.png`.
- Findings shown by the same command share one image named from the first and last ID, for example `TLS-005-012_old-protocols-offered.png`: TLS 1.0 and 1.1, BEAST, findings about one cookie, caching headers on one page, compression and BREACH.
- A grouped finding (for example `Content-Security-Policy weaknesses` or PortGoblin's `Weak SSH algorithms offered`) is one image with every problem its numbered Observed lines name boxed. `Rating:` and `Raised to` lines in Why are never used as evidence.
- When testssl gives different results per IP, each IP gets its own image, `<name>_<ip>.png`, and the summary says so.
- Dark terminal window: the command with the target URL boxed, then the output with the proof boxed in red. Cookie values, Authorization values, JWTs and anything that looks like a secret are blurred, names stay readable.
- Lines longer than 140 characters wrap with a 2-space indent. Output over 40 lines keeps the start and every boxed line with 2 lines either side; gaps show as `...`.
- Filtering is shown as the pipeline it equals, for example `curl -s <url> | grep -n -F 'http://'`, done in Python to match grep exactly.
- Binary files (ZIP, `.DS_Store`) are shown as `xxd -l 64` with the signature boxed.
- Clickjacking is a real Chromium screenshot (1280x800) with the URL and the frame boxed. The PoC page is saved next to it as `<name>_poc.html`.

## ProbeGoblin modules

- HeaderGoblin: the header line, the weak token (`'unsafe-inline'`, `max-age=3600`), or the URL alone when a header is missing (checked to be absent now). A `<meta>` policy is shown from the page source.
- CookieGoblin: the `Set-Cookie` line with the value blurred. Cookies set by JavaScript and cookies after login are manual. `Remember me option on login form` greps the page source for the checkbox name (or its label) and fails if the form is only built by script.
- ClickjackGoblin: the Chromium PoC, failed if framing is now blocked.
- CacheGoblin: the caching headers, per page. With no sensitive page, ProbeGoblin checks the landing page, and those findings use the same rules.
- CompressionGoblin: the `Accept-Encoding: gzip, br` argument and `content-encoding`.
- CORSGoblin: the probe Origin and the `access-control-allow-*` lines.
- RedirectGoblin: status and Location lines per hop, `http://` resources in the source, and Chromium's Mixed Content console messages. Redirect parameters are manual.
- HostGoblin: the made-up header and every place it comes back.
- DisclosureGoblin: status, headers and the first 15 body lines with the proving content boxed, both security.txt locations, and error page markers. `Admin interface reachable` follows redirects in scope and boxes the final status with `WWW-Authenticate`, or the password field or page title; it fails unless the answer is 401, or 200 with a login form or title.
- RobotsGoblin: the listed entries in robots.txt or the sitemap (listed URLs are never requested).
- APIGoblin: the specification's title and version, the UI page, the introspection answer, verbose error keys.
- LeakGoblin: the secret located by its first 4 characters and length, boxed and blurred; buckets, internal hosts and emails. Endpoint lists are manual.
- JSGoblin: library versions are shown with the text ProbeGoblin matched (its `Matched in <file>: <text>` line) as `curl <file> | grep -n -F '<text>'`, with that line boxed (on a minified line, only the text). A file hash is shown as `curl <file> | sha1sum` with the digest boxed, and fails if the file has changed. Versions found only at runtime, or only from the file's URL path, are manual. A version ProbeGoblin could not confirm (`MANUAL CHECK`) is grepped the same way: when the text is found, the image is made and the log says to report it at the level its Why names; when it is not, no image is saved. Saves from before the second check grep for the version, as before. Script tags without `integrity` are boxed in the page source. `Script loaded from an unregistered domain` and `Script host does not resolve` run `dig <script host>` with `status: NXDOMAIN` boxed, and fail if the name resolves now (needs `dig`, from `dnsutils` on Kali).
- MethodsGoblin: the `Allow` lines from `OPTIONS`.
- IPGoblin: the status line and page title on the bare IP.
- TLSGoblin: testssl `-p`, `-E`, `-S`, `-A`, `-L` and the other single checks, with the result line boxed. Titles read `<Group>: <plain name>` (for example `Vulnerabilities: Heartbleed`) and map back to testssl's ids. `Weaker ciphers offered` is one `-s -E` run with each listed category line and cipher boxed; CBC ciphers have only `CBC` boxed in their IANA name. `Wildcard certificate in use` boxes the wildcard names in the Common Name and SAN lines from `-S`. `Vulnerabilities: BEAST` is one `-A` run with the BEAST lines boxed and each CBC cipher Observed lists boxed in the rows of its own protocol.
- WAFGoblin: the CDN or WAF headers and cookies. wafw00f itself is never run.
- TechnologyGoblin: version and debug headers, the version behind a CVE list, and the favicon hash. `Timing headers disclose server processing time` is one image of the affected URL with every listed timing header (`Server-Timing`, `X-Runtime`, `X-Envoy-Upstream-Service-Time`) still returned boxed; header names are matched, never values.

## PortGoblin

- One image per host, under `evidence/<ip>/`.
- nmap NSE output with the result boxed: SMB signing and SMBv1, SSH algorithms, TLS protocols, cipher suites and certificates, FTP, LDAP, NFS, rsync, RDP, VNC, X11, SNMP, IPMI, Redis and MongoDB.
- A single title boxes only its own problem (for example `SSH CBC mode ciphers offered` boxes the CBC ciphers, `TLS 1.0 offered` the TLSv1.0 heading). A group (`Weak SSH algorithms offered`, `Legacy SSL or TLS protocols offered`, `Weak TLS cipher suites offered`, `Weak TLS certificate key or signature`, `SMB signing weaknesses`) boxes the problems its numbered lines name, or all of that kind when PortGoblin cut that host's lines.
- Certificates are rechecked on the fresh output: expired against today, self-signed by subject and issuer, weak by key type, size and signature.
- Elasticsearch and Docker through curl, over http or https as PortGoblin used.
- Version and end-of-life findings: the service version line from `nmap -sV`.
- Interactive tools in PortGoblin's Reproduce (`ftp`, `ssh -vv`, `xdpyinfo`, `redis-cli`) are replaced by the nmap form.
- Internet exposure (`EXPOSE`, for example `Database service exposed to the internet`): `nmap -Pn -sV -p <port>` (UDP with `-sU`, as root) with the open port line boxed.
- Provider addresses (`SCOPE`, `Address may belong to a CDN or hosting provider`): a reverse DNS name is shown with `nmap -sL` (a list scan, nothing sent to the host) and the name boxed; a product or Server header with `nmap -sV`, plus `http-server-header` for a header, with the provider's word boxed.
- Shared infrastructure groups in a multi-host save are not evidenced; each host's findings are.

## Configuration

- `EVIDENCEGOBLIN_CHROMIUM=/path/to/chrome` uses a specific Chromium instead of Playwright's.
- Fonts: JetBrains Mono if installed, otherwise DejaVu Sans Mono (`sudo apt install fonts-dejavu-core`).
- Colours, sizes, time limits and blur patterns are in `evidencegoblin/config.py`.

## Development

```bash
pip install -e ".[dev]"
```

```bash
ruff check evidencegoblin tests && black --check evidencegoblin tests && pytest
```

```bash
python tests/fixtures/make_probegoblin_sample.py
```

```bash
python tests/fixtures/make_portgoblin_sample.py
```

```bash
python tests/fixtures/make_portgoblin_multihost_sample.py
```

```bash
python tests/fixtures/make_probegoblin_estate_sample.py
```

```bash
python tests/fixtures/make_probegoblin_verified_sample.py
```

- New rules: add a `Rule` to the `RULES` list of a file in `evidencegoblin/rules/`. No engine edits needed.
- The parser fixtures are anonymised to `example.com`, `192.0.2.x` and `198.51.100.x`. The scripts rebuild them in the layout the Goblins' renderers print; the estate and verified scripts also write the matching `--json`. `portgoblin_multihost_sample.txt` is a real PortGoblin 0.2.0 save of four lab hosts and is kept as saved.
- `tests/test_catalogue.py` checks every ProbeGoblin finding title has a rule; `tests/test_portgoblin.py` does the same for PortGoblin.
- Browser tests are skipped when Chromium is not available.

## Licence

GPL-3.0-or-later. Copyright (C) 2026 Taine (github.com/eniat).

- testssl.sh (GPL-2.0), nmap (NPSL), netexec (BSD-2-Clause), smbclient (GPL-3.0) and curl (curl licence) are run as separate programs, not bundled.
- Secret patterns follow ProbeGoblin's (same author, GPL-3.0-or-later).
