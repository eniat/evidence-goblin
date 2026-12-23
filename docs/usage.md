# Usage

## Quick start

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
sudo evidencegoblin capture portgoblin_results.json --max-hosts 3
```

```bash
evidencegoblin capture probegoblin_results.txt --login /account/login
```

```bash
evidencegoblin capture results.txt --cookie "session=<value>" --header "X-Pentest: <value>"
```

- Supported: ProbeGoblin 0.1.0 to 0.1.5 and PortGoblin 0.1.0 to 0.1.5 (`--json` from 0.1.1).
- Input is the text file from ProbeGoblin's or PortGoblin's `--save`, or the JSON from either one's `--json` (PortGoblin 0.1.1 or later). The tool and format are detected from the content, one file can hold several targets, and several files can be given at once.
- PortGoblin's `--json` gives the same findings, IDs and commands as its `--save` of the same run, with two gains: Observed is never cut (`+N more`), so grouped findings box exactly the problems named, and UDP findings say they are UDP. Hosts with no findings, hosts that were down or excluded, and run-wide results that name no host are left out, as the text has none of them. `max_rate` is kept on every nmap rerun, and each finding's SNI name comes from its own Reproduce.
- Multi-target and multi-host saves are read from their `Findings across N targets` or `Findings across N hosts` section only. Each finding is expanded to one entry per target or host:port, with that one's own level, Observed and Reproduce. IDs there are numbered across the run. Single-target and single-host saves, and saves from older versions, read as before.
- PortGoblin 0.1.5 lists one title for all its ports: each port keeps its own level and its own problems. The `Compared with an earlier scan` section and the JSON `comparison` block are not read, so a fixed finding never gets an image.
- A block that can't be parsed is reported with its file and line number; the rest carries on.
- The pre-flight panel shows the targets, how many images, which tools and a rough time estimate, then asks `Proceed? [y/N]`.
- Ctrl+C stops cleanly. Images already made are kept and the rest are listed as `interrupted`.

## Commands and options

- `--issues-only`: only `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and `INFO` findings. By default those, `MANUAL CHECK` and `OBSERVATION` are evidenced; `NOT ASSESSED` and `OK` are ignored. Output saved before the severity levels (`ISSUE`, PortGoblin's `CHECK` and `NOTE`) still reads, with `ISSUE` counted as an issue.
- `--only`: IDs, for example `HDR-001,TLS-005`. ProbeGoblin numbers IDs per target, so `HDR-001` matches it on every target; use `host:HDR-001` for one target.
- `--skip`: module prefixes or IDs, for example `WAF,TEC` or `HDR-003`.
- `--out`: base folder for images (default `evidence`).
- `--yes`: no prompts. Existing images are kept and listed as `skipped: image exists`.
- `--overwrite`: replace existing images. Without it or `--yes`, you are asked once at pre-flight to overwrite, skip or abort.
- `--cookie`, `--header`: sent to the target only, and blurred in the images. Needed when ProbeGoblin ran with them; those findings fail until you give them.
- `--max-hosts N`: PortGoblin only, images for N ports of each finding, counted by prefix and title (IDs are numbered per report). Ports are chosen so that every different problem, end-of-life product, edge device and SMB session has at least one image. When N is too low for that it goes over, and says so. Each port left out is listed with the reason.
- `--login`: the login page to use for the clickjacking PoC, as a path or a URL on a host in the file. Repeatable. Without it, a login page listed in the file is used, then the page ProbeGoblin reported. A page that does not answer, or cannot be framed, is noted and the next one is tried.
- `--wrap N`: characters before a line wraps (default 140).
- `--version`.

### Other commands

- `evidencegoblin rules`: every rule, with the ID prefix, title pattern, command and what gets boxed.
- `evidencegoblin doctor`: tools, Chromium and fonts.
- `evidencegoblin setup`: downloads Chromium for Playwright.

## What it sends to targets

- Commands are only ever built from EvidenceGoblin's own rules. Nothing from the input file is run; Reproduce text is never used as a command. Every external program runs as an argument list, never through a shell.
- curl: `GET`, `HEAD` and `OPTIONS` only, one request at a time, 1 second apart, 30 seconds each.
- Only hosts and IPs in the input file are contacted. Redirects are followed one hop at a time, each shown in the image, and a hop to another host stops the capture.
- `-k` is added only after curl rejects the certificate, as the Goblins never verify certificates.
- Files are read with a byte range and a 16 KB cap, never downloaded in full. A heap dump is checked with `HEAD`.
- testssl: one run per flag group per IP, with `--color 0 --warnings batch --quiet` and only the flag the findings need. 10 minutes each.
- Endpoints that returned data without a login are requested once with `curl`, without your `--cookie` or `--header`, as ProbeGoblin did.
- Never run, even when the file lists the command: SMTP relay tests, DNS zone transfers, NTP monlist, IKE aggressive mode, kubelet pod lists and nmap's `jdwp-info` (it runs code on the target). A Java debug port is shown with `nmap -sV`.
- Chromium: only the target's own hosts. Third-party scripts, styles and fonts are blocked, so pages can look unstyled. The clickjacking PoC page is served by Playwright itself, not a local server. Chromium's Local Network Access checks are turned off so internal targets can be framed.
- nmap: PortGoblin's own command, NSE scripts and script arguments, one host and port at a time, 5 minutes each. UDP scans need root. TLS scripts send the SNI name PortGoblin sent (`--script-args tls.servername=<name>`, taken from its Reproduce only if it is a plain DNS name). When the save shows a `Max rate` (or the JSON has `max_rate`), every nmap rerun adds `--max-rate N`; PortGoblin's timing template and min-rate are not copied.
- dig: one DNS query for a third-party script host that no longer resolves. Nothing is sent to that host.
- netexec or smbclient: PortGoblin's exact share listing call. netexec is used only if its `smb --help` offers `--file-write-check` (the build that lists shares without writing to them).
- The same probe values the Goblins used: ProbeGoblin's four CORS probe origins (rebuilt from the target host, never copied from the file), `probegoblin.invalid` for Host header tests, and the minimal GraphQL query for the query type name.

## Reading the results

The summary table lists each finding's ID, Level (as the Goblin rated it), Title, Result and File.

- `captured`: the image is saved. The summary shows its path.
- `manual`: can't be evidenced automatically, for example cookies issued after login, or anything on another host. ProbeGoblin's manual steps are listed under the table.
- `failed`: with the reason, for example `timeout`, `curl exit 7 (could not connect)`, `testssl not installed`, or `no longer reported: not vulnerable (OK)`.
- `skipped`: nothing to show, filtered out, left out by `--max-hosts` (with the port that shows the same), an existing image, or interrupted.
- Nothing is boxed that isn't in the captured output. If the proof is missing, or the output now says the problem is fixed, the finding fails and no image is saved.

## Images

Examples from a lab run are in the [README](../README.md) and [docs/images](images).

- `evidence/<host>/<ID>_<slug>.png`, for example `evidence/test.example.com/HDR-001_content-security-policy-not-enforced.png`.
- Findings shown by the same command share one image named from the first and last ID, for example `TLS-005-012_old-protocols-offered.png` or `HDR-001-006_security-headers.png`.
- A finding with several URLs, libraries, cookies, SMB sessions or ports is one image with a section for each, up to 6; more go into a second image.
- An internet exposure finding is boxed in another image of the same port when there is one, and the summary names it.
- A grouped finding (for example `Content-Security-Policy weaknesses` or PortGoblin's `Weak SSH algorithms offered`) is one image with every problem its numbered Observed lines name boxed. `Rating:` and `Raised to` lines in Why are never used as evidence.
- When testssl gives different results per IP, each IP gets its own image, `<name>_<ip>.png`, and the summary says so.
- Dark terminal window: the command with the target URL boxed, then the output with the proof boxed in red. Cookie values, Authorization values, JWTs session IDs in URLs and anything that looks like a secret are blurred, names stay readable. The text under a blur is replaced first, so the value is not in the image. Endpoint answers show field names only.
- Lines longer than 140 characters wrap with a 2-space indent. Output over 40 lines keeps the start and every boxed line with 2 lines either side; gaps show as `...`.
- Filtering is shown as the pipeline it equals, for example `curl -s <url> | grep -n -F 'http://'`, done in Python to match grep exactly.
- Binary files (ZIP, `.DS_Store`) are shown as `xxd -l 64` with the signature boxed.
- Clickjacking is a real Chromium screenshot (1280x800) with the URL and the frame boxed. The PoC page is saved next to it as `<name>_poc.html`.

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

```bash
python tests/fixtures/make_probegoblin_013_sample.py
```

```bash
PYTHONPATH=/path/to/port-goblin python tests/fixtures/make_portgoblin_json_samples.py
```

```bash
PYTHONPATH=/path/to/probe-goblin python tests/fixtures/make_probegoblin_015_sample.py
```

```bash
PYTHONPATH=/path/to/port-goblin:/path/to/port-goblin/tests python tests/fixtures/make_portgoblin_015_samples.py
```

```bash
python tests/fixtures/check_titles.py /path/to/port-goblin/portgoblin portgoblin
```

- New rules: see [Adding a rule](rules.md#adding-a-rule).
- The parser fixtures are anonymised to `example.com`, `192.0.2.x` and `198.51.100.x`. The scripts rebuild them in the layout the Goblins' renderers print; the estate and verified scripts also write the matching `--json`. `portgoblin_multihost_sample.txt` is a real PortGoblin 0.2.0 save of four lab hosts and is kept as saved. `portgoblin_sample_report.txt` and `.json` are PortGoblin 0.1.1's own `docs/sample-report` pair from one run. `make_portgoblin_json_samples.py` builds more text and JSON pairs with PortGoblin's own code, so it needs PortGoblin 0.1.1 or later on `PYTHONPATH`.
- The `015` scripts use the Goblins' own code, so they need version 0.1.5 of each installed.
- `tests/test_goblin_015.py` checks every title in `tests/fixtures/probegoblin_015_titles.json` and `portgoblin_015_titles.json` has a rule, a manual reason or a skip reason. When a new Goblin version is out, `check_titles.py` lists the titles in its source that the lists lack. `tests/test_catalogue.py` and `tests/test_portgoblin.py` do the same for older versions.
- Browser tests are skipped when Chromium is not available.
- Releases: set `__version__` in `evidencegoblin/__init__.py` (the only place the version is kept), move the notes under `[Unreleased]` in `CHANGELOG.md` into a dated section for that version, then push a `vX.Y.Z` tag. The release workflow checks the tag matches the version, runs the tests, builds the package and publishes a GitHub release with that CHANGELOG section as its notes.
