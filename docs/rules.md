# Rules

What each finding's image shows. `evidencegoblin rules` lists every rule with its ID prefix, title pattern, command and what gets boxed.

## ProbeGoblin modules

- HeaderGoblin: the header line, the weak token (`'unsafe-inline'`, `max-age=3600`), or the URL alone when a header is missing (checked to be absent now). A `<meta>` policy is shown from the page source. `Insufficient site isolation against Spectre` follows redirects and boxes COOP, COEP or CORP when it is set to a wrong value; a header that is not set cannot be shown, so it is checked to be absent and captioned (`# Cross-Origin-Opener-Policy: not set`).
- CookieGoblin: the `Set-Cookie` line with the value blurred. Cookies set by JavaScript and cookies after login are manual. `Remember me option on login form` greps the page source for the checkbox name (or its label) and fails if the form is only built by script. `Password field allows autocomplete` greps the page for `password` and boxes each listed password input by its name or id. `Session token in URL` requests each listed page (up to 3) with `curl -s -D -`, boxes each token's parameter name and blurs its value, found by its first 4 characters and length, in the output and in the command; tokens seen only in requests the browser made are manual.
- ClickjackGoblin: the Chromium PoC, failed if framing is now blocked.
- CacheGoblin: the caching headers, per page. With no sensitive page, ProbeGoblin checks the landing page, and those findings use the same rules.
- CompressionGoblin: the `Accept-Encoding: gzip, br` argument and `content-encoding`.
- CORSGoblin: the probe Origin and the `access-control-allow-*` lines.
- RedirectGoblin: status and Location lines per hop, `http://` resources in the source, and Chromium's Mixed Content console messages. Redirect parameters are manual. `Basic authentication over unencrypted HTTP` and `Digest authentication over unencrypted HTTP` request the headers of each listed URL (up to 3) and box the `WWW-Authenticate` line, and fail if any of them no longer asks.
- HostGoblin: the made-up header and every place it comes back.
- DisclosureGoblin: status, headers and the first 15 body lines with the proving content boxed, both security.txt locations, and error page markers. `Admin interface reachable` follows redirects in scope and boxes the final status with `WWW-Authenticate`, or the password field or page title; it fails unless the answer is 401, or 200 with a login form or title.
- RobotsGoblin: the listed entries in robots.txt or the sitemap (listed URLs are never requested).
- APIGoblin: the specification's title and version, the UI page, the introspection answer, verbose error keys.
- LeakGoblin: the secret located by its first 4 characters and length, boxed and blurred; buckets, internal hosts and emails. Endpoint lists are manual. From ProbeGoblin 0.1.2 a secret finding covers every value of one kind in one place: each listed URL (up to 3) gets its own image, `<name>_<path>.png`, with each value listed for it boxed and blurred in its line or header; the URLs past 3 and `and N more on other URLs` are listed as skipped.
- JSGoblin: library versions are shown with the text ProbeGoblin matched (its `Matched in <file>: <text>` line) as `curl <file> | grep -n -F '<text>'`, with that line boxed (on a minified line, only the text). A file hash is shown as `curl <file> | sha1sum` with the digest boxed, and fails if the file has changed. Versions found only at runtime, or only from the file's URL path, are manual. A version ProbeGoblin could not confirm (`MANUAL CHECK`) is grepped the same way: when the text is found, the image is made and the log says to report it at the level its Why names; when it is not, no image is saved. Saves from before the second check grep for the version, as before. Script tags without `integrity` are boxed in the page source. `Script loaded from an unregistered domain` and `Script host does not resolve` run `dig <script host>` with `status: NXDOMAIN` boxed, and fail if the name resolves now (needs `dig`, from `dnsutils` on Kali). From ProbeGoblin 0.1.3, `Outdated JavaScript libraries` is one finding for every library: each library gets its own image, `<name>_<library>.png`, from its own Reproduce command (`grep -n -F` with the text from its `grep -oF`, or `sha1sum`). Third-party files are manual (off-host), as are runtime and URL-path versions; a library marked `version unconfirmed` is captured only when the text is found. Per-library titles are now only unconfirmed MANUAL CHECK versions and use the rules above. `Header grade` (GradeGoblin) has no image: the findings it is made from have their own.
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

## Adding a rule

- Add a `Rule` to the `RULES` list of a file in `evidencegoblin/rules/`. No engine edits are needed.
- A rule matches a finding by tool, ID prefix and a title pattern, never by ID number. It names the command template, what to box and blur, and which findings share an image.
- Commands are only built from the rule's template. Values from the input file reach a command line only after a check, such as a plain DNS name or a number.
- `tests/test_catalogue.py` checks every ProbeGoblin finding title has a rule; `tests/test_portgoblin.py` does the same for PortGoblin.
