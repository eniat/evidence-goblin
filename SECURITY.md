# Security policy

## Supported versions

Security fixes go into the latest release. Upgrade with `pipx upgrade evidencegoblin` before reporting.

## Reporting a vulnerability in EvidenceGoblin

- Please report privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**. Do not open a public issue for a vulnerability.
- Include the version (`evidencegoblin --version`), what you ran, what happened and what you expected.
- Examples of what counts: text from an input file reaching a command line or a shell, EvidenceGoblin contacting a host or IP that is not in the input, following a redirect to another host, Chromium loading anything from another host, a request method other than `GET`, `HEAD` or `OPTIONS`, a `--cookie` or `--header` value or a secret shown unblurred in an image, or an image saved when its proof was not found.
- You will get an acknowledgement within 7 days and a fix or a decision within 30 days.

## Findings about other systems

EvidenceGoblin captures evidence of findings on the systems you tested. Those findings belong to the owner of the system, not to this project: report them to that owner, under the terms of your authorisation.

## Authorised use

Run EvidenceGoblin only against systems you own or have written permission to test.
