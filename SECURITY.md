# Security policy

## Reporting a vulnerability

Please report security problems in agent-permission-lint privately by e-mail to security@noxwarden.com. Do not open a
public issue for a vulnerability. The full disclosure policy is at https://noxwarden.com/security.html.

Useful details:

- the version or commit you tested;
- a minimal configuration or tool manifest that shows the problem (replace any real credentials with fake values);
- the command you ran and the output you got.

We will acknowledge the report, keep you informed while we investigate, and credit you in the changelog if you wish.

## What counts as a vulnerability here

- The linter printing, logging or writing a secret from a scanned file in full, in any output format.
- The linter executing, importing or fetching anything based on the content of a scanned file. It is meant to read
  files only.
- Crafted input that makes the linter hang, exhaust memory, or write outside the requested output file.
- The GitHub Action allowing input values to be interpreted as shell code.

A configuration risk that the linter does not detect (a false negative) is a rule gap rather than a vulnerability.
Please open a regular issue for it, with a fake-credential example, or send it to hello@noxwarden.com if you prefer not
to publish it.

## Supported versions

Security fixes are made on the latest release.
