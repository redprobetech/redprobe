# Security Policy

## Supported versions

Redprobe is pre-1.0. Security fixes are made on the latest release and on `main`.

| Version | Supported |
| :--- | :--- |
| Latest release / `main` | Yes |
| Older versions | No |

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability reporting:

**[Report a vulnerability](https://github.com/redprobetech/redprobe/security/advisories/new)**

Please don't open a public issue for security problems.

Include, where possible:

- A description of the issue and its impact
- Steps to reproduce
- The affected version (`redprobe version`)
- Any suggested fix

You can expect an acknowledgement within a few days. Once the report is confirmed, I'll work on a fix and coordinate disclosure with you.

## Scope

This policy covers the Redprobe CLI and engine in this repository. Findings from scans that Redprobe runs against your own targets belong in [GitHub issues](https://github.com/redprobetech/redprobe/issues) as bug reports, unless they reveal a vulnerability in Redprobe itself (for example, a scope or safety-guardrail bypass).
