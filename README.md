# Redprobe

**Open-source AI pentester in a single Go binary.**

[![CI](https://github.com/redprobetech/redprobe/actions/workflows/ci.yml/badge.svg)](https://github.com/redprobetech/redprobe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/redprobetech/redprobe.svg)](https://pkg.go.dev/github.com/redprobetech/redprobe)

Redprobe maps your web attack surface, uses an LLM planner to run targeted security checks based on what it finds, keeps only findings whose evidence appears in the tool output for that URL, and writes a clean JSON report with impact and remediation for each issue.

- **Website and managed service:** [redprobe.tech](https://redprobe.tech)
- **License:** [MIT](./LICENSE)

---

## Why Redprobe?

Most automated scanners flood you with hundreds of unverified alerts. Redprobe pairs proven open-source security tools (`subfinder`, `httpx`, `katana`, `nuclei`, `dalfox`) with a bounded AI agent that:

1. **Verifies domain ownership** before sending a single active probe.
2. **Maps live hosts and endpoints** of the target.
3. **Plans targeted checks** instead of blindly firing every template.
4. **Checks findings in code**: a finding is kept only when its evidence text appears in the output of a tool that touched that URL. Anything else is dropped.

## Quickstart

### Run with Docker (includes all scanner binaries)

```bash
docker build -t redprobe -f sandbox/Dockerfile .
docker run --rm -e LLM_API_KEY redprobe \
  -target https://your-verified-domain.com -token <your-verify-token>
```

### Install

**Release binaries.** Download the archive for your OS and architecture from [GitHub Releases](https://github.com/redprobetech/redprobe/releases), verify it against `checksums.txt`, and put `redprobe` on your `PATH`:

```bash
tar -xzf redprobe_<version>_linux_amd64.tar.gz
sudo install redprobe /usr/local/bin/
redprobe version
```

**With Go** (requires Go 1.26+):

```bash
go install github.com/redprobetech/redprobe/cmd/redprobe@latest
```

This installs the `redprobe` binary into `$(go env GOBIN)`, or `$(go env GOPATH)/bin` if GOBIN is not set.

Redprobe calls the scanner binaries (`subfinder`, `httpx`, `katana`, `nuclei`, `dalfox`), so they must be on your `PATH`. The Docker image above includes them.

### Build from source

Requires Go 1.26+ and the scanner binaries (`subfinder`, `httpx`, `katana`, `nuclei`, `dalfox`) on your `PATH`.

```bash
go build -o redprobe ./cmd/redprobe
export LLM_API_KEY="your-key"
./redprobe -target https://example.com -token <your-verify-token> -out report.json
```

### Verify domain ownership

Before scanning, prove you control the domain with one of:

- A DNS TXT record `redprobe-verify=<token>` on `_redprobe-verify.example.com` (or on the apex domain), or
- A file at `https://example.com/.well-known/redprobe-verify.txt` containing `redprobe-verify=<token>`.

Then pass the same token with `-token`.

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-target` | (required) | Target URL, e.g. `https://example.com` |
| `-token` | | Ownership verification token |
| `-severity` | `medium,high,critical` | nuclei severities to report |
| `-max-steps` | `6` | Maximum LLM planner steps |
| `-sqli-max-urls` | `3` | Crawled URLs with query parameters tested for SQL injection after recon (`0` turns this off; the planner can still run the check) |
| `-out` | `report.json` | Output report path |
| `-skip-verify` | `false` | Skip ownership check (local benchmarks only) |
| `-allow-local` | `false` | Allow localhost/private IPs (local benchmarks only) |

### Environment

| Variable | Description |
| :--- | :--- |
| `LLM_API_KEY` | API key for an OpenAI-compatible provider |
| `LLM_BASE_URL` | Optional custom endpoint (e.g. a local OpenAI-compatible server) |
| `LLM_MODEL` | Model name (default `gpt-4o-mini`) |
| `LLM_MAX_TOKENS` | Output token cap sent on every LLM request (default `16384`). Sized for planner JSON, the findings report, and reasoning tokens that count toward the same limit. Lower it if a spend-capped key is rejected for credits. Official OpenAI (`api.openai.com`) receives this value as `max_completion_tokens`; other OpenAI-compatible endpoints receive `max_tokens`. |

## Architecture

Redprobe runs a deterministic 4-stage pipeline with hard-coded safety guardrails:

1. **Verify:** confirms domain control via DNS TXT or a well-known file.
2. **Recon:** runs `subfinder`, `httpx` and `katana` with strict timeouts, plus a passive security headers and TLS check on the target and a non-destructive SQL injection check on up to 3 crawled URLs with query parameters (set with `-sqli-max-urls`).
3. **Targeted probe:** a bounded LLM loop (6 steps by default) chooses stack-specific `nuclei` tags, `dalfox` XSS checks, safe HTTP probes, the headers and TLS check on other in-scope hosts, and the SQL injection check on other parameterized URLs.
4. **Confirm and report:** the LLM drafts findings from the scan observations. Redprobe then keeps a finding only when, after ignoring case and extra whitespace, its evidence is at least 8 characters and appears in the raw output of a tool that touched that URL (same host and path, or the URL appears in that tool's target or output). Findings that fail are dropped and excluded from the JSON report; if any were dropped, the CLI prints how many. Remaining findings are deduplicated by endpoint and title, including headers/TLS, SQL injection, nuclei, dalfox and HTTP probe results.

### Security headers and TLS check

A passive, non-destructive check (one GET request and one TLS handshake per URL). Findings from this check still go through the stage 4 evidence check before they are written to the report:

| Check | Severity |
|---|---|
| Missing `Strict-Transport-Security` (HTTPS) or `max-age` below 15552000 | low |
| Missing `Content-Security-Policy`, or `'unsafe-inline'` / `'unsafe-eval'` in `script-src` / `default-src` | low |
| `X-Content-Type-Options` missing or not `nosniff` | low |
| No clickjacking protection (no `X-Frame-Options` and no CSP `frame-ancestors`) | low |
| Missing `Referrer-Policy` | info |
| Version disclosed in `Server` or `X-Powered-By` | info |
| TLS 1.0 / 1.1 negotiated | medium |
| Certificate expired | medium |
| Certificate expires within 14 days | low |
| Certificate hostname mismatch | medium |
| Self-signed or untrusted certificate chain | medium |

### SQL injection check

A native, non-destructive check (`sqli`) on in-scope URLs with query parameters. It sends GET requests only and changes one parameter at a time. It never uses stacked queries, comments, `UNION`, data-changing statements or time delays. Findings from this check still go through the stage 4 evidence check before they are written to the report:

| Check | Severity | Confidence |
|---|---|---|
| Error-based: a `'` or `"` makes the response show a MySQL, PostgreSQL, MSSQL, Oracle or SQLite error that the normal response does not | high | confirmed |
| Boolean-based: `AND 1=1`-style conditions return the normal page and `AND 1=2`-style conditions clearly change it (status or size), confirmed by a second true/false pair | high | likely |

By default it runs on up to 3 crawled URLs with query parameters; change this with `-sqli-max-urls` (`0` turns the automatic run off). Limits: up to 4 parameters and 30 requests per URL. The per-scan cap is `max(150, sqli-max-urls × 30 + 60)` requests, so every automatically tested URL gets its full budget plus 60 requests for URLs the planner picks. Pages that change between two identical requests are skipped for the boolean test to avoid false positives.

### Built-in safety guardrails

- Strict scope: only the verified domain and its subdomains, re-checked on every redirect.
- Private, loopback, CGNAT, multicast and cloud-metadata addresses are blocked.
- Non-destructive checks only (no DoS or intrusive templates).
- Per-tool timeouts and capped tool output.

## Project layout

```
cmd/redprobe/       CLI entry point
internal/verify/    domain ownership verification
internal/scanner/   wrappers around the scanner binaries
internal/agent/     pipeline and LLM planner
sandbox/Dockerfile  container with all scanner binaries
benchmarks/         local fake LLM and a sample OWASP Juice Shop report
```

## Testing

```bash
go test -race -count=1 ./...
```

Unit tests are fully isolated: DNS, HTTP, scanner binaries and the LLM are injected and replaced with hand-written mocks, so tests never touch the network.

## Benchmark (OWASP Juice Shop)

To run the pipeline locally against [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) without an LLM key, start Juice Shop on port 3000, then:

```bash
go run ./benchmarks/fakellm -target http://localhost:3000 &
LLM_BASE_URL=http://127.0.0.1:8099/v1 ./redprobe \
  -target http://localhost:3000 -skip-verify -allow-local \
  -severity low,medium,high,critical -out report.json
```

A sample report is in [`benchmarks/juice-shop-report.json`](./benchmarks/juice-shop-report.json).

## Managed service

Want continuous security testing without running infrastructure or triaging reports yourself? I run the full process for agencies and enterprise teams, including white-labeled client reports and re-testing.

**[Learn more at redprobe.tech](https://redprobe.tech)**

## Responsible use

Only run Redprobe against systems you own or have explicit written authorization to test. You are responsible for complying with applicable laws and with the target owner's rules of engagement. See [SECURITY.md](./SECURITY.md) to report a vulnerability in Redprobe itself.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md).

## Community

- [Governance](./GOVERNANCE.md): how the project is maintained and how decisions are made.
- [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Security policy](./SECURITY.md)
