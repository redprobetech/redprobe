# Changelog

All notable changes to Redprobe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.1] - 2026-12-29

### Added

- `LLM_MAX_TOKENS` (default `16384`): every chat-completions request now sends an output token cap so providers do not reserve a large default (often 65536) that spend-capped keys cannot afford. Official OpenAI endpoints receive `max_completion_tokens`; other OpenAI-compatible APIs receive `max_tokens`. Credit or limit rejections tell you to lower `LLM_MAX_TOKENS`.

### Fixed

- Stage 4 now checks every finding in code: evidence must appear in the raw output of a tool that touched that URL, or the finding is dropped from the JSON report. Deduplication by endpoint and title applies to all findings, not only headers/TLS and SQL injection. When any finding is dropped as unverified, the CLI prints the count.
- A scan no longer fails when the model returns a slightly different JSON shape for a finding or planner step. Numeric or differently cased `severity` and `confidence` values are mapped onto the report's canonical strings, one malformed finding is skipped with a logged reason, and remaining findings still go through the evidence check. The JSON report format is unchanged.

## [0.2.0] - 2026-12-27

### Added

- `-sqli-max-urls` flag (default `3`): how many crawled URLs with query parameters get the SQL injection check after recon. `0` turns the automatic run off; negative values are rejected.
- Native, non-destructive SQL injection check (`sqli`): runs on up to 3 crawled URLs with query parameters and can be chosen by the planner for other in-scope URLs. Uses GET requests only and changes one parameter at a time. Detects error-based injection (MySQL, PostgreSQL, MSSQL, Oracle and SQLite error messages that appear only after a quote is added) and boolean-based injection (true/false conditions, confirmed twice). No stacked queries, data-changing statements or time delays. Capped at 4 parameters and 30 requests per URL, and `max(150, sqli-max-urls × 30 + 60)` requests per scan. Findings are evidence-backed and added to the report directly.
- Passive security headers and TLS check (`headers_tls`): runs on the target after recon and can be chosen by the planner for other in-scope URLs. Reports missing or weak HSTS, CSP (including `'unsafe-inline'`/`'unsafe-eval'` scripts), `X-Content-Type-Options`, clickjacking protection and `Referrer-Policy`, `Server`/`X-Powered-By` version disclosure, TLS below 1.2, expired or soon-expiring certificates, hostname mismatch, and self-signed or untrusted chains. Findings are evidence-backed and added to the report directly.
- `GOVERNANCE.md` describing the project's governance, and `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1), linked from the README and CONTRIBUTING.md.

### Fixed

- README no longer says the `go install` binary is named `cli`; it is installed as `redprobe`.

## [0.1.2] - 2026-12-26

### Fixed

- `redprobe version` now shows the release version (instead of `dev`) for binaries installed with `go install`.

## [0.1.1] - 2026-12-25

### Fixed

- `go install` now installs the binary as `redprobe` instead of `cli` (entry point moved from `cmd/cli` to `cmd/redprobe`).

## [0.1.0] - 2026-12-25

### Added

- Initial public release: domain ownership verification, recon with `subfinder`, `httpx` and `katana`, bounded LLM-planned checks with `nuclei` and `dalfox`, finding confirmation and JSON reports.
- Built-in safety guardrails: strict scope, blocked private and metadata addresses, non-destructive checks and per-tool timeouts.
- Docker image with all scanner binaries and a local OWASP Juice Shop benchmark.
- `redprobe version` command that prints the version, commit, build date and Go runtime.
- GitHub Actions CI running build, `go vet`, golangci-lint and `go test -race -count=1 ./...`.
- GoReleaser configuration and release workflow publishing Linux, macOS and Windows binaries (amd64 and arm64) with SHA-256 checksums.
- `CONTRIBUTING.md`, `SECURITY.md`, issue templates and a pull request template.

### Changed

- Go module path is now `github.com/redprobetech/redprobe`, so the CLI can be installed with `go install`.
