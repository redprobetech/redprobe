# Changelog

All notable changes to Redprobe are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `redprobe version` command that prints the version, commit, build date and Go runtime.
- GitHub Actions CI running build, `go vet`, golangci-lint and `go test -race -count=1 ./...`.
- GoReleaser configuration and release workflow publishing Linux, macOS and Windows binaries (amd64 and arm64) with SHA-256 checksums.
- `CONTRIBUTING.md`, `SECURITY.md`, issue templates and a pull request template.

### Changed

- Go module path is now `github.com/redprobetech/redprobe`, so the CLI can be installed with `go install`.

## [0.1.0] - Unreleased

### Added

- Initial public release: domain ownership verification, recon with `subfinder`, `httpx` and `katana`, bounded LLM-planned checks with `nuclei` and `dalfox`, finding confirmation and JSON reports.
- Built-in safety guardrails: strict scope, blocked private and metadata addresses, non-destructive checks and per-tool timeouts.
- Docker image with all scanner binaries and a local OWASP Juice Shop benchmark.
