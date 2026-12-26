# Contributing to Redprobe

Thanks for your interest in contributing. Redprobe is maintained by a solo founder, so reviews may take a few days.

## Ground rules

- Redprobe is written in **Go only**. Please don't add Python, JavaScript/TypeScript or other tooling to this repository.
- This repository contains the CLI and engine only. The website and web app live elsewhere.
- Never test against systems you don't own or aren't explicitly authorized to test. Use the local benchmark setup described in the README.

## Development setup

Requires Go 1.26 or later.

```bash
git clone git@github.com:redprobetech/redprobe.git
cd redprobe
go build -o redprobe ./cmd/redprobe
go test -race -count=1 ./...
```

## Code guidelines

- Run `gofmt`, `go vet ./...` and `golangci-lint run ./...` before opening a pull request.
- Unit tests must be isolated: use hand-written mocks and dependency injection, call `t.Parallel()`, and don't perform real DNS lookups, HTTP requests, process execution or environment reads.
- New or changed code ships with unit tests.
- Keep changes focused and scanning behavior changes clearly explained.

## Pull requests

1. Open an issue first for larger changes so the approach can be agreed.
2. Create a branch from `main`.
3. Add an entry under **Unreleased** in [CHANGELOG.md](./CHANGELOG.md) for user-facing changes.
4. Open a pull request and fill in the template. CI must pass before merge.

## Reporting bugs and vulnerabilities

- Bugs and feature requests: open a [GitHub issue](https://github.com/redprobetech/redprobe/issues).
- Security vulnerabilities: follow [SECURITY.md](./SECURITY.md). Please don't open a public issue.

## Community

See [GOVERNANCE.md](./GOVERNANCE.md) for how the project is maintained and how decisions are made. Everyone taking part is expected to follow the [Code of Conduct](./CODE_OF_CONDUCT.md).
