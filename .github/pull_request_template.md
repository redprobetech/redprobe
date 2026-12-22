## Summary

<!-- What does this change and why? -->

## Related issues

<!-- e.g. Closes #123 -->

## Checklist

- [ ] Code is Go only, and this PR contains CLI/engine code only
- [ ] `go build ./...` and `go vet ./...` pass
- [ ] `go test -race -count=1 ./...` passes
- [ ] `golangci-lint run ./...` passes
- [ ] New or changed code has isolated unit tests (hand-written mocks, `t.Parallel()`, no real network, exec or env)
- [ ] User-facing changes are noted under Unreleased in `CHANGELOG.md`
