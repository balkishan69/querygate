# Contributing to querygate

Thanks for your interest in contributing to `querygate`!

## Project Principles

1. **Zero third-party runtime dependencies:** Keep `go.mod` dependency-free (Go 1.24+ standard library only) to maintain a minimal supply-chain surface.
2. **Fail-closed security:** Never capture auth packets or raw SQL literals, keep listeners loopback-only by default, and preserve strict frame/memory/timeout bounds.
3. **Deterministic tests:** All changes should include focused unit tests and pass `go vet ./...` and `go test -race -count=1 ./...`.

## Local Development

```bash
make vet
make test
make build
```

To run the end-to-end PostgreSQL 16 integration test (requires Docker):

```bash
./examples/demo/run_demo.sh
```

## Submitting a Pull Request

- Keep PRs small and focused on one change.
- Explain **why** the change matters and how you verified it (commands + output).
- If adding a new wire-protocol behavior or regression rule, include both a unit test and an integration test case where practical.
- If modifying `EXPLAIN` or report rendering, verify no credentials, literals, or unescaped markup can leak.
