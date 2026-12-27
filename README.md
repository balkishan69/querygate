# querygate

[![CI](https://github.com/balkishan69/querygate/actions/workflows/ci.yml/badge.svg)](https://github.com/balkishan69/querygate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/balkishan69/querygate)](https://github.com/balkishan69/querygate/releases)
[![Go 1.24](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Zero-SDK PostgreSQL wire-protocol v3 regression gate for CI.**

Catch N+1 query loops, `SELECT *` payload bloat, and missing-index sequential scans on every pull request — across **any language or ORM** (Prisma, Drizzle, SQLAlchemy, Django, Rails, Go, Java, PHP) — without adding a single SDK line to your app.

![querygate PR Regression Report preview](docs/assets/report-preview.svg)

- **Try the 1-command demo:** [`./examples/demo/run_demo.sh`](examples/demo/README.md) (spins up Postgres 16, catches 4 real regressions, writes Markdown & HTML reports)
- **Zero third-party runtime dependencies** (pure Go 1.24 stdlib — minimal supply-chain surface)
- **Zero leaked literals or credentials** (single-pass SQL lexical redactor strips all values before storage or logging)
- **Real PostgreSQL wire protocol v3** (`StartupMessage`, `SSLRequest`, `GSSENCRequest`, `CancelRequest`, Simple & Extended Query pipelining, named prepared statements, Copy pass-through)
- **Safe read-only `EXPLAIN (FORMAT JSON)` enrichment** (pure-stdlib SCRAM-SHA-256/MD5/cleartext client, strictly inside `BEGIN READ ONLY` + `statement_timeout` + `lock_timeout` + `ROLLBACK`)
- **Actionable CI reports** — Terminal, JSON, injection-safe GitHub PR Markdown, and CSP-hardened self-contained HTML

---

## Architecture

```text
App / Test Suite (any language or ORM)
        │  PostgreSQL wire protocol v3
        ▼
  ┌──────────────────────────────────────────────────────────┐
  │ querygate proxy (loopback default, bounded frames/conns) │
  │   pgwire ──► sql/normalize (redact + SHA-256 fp)         │
  │                     │                                    │
  │                     ▼                                    │
  │              capture.Recorder (scopes, N+1, wire bytes)  │
  │                     │                                    │
  │                     ▼ (on shutdown, optional)            │
  │              explain (BEGIN READ ONLY + EXPLAIN JSON)    │
  └─────────────────────┬────────────────────────────────────┘
                        │
                        ▼
               base.json vs head.json
                        │
                        ▼
       querygate diff (policy + suppressions w/ reason)
         ├─ Terminal  (exit 0 pass / 1 fail / 2 error)
         ├─ JSON      (CI artifacts)
         ├─ Markdown  (PR comments, HTML/MD escaped)
         └─ HTML      (offline, CSP default-src 'none')
```

---

## Install

```bash
# Prebuilt static binary (replace linux-amd64 with darwin-arm64, darwin-amd64, or linux-arm64)
curl -fsSLO https://github.com/balkishan69/querygate/releases/download/v0.1.0/querygate-v0.1.0-linux-amd64.tar.gz
curl -fsSLO https://github.com/balkishan69/querygate/releases/download/v0.1.0/SHA256SUMS.txt
sha256sum --ignore-missing -c SHA256SUMS.txt
tar -xzf querygate-v0.1.0-linux-amd64.tar.gz

# Or install with Go 1.24+
go install github.com/balkishan69/querygate/cmd/querygate@latest

# Or build a static binary from source (zero external dependencies)
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o querygate ./cmd/querygate
```

## Quickstart (60 seconds)

```bash
# 1. Start querygate in front of Postgres (default binds 127.0.0.1:5433)
./querygate proxy \
  --listen 127.0.0.1:5433 \
  --upstream 127.0.0.1:5432 \
  --explain-dsn "postgres://app:pass@127.0.0.1:5432/mydb?sslmode=disable" \
  --output base.json

# 2. Point your existing test suite at port 5433 (zero app code changes)
DATABASE_URL="postgres://app:pass@127.0.0.1:5433/mydb" npm test   # or pytest / go test / bundle exec rspec

# 3. Stop querygate cleanly (SIGTERM) to run read-only EXPLAIN and flush base.json
#    Repeat on your PR branch to produce head.json.

# 4. Gate the pull request
./querygate diff \
  --base base.json \
  --head head.json \
  --config querygate.example.json \
  --format markdown \
  --output querygate-diff.md
```

### Scoping Queries by Route or Test

Attribute queries to specific endpoints or tests in either of two ways:

1. **SQL comment tag** (zero HTTP calls, safe for parallel tests):
   ```sql
   /* qg:scope=GET/orders */ SELECT * FROM order_items WHERE order_id = $1
   ```
2. **Loopback HTTP Control API** (optional `--control-addr 127.0.0.1:5434 --control-token $TOKEN`):
   - `GET /healthz`
   - `POST /v1/scope/begin` `{"scope":"POST /orders"}`
   - `POST /v1/scope/end`
   - `GET /v1/report`
   - `POST /v1/reset`

---

## Verified Real-World Findings (PostgreSQL 16)

Reproduced locally against real schemas and `postgres:16-alpine`:

| Repository | Finding | Measured Impact |
| --- | --- | --- |
| `supabase/auth` | N+1 in `GET /user/oauth/grants` (`UserListOAuthGrants` loops `FindOAuthServerClientByID`) | `21 → 2` queries for 20 active grants (**10.5× fewer queries**) |
| `knadh/listmonk` | Redundant `idx_sessions (id, created_at)` duplicates PK, leaving `get-user-sessions` on a `Seq Scan` | Planner cost `154.50 → 49.38` (**3.1× lower**) with `((data->>'user_id'), created_at)` |

---

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Passed (no blocking regressions) |
| `1` | Regression gate failed |
| `2` | Invalid configuration, I/O, or protocol error |

---

## Security Model

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and full guarantees:

- **Zero literal / credential capture:** Auth packets (`PasswordMessage`, `SASLResponse`, startup params) bypass inspection completely. SQL literals (single-quoted, `E'...'`, dollar-quoted `$tag$...$tag$`, numbers, hex, `$n`) are stripped by a single-pass lexer before recording or logging.
- **Safe network defaults:** Both the proxy and control API refuse non-loopback binds unless `--allow-remote-bind` is explicitly passed. Non-loopback control API binds also mandate a bearer token checked via `crypto/subtle.ConstantTimeCompare`.
- **Safe read-only `EXPLAIN`:** Never executes `EXPLAIN ANALYZE`, DDL, DML, or multi-statement SQL. Enforces `BEGIN READ ONLY`, `SET LOCAL statement_timeout`, `SET LOCAL lock_timeout = '500ms'`, `SAVEPOINT` isolation, and unconditional `ROLLBACK`.
- **DoS bounds:** Configurable limits on `--max-conns` (256), `--max-frame-bytes` (64 MiB), `--max-scopes` (1024), `--max-fingerprints` (4096), `--idle-timeout` (10m), and control HTTP body size (16 KiB).
- **Injection-safe outputs:** Markdown escapes HTML/Markdown injection characters outside inline code and blocks backtick breakouts; HTML uses `html/template` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` and zero external assets.
- **Fail-closed policy:** Unknown JSON fields are rejected, and every suppression requires a non-empty `reason`.
- **Atomic persistence:** Reports are written via temp file + `chmod 0600` + `fsync` + atomic `rename`.

---

## Development & Verification

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

```bash
make vet
make test
make build
./examples/demo/run_demo.sh
```

## License

Apache-2.0
