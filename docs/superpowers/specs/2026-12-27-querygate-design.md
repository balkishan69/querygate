# querygate Design Specification

**Date:** 2026-12-27
**Status:** Approved for implementation
**Target:** Go 1.24+, zero third-party runtime dependencies

## 1. Intent & Why

AI coding agents and fast-moving backend teams routinely ship subtle database regressions that pass every unit test (where tables hold 3 rows): N+1 query loops, accidental `SELECT *` pulling megabytes, missing indexes triggering sequential scans, and unbounded fetches. Static SQL linters cannot see ORMs or application loops; language-specific test plugins only cover one runtime at a time; production poolers like Datadog's `pg-proxy` optimize throughput rather than gating pull requests.

**querygate** is a single-binary, zero-SDK PostgreSQL wire-protocol v3 regression proxy built specifically for CI and local development. It sits transparently between any test suite (Prisma, Drizzle, SQLAlchemy, Django, Rails, Go, Java, PHP) and PostgreSQL, fingerprints every query without storing raw literals, detects N+1 loops and payload bloat, optionally runs safe read-only `EXPLAIN (FORMAT JSON)` plans, and diffs `base` vs `head` reports to fail pull requests with actionable before/after evidence.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Zero-SDK drop-in:** Works with any PostgreSQL client/ORM by changing only `DATABASE_URL` to point at `querygate`.
- **Protocol fidelity:** Transparently proxy PostgreSQL wire protocol v3 (`StartupMessage`, `SSLRequest`, `GSSENCRequest`, `CancelRequest`, Simple Query `'Q'`, Extended Query `'P'/'B'/'D'/'E'/'C'/'S'/'H'`, pipelining, named prepared statements, portals, and Copy subprotocol pass-through).
- **Zero-leak privacy & security:** Normalize SQL and redact literals before storing or logging anything; never log credentials or auth handshakes; bind listeners safely to loopback by default.
- **Actionable CI gating:** Deterministic `record`, `diff`, `check`, and `report` subcommands producing Terminal, JSON, GitHub PR Markdown, and self-contained HTML reports with explicit exit codes (`0` pass, `1` regression failed, `2` error).
- **Production supply-chain hygiene:** Zero external runtime dependencies (Go stdlib only), non-root distroless container, reproducible builds.

### Non-Goals
- Connection pooling, read/write splitting, or sharding (use PgBouncer / Datadog `pg-proxy` for production pooling).
- Production APM dashboards or long-term time-series storage.
- Executing `EXPLAIN ANALYZE` on mutating statements or acting as a database firewall.
- Supporting MySQL or SQLite wire protocols in v1 (architecture keeps `capture.Report` engine-agnostic for future adapters).

### Anti-Goals (failure even if it technically runs)
- Leaking raw customer/test secrets, passwords, or PII literals into logs, stdout, JSON artifacts, or PR comments.
- Mutating database state or holding locks during `EXPLAIN` inspection.
- Breaking application test suites due to protocol framing bugs or buffering full result sets in memory.
- Allowing GitHub PR comment injection or XSS via crafted SQL comments or scope names.

## 3. Architecture

```text
  App / Test Suite (any ORM or language)
          │
          │  PostgreSQL Wire Protocol v3 (TCP)
          ▼
  ┌──────────────────────────────────────────────────────────┐
  │                        querygate                         │
  │                                                          │
  │  ┌──────────────┐   ┌───────────────┐   ┌─────────────┐  │
  │  │  pgwire      │──▶│  sql/norm     │──▶│  capture    │  │
  │  │  framing &   │   │  lexer, tag & │   │  scopes,    │  │
  │  │  state mach. │   │  fingerprint  │   │  N+1, bytes │  │
  │  └──────┬───────┘   └───────────────┘   └──────┬──────┘  │
  │         │                                      │         │
  │         │ stream passthrough                   ▼         │
  │         │ (bounded buffers)             ┌─────────────┐  │
  │         │                               │  explain    │  │
  │         │                               │  (optional  │  │
  │         │                               │  read-only) │  │
  │         │                               └──────┬──────┘  │
  │         │                                      │         │
  │  ┌──────┴───────┐                       ┌──────┴──────┐  │
  │  │  control HTTP│ (loopback + token)    │ diff &      │  │
  │  │  /v1/*       │                       │ report      │  │
  │  └──────────────┘                       │ (md/html/   │  │
  │                                         │  json/term) │  │
  │                                         └─────────────┘  │
  └─────────┬────────────────────────────────────────────────┘
            │  PostgreSQL Wire Protocol v3 (TCP or TLS)
            ▼
       PostgreSQL DB
```

### Package Layout
- `cmd/querygate/` — CLI entry point, flag/env parsing, signal handling, exit codes.
- `internal/pgwire/` — Strict binary framing reader/writer (with max frame size), startup/SSL/CancelRequest packets, Simple & Extended Query session tracker, Copy pass-through, bidirectional streaming proxy.
- `internal/sql/` — Single-pass PostgreSQL lexical normalizer (strings, `E'...'`, dollar-quotes, nested block comments, line comments, numbers, `$n` params, `IN (...)` collapsing), safe scope comment tag extractor (`/* qg:scope=... */`), SHA-256 fingerprinting, control-statement classification.
- `internal/capture/` — Thread-safe bounded event recorder (`Scope`, `QueryStat`, `Report`), N+1 detection, row/byte accounting, atomic JSON persistence (`temp + fsync + rename`).
- `internal/explain/` — Optional read-only PostgreSQL `EXPLAIN (FORMAT JSON)` runner speaking pgwire directly over stdlib TCP/TLS (zero external driver dependency), enforced `BEGIN READ ONLY`, `statement_timeout`, `lock_timeout`, always `ROLLBACK`, plan JSON parser extracting `Seq Scan`, `Total Cost`, `Plan Rows`, `Plan Width`, estimated bytes.
- `internal/diff/` — Policy config loader, suppression allowlist (requires `reason`), deterministic `base` vs `head` comparator, regression evaluator.
- `internal/report/` — Renderers for terminal text, JSON, injection-safe GitHub PR Markdown, and CSP-hardened self-contained HTML (`html/template`).
- `internal/control/` — Loopback-default HTTP control server (`/healthz`, `/v1/scope/begin`, `/v1/scope/end`, `/v1/report`, `/v1/reset`) with constant-time bearer auth and strict timeouts/body limits.

## 4. Security & Threat Model

| Threat | Mitigation |
| --- | --- |
| Secret / PII leakage via SQL literals or auth packets | Auth packets (`'p'`, SCRAM, MD5, startup creds) are never captured or logged. All SQL passes through lexical literal stripping before storage, logging, or reporting. |
| Unauthorized exposure of proxy or control API | Default listen/control binds are `127.0.0.1`. Non-loopback binds are rejected unless `--allow-remote-bind` is explicitly passed; control API enforces constant-time bearer token (`crypto/subtle.ConstantTimeCompare`) whenever configured and requires a token when `--allow-remote-bind` is set. |
| Memory / connection exhaustion (DoS) | Enforced limits: `--max-conns` (default 256), `--max-frame-bytes` (default 64 MiB), `--max-scopes` (default 1024), `--max-fingerprints` (default 4096), `--idle-timeout`, `--dial-timeout`, HTTP `MaxBytesReader` (16 KiB) and `ReadHeaderTimeout`. |
| `EXPLAIN` mutating DB or hanging CI | Runs inside `BEGIN READ ONLY` with `SET LOCAL statement_timeout = '2000ms'` and `SET LOCAL lock_timeout = '500ms'`, always ends with `ROLLBACK`. Never runs `EXPLAIN ANALYZE` or DDL/DML writes. Validates single statement shape before preparing. |
| PR comment / XSS injection | Markdown renderer escapes backticks, pipes, `<`, `>`, strips CR/LF and control characters. Scope tags are restricted to `[a-zA-Z0-9_./:-]` (max 128 chars). HTML report uses `html/template` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`. |
| Malformed wire frames crashing proxy | Strict length bounds (`length >= 4 && length <= maxFrameBytes`), checked slice indexing, `defer` connection cleanup, no panics on truncated/unexpected frames. |
| Supply-chain compromise | Zero third-party runtime dependencies; Go stdlib only. Multi-stage `Dockerfile` running as non-root UID 65532. |
| Atomic artifact corruption | Reports are written to a temp file in the destination directory, `fsync`'d, and atomically renamed into place. |

## 5. Wire Protocol Edge Cases
- **SSLRequest (`80877103`)**: When `--upstream-ssl=false` (default local CI), replies `'N'` so standard Postgres clients cleanly proceed over loopback. When `--upstream-ssl=true`, performs full TLS upgrade to upstream with verified system roots (`ServerName` set, optional `--upstream-ssl-ca`).
- **GSSENCRequest (`80877104`)**: Replies `'N'` cleanly (standard Postgres behavior when GSSAPI isn't configured).
- **CancelRequest (`80877102`)**: Reads `(pid, secretKey)`, matches active upstream session metadata, opens a short-lived upstream TCP connection, forwards the cancel packet, and closes.
- **Simple Query (`'Q'`)**: May contain multiple `;`-separated statements; split outside strings/comments and track each statement in order.
- **Extended Query (`'P'`, `'B'`, `'D'`, `'E'`, `'C'`, `'S'`, `'H'`)**:
  - `Parse` stores `stmtName -> rawSQL` per connection (immediately normalized before recording; raw SQL held only transiently in connection memory for `EXPLAIN` template generation? No — normalized SQL template is stored so raw literals aren't kept in memory either!).
  - `Bind` maps `portalName -> stmtName` and records the active bind sequence.
  - `Execute` pushes an in-flight execution onto the connection FIFO queue.
  - `DataRow` (`'D'`) adds wire payload bytes to the head in-flight execution.
  - `CommandComplete` (`'C'`) parses row count tag, finalizes execution, and commits stats into `capture.Recorder`.
  - `ErrorResponse` (`'E'`) / `EmptyQueryResponse` (`'I'`) / `PortalSuspended` (`'s'`) cleanly pop or mark the in-flight queue so counts never drift.
  - `CopyInResponse` (`'G'`) / `CopyOutResponse` (`'H'`) / `CopyBothResponse` (`'W'`) enable raw pass-through flag until `CopyDone`/`CopyFail` + `CommandComplete`/`ErrorResponse` restore normal parsing.
- **Startup TLS/SASL/Auth**: All backend `Authentication*` (`'R'`) and frontend `PasswordMessage` (`'p'`) frames pass through untouched and unlogged until `ReadyForQuery` (`'Z'`) confirms session readiness.

## 6. CLI & Policy Surface

### Subcommands
- `querygate proxy` — Run the wire proxy (and optional control server), flush report JSON on shutdown or via control API.
  - `--listen` (default `127.0.0.1:5433`)
  - `--upstream` (required, e.g. `127.0.0.1:5432`)
  - `--upstream-tls` / `--upstream-ssl-ca` / `--upstream-server-name`
  - `--allow-remote-bind` (default `false`)
  - `--control-addr` (optional, e.g. `127.0.0.1:5434`)
  - `--control-token` (or `QUERYGATE_CONTROL_TOKEN`)
  - `--output` (path to write report JSON on shutdown, e.g. `querygate-report.json`)
  - `--default-scope` (default `default`)
  - `--n-plus-one-threshold` (default `5`)
  - `--explain-dsn` (optional Postgres DSN for read-only `EXPLAIN (FORMAT JSON)` enrichment)
  - `--explain-timeout` (default `2s`)
  - `--max-conns` (default `256`), `--max-frame-bytes` (default `67108864`), `--max-scopes` (default `1024`), `--max-fingerprints` (default `4096`)
  - `--dial-timeout` (default `5s`), `--idle-timeout` (default `10m`), `--shutdown-timeout` (default `10s`)
  - `--log-level` (`debug`/`info`/`warn`/`error`, default `info`), `--log-format` (`json`/`text`, default `json`)
- `querygate diff --base base.json --head head.json [--config querygate.json] [--format terminal|json|markdown|html] [--output path]`
  - Exits `0` if clean/within thresholds, `1` if regressions fail policy, `2` on invalid inputs/config.
- `querygate report --input report.json [--format terminal|markdown|html] [--output path]`
  - Renders a single captured report without a baseline.
- `querygate version` — Prints version/build metadata.

### Policy Config (`querygate.json`)
```json
{
  "max_query_increase_ratio": 1.5,
  "min_query_delta": 3,
  "max_bytes_increase_ratio": 2.0,
  "min_bytes_delta": 65536,
  "n_plus_one_threshold": 5,
  "fail_on_n_plus_one": true,
  "fail_on_new_seq_scan": true,
  "min_seq_scan_rows": 500,
  "max_queries_per_scope": {},
  "suppressions": [
    {
      "scope": "POST /admin/export",
      "fingerprint": "optional-sha256-prefix",
      "rule": "n_plus_one",
      "reason": "Bounded batch export behind admin auth; tracked in #142"
    }
  ]
}
```
Every suppression entry requires a non-empty `reason`; config parsing fails closed if invalid.

## 7. Testing Strategy
1. **Unit tests (TDD per package):**
   - `internal/sql`: normalizer edge cases (nested comments, `E'...'`, dollar quotes, `IN (...)` collapsing, multi-statement splitting, secret redaction, scope tag validation, control statement filtering).
   - `internal/pgwire`: frame bounds, truncated frames, `StartupMessage`/`SSLRequest`/`CancelRequest`, Simple Query, pipelined Extended Query, named prepared statements, Copy pass-through, mid-stream `ErrorResponse`.
   - `internal/capture`: concurrency safety under `-race`, bounded scope/fingerprint eviction caps, N+1 detection, atomic JSON save/load.
   - `internal/explain`: JSON plan parser (nested plans, Seq Scan detection, estimated bytes), safe statement classifier (rejects DDL/DML/multi-statement), read-only query builder.
   - `internal/diff`: ratio/delta thresholds, new scopes, N+1 regressions, new seq scans, suppressions with required reasons, deterministic sorting.
   - `internal/report`: Markdown injection escaping, HTML CSP & XSS escaping, terminal table formatting.
   - `internal/control`: loopback enforcement, bearer auth constant-time checks, body size limit, scope begin/end/reset/report lifecycle.
2. **End-to-end integration test against real PostgreSQL (`postgres:16-alpine` via Docker):**
   - Spin up real Postgres, seed tables (`orders` + `order_items` with 1,000+ rows, no index on `order_items.order_id`), connect a pure-stdlib wire client through `querygate proxy`.
   - Capture `base` (batched JOIN query, indexed lookup) and `head` (N+1 loop + unindexed sequential scan + `SELECT *`).
   - Run `querygate diff --base base.json --head head.json` and assert exit code `1`, exact N+1 detection, byte delta, and `EXPLAIN` `Seq Scan` finding (with zero leaked literals in JSON, Markdown, or HTML).
3. **Verification gates:**
   - `go test -race -count=1 ./...`
   - `go vet ./...`
   - Static binary build `CGO_ENABLED=0 go build ./cmd/querygate`
   - Docker image build verification (non-root user check).

## 8. Deliverables & Packaging
- Clean Go repository with `LICENSE` (Apache-2.0), `README.md` (quickstart, architecture, threat model, Show HN launch playbook), `Dockerfile`, `action.yml`, `.github/workflows/ci.yml`, `querygate.example.json`, and `Makefile`.
- Self-contained HTML sample report generated from real Postgres integration run so stakeholders can inspect the exact PR output visually.
