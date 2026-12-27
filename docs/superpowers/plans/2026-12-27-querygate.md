# querygate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `querygate`, a production-grade, zero-runtime-dependency PostgreSQL wire-protocol v3 regression proxy and CI gate in Go 1.24+.

**Architecture:** Transparent streaming TCP/TLS proxy speaking PostgreSQL wire protocol v3 (`internal/pgwire`) feeding a single-pass lexical SQL normalizer/redactor (`internal/sql`) into a bounded, race-free recorder (`internal/capture`). An optional read-only `EXPLAIN (FORMAT JSON)` runner (`internal/explain`) enriches captured query fingerprints over pure-stdlib pgwire; `internal/diff` compares `base` vs `head` JSON artifacts against a fail-closed policy config; `internal/report` renders terminal, JSON, injection-safe Markdown, and CSP-hardened HTML reports; `internal/control` exposes a loopback-default bearer-authenticated HTTP control server; `cmd/querygate` ties it together.

**Tech Stack:** Go 1.24 stdlib only (zero third-party runtime dependencies), Docker (`postgres:16-alpine`) for real end-to-end integration tests, multi-stage distroless `Dockerfile`, composite GitHub Action (`action.yml`).

**Spec:** `docs/superpowers/specs/2026-12-27-querygate-design.md`

## Global Constraints
- Zero third-party runtime dependencies in `go.mod` (Go stdlib only).
- Go version floor: `go 1.24`.
- All SQL literals, credentials, and auth packets (`'p'`, SCRAM, MD5, startup creds) must NEVER appear in logs, reports, stdout, or errors.
- Default listen and control bind addresses: loopback only (`127.0.0.1`); non-loopback requires explicit `--allow-remote-bind` (and control server requires `--control-token` when non-loopback).
- Enforced DoS bounds: `--max-conns` 256, `--max-frame-bytes` 64 MiB, `--max-scopes` 1024, `--max-fingerprints` 4096, HTTP control body 16 KiB.
- `EXPLAIN` runs strictly inside `BEGIN READ ONLY` with `SET LOCAL statement_timeout` + `SET LOCAL lock_timeout` and always `ROLLBACK`. Never run `EXPLAIN ANALYZE`.
- Exit codes: `0` pass, `1` regression gate failed, `2` config/runtime/protocol error.
- Markdown and HTML outputs must escape untrusted scope names and SQL templates; HTML includes `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`.

## Review Focus
1. Malformed or oversized wire frames (`length < 4` or `length > maxFrameBytes`, truncated headers/payloads) must return an error and close only that connection without panicking or allocating huge buffers.
2. Pipelined Extended Query (`Parse` + `Bind` + `Execute` repeated before `Sync`) and named prepared statements reused across multiple `Bind`/`Execute` calls must accurately attribute every execution, byte count, and row count even when interleaved with `ErrorResponse` or `PortalSuspended`.
3. SQL normalization must handle nested block comments `/* a /* b */ c */`, PostgreSQL dollar quotes `$tag$...$tag$`, `E'...'` escaped quotes, `IN (...)` collapsing, and multi-statement Simple Queries without leaking secrets or corrupting identifiers.
4. `CopyIn`/`CopyOut`/`CopyBoth` subprotocols must pass through untouched without corrupting query parsing or buffering unbounded payloads.
5. Crafted scope names or SQL comments containing backticks, pipes, newlines, or `<script>` tags must be sanitized/escaped in Markdown and HTML reports and rejected or safely sanitized at scope extraction.

---

### Task 1: SQL Lexical Normalizer, Scope Tag Extractor & Fingerprinter (`internal/sql`)
- Create: `go.mod`, `internal/sql/normalize.go`, `internal/sql/normalize_test.go`
- Interfaces produced:
  - `Normalize(raw string) Normalized` (`Template string`, `Fingerprint string`, `ScopeTag string`, `Kind string`, `IsControl bool`)
  - `SplitStatements(raw string) []string`
  - `SanitizeScope(raw string) string`
  - `IsExplainable(normalized string) bool`
- Tests: literal redaction (strings, `E'...'`, dollar quotes, numbers, hex), nested block comments, double-quoted identifiers preserved, `IN (...)` collapsing, multi-statement splitting, `/* qg:scope=... */` extraction + injection sanitization, control-statement classification (`BEGIN`/`COMMIT`/`ROLLBACK`/`SET`/`SHOW`/`SAVEPOINT`/`RELEASE`/`DISCARD`/`DEALLOCATE`), `IsExplainable` rejecting DDL/DML/multi-statement.

### Task 2: Bounded Capture Recorder & Atomic Persistence (`internal/capture`)
- Create: `internal/capture/capture.go`, `internal/capture/capture_test.go`
- Interfaces produced:
  - `Report`, `ScopeReport`, `QueryStat`, `ExplainSummary`, `Config`
  - `NewRecorder(cfg Config) *Recorder`
  - `(r *Recorder) BeginScope(name string) error`, `EndScope()`, `ActiveScope() string`, `Reset()`
  - `(r *Recorder) Record(ev QueryEvent)`
  - `(r *Recorder) AttachExplain(fingerprint string, summary ExplainSummary)`
  - `(r *Recorder) Snapshot() Report`
  - `SaveAtomic(path string, rep Report) error`, `LoadReport(path string) (Report, error)`
- Tests: concurrent recording under `-race`, N+1 threshold flagging (ignoring control statements), max-scopes/max-fingerprints overflow accounting (`DroppedFingerprints`/`DroppedScopes`), atomic write/read round-trip, symlink/directory safety on `SaveAtomic`.

### Task 3: PostgreSQL Wire Protocol v3 Framing & Streaming Proxy (`internal/pgwire`)
- Create: `internal/pgwire/frame.go`, `internal/pgwire/session.go`, `internal/pgwire/proxy.go`, `internal/pgwire/proxy_test.go`
- Interfaces produced:
  - `ReadStartupPacket(r io.Reader, maxBytes int) (code int32, payload []byte, raw []byte, err error)`
  - `ReadFrame(r io.Reader, maxBytes int) (msgType byte, payload []byte, err error)`
  - `WriteFrame(w io.Writer, msgType byte, payload []byte) error`
  - `ProxyConfig`, `NewProxy(cfg ProxyConfig, rec *capture.Recorder, logger *slog.Logger) (*Proxy, error)`
  - `(p *Proxy) Serve(ctx context.Context, ln net.Listener) error`
  - `(p *Proxy) Close() error`
  - `IsLoopbackAddr(addr string) bool`
- Tests: invalid/oversized/truncated frames, `SSLRequest` (`'N'`), `GSSENCRequest` (`'N'`), `CancelRequest` forwarding matching `(pid, secretKey)`, Simple Query multi-statement tracking, Extended Query pipelining + named prepared statements + `ErrorResponse` + `PortalSuspended`, `CopyOut` pass-through, `--max-conns` limit, non-loopback refusal without `AllowRemoteBind`, auth packets never logged/captured, clean shutdown on context cancel.

### Task 4: Safe Read-Only `EXPLAIN (FORMAT JSON)` Client (`internal/explain`)
- Create: `internal/explain/client.go`, `internal/explain/plan.go`, `internal/explain/explain_test.go`
- Interfaces produced:
  - `ParseDSN(raw string) (DSN, error)` (handles `postgres://` and `postgresql://`, SSL mode verification)
  - `ParsePlanJSON(data []byte) (capture.ExplainSummary, error)` (recursively walks `Plan`/`Plans`, extracts `Seq Scan` tables, `Index Name`, max `Total Cost`, `Plan Rows`, `Plan Width`, estimated bytes)
  - `BuildSafeExplainSQL(template string) (string, bool)`
  - `EnrichReport(ctx context.Context, dsn DSN, rep *capture.Report, timeout time.Duration, logger *slog.Logger) error`
- Tests: nested JSON plan parsing (Append/Hash Join/Nested Loop over Seq Scan), DML/DDL/multi-statement rejection, parameter placeholder handling, DSN validation, integration against real Postgres container.

### Task 5: Policy Config, Baseline Diff & Suppression Engine (`internal/diff`)
- Create: `internal/diff/policy.go`, `internal/diff/diff.go`, `internal/diff/diff_test.go`
- Interfaces produced:
  - `Policy`, `Suppression`, `Result`, `ScopeDiff`, `Finding`
  - `DefaultPolicy() Policy`, `LoadPolicy(path string) (Policy, error)`
  - `Compare(base, head capture.Report, policy Policy) Result`
- Tests: ratio + min-delta triggers (query count and bytes), N+1 regression detection, new `Seq Scan` detection gated by `min_seq_scan_rows`, per-scope budgets, suppression matching requiring non-empty `reason`, invalid policy fail-closed, deterministic output ordering.

### Task 6: Reporters (Terminal, JSON, Markdown, Self-Contained HTML) (`internal/report`)
- Create: `internal/report/report.go`, `internal/report/html.go`, `internal/report/report_test.go`
- Interfaces produced:
  - `RenderDiff(w io.Writer, res diff.Result, format string) error`
  - `RenderReport(w io.Writer, rep capture.Report, format string) error`
- Tests: Markdown escaping of pipes/backticks/newlines/`<script>`, HTML `html/template` XSS escaping + strict CSP meta header + zero external resource URLs, terminal summary table, JSON validity.

### Task 7: Loopback-Default HTTP Control Server (`internal/control`)
- Create: `internal/control/server.go`, `internal/control/server_test.go`
- Interfaces produced:
  - `Config`, `NewServer(cfg Config, rec *capture.Recorder, logger *slog.Logger) (*Server, error)`
  - `(s *Server) ListenAndServe(ctx context.Context) error`
- Tests: `/healthz`, bearer auth constant-time enforcement (401 on missing/wrong token), loopback enforcement when no token, body size cap (413), scope begin/end/reset/report lifecycle, malformed JSON handling.

### Task 8: CLI, Real Postgres Integration Tests & Production Packaging
- Create: `cmd/querygate/main.go`, `cmd/querygate/main_test.go`, `tests/integration/postgres_test.go`, `Dockerfile`, `action.yml`, `.github/workflows/ci.yml`, `Makefile`, `querygate.example.json`, `LICENSE`, `README.md`
- Integration test: real `postgres:16-alpine` container seeded with `orders` (200 rows) + `order_items` (2,000 rows, no index on `order_id`), pure-stdlib wire client running `base` (batched JOIN) and `head` (N+1 loop + unindexed `SELECT *`), verifying `EXPLAIN` `Seq Scan` detection, exit code `1`, zero leaked secret literals across JSON/Markdown/HTML outputs, and generating a real HTML sample report artifact.
- Verification: `go vet ./...`, `go test -race -count=1 ./...`, `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o querygate ./cmd/querygate`, Docker build check.
