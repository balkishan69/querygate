# Security Policy

`querygate` is a network proxy and CI gate designed to handle PostgreSQL traffic safely without retaining credentials or raw SQL literals.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Instead, report vulnerabilities privately using GitHub Security Advisories on this repository:
https://github.com/balkishan69/querygate/security/advisories/new

Include:
- Affected version or commit SHA
- Minimal reproduction steps (wire-frame capture, SQL input, or CLI flags)
- Expected vs. actual behavior and impact assessment

## Built-In Security Guarantees

- **Zero third-party runtime dependencies:** Pure Go 1.24 standard library.
- **No credential or literal capture:** Authentication frames (`PasswordMessage`, `SASLResponse`, startup parameters) bypass inspection. SQL literals are stripped by a single-pass lexical normalizer before storage or logging.
- **Loopback-only defaults:** Proxy and HTTP control API reject non-loopback binds unless `--allow-remote-bind` is explicitly passed; non-loopback control API binds also require a constant-time-verified bearer token.
- **Read-only `EXPLAIN`:** Never runs `EXPLAIN ANALYZE`, DDL, DML, or multi-statement queries. Always wraps execution in `BEGIN READ ONLY` with `statement_timeout`, `lock_timeout = '500ms'`, `SAVEPOINT` isolation, and unconditional `ROLLBACK`.
- **Resource bounds:** Enforces limits on concurrent connections, frame size, scopes, fingerprints, idle timeouts, and HTTP control body size.
- **Safe report rendering:** Markdown escapes HTML/Markdown injection characters outside inline code and blocks backtick breakouts; HTML uses `html/template` with `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`.
