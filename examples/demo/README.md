# querygate Runnable Demo

Reproduce a real PostgreSQL 16 N+1 query loop, payload bloat, and filtered `Seq Scan` regression in one command:

```bash
chmod +x examples/demo/run_demo.sh
./examples/demo/run_demo.sh
```

Requirements: Docker (with Compose plugin) and Go 1.24+.

What it does:
1. Starts `postgres:16-alpine` on `127.0.0.1:15432` (default `SCRAM-SHA-256` auth).
2. Seeds `orders` (200 rows) and `order_items` (2,000 rows, no index on `order_id`).
3. Captures `base.json` (clean indexed lookup) and `head.json` (25x N+1 loop with a secret literal).
4. Runs safe read-only `EXPLAIN (FORMAT JSON)` + `pg_class.reltuples` lookup.
5. Diffs `base.json` vs `head.json`, verifies zero leaked secret literals, and writes `querygate-diff.md` and `querygate-diff.html`.
