#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DEMO_DIR="${ROOT_DIR}/examples/demo"
BIN="${ROOT_DIR}/querygate"

echo "==> Building querygate..."
(cd "${ROOT_DIR}" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN}" ./cmd/querygate)

echo "==> Starting PostgreSQL 16..."
docker compose -f "${DEMO_DIR}/docker-compose.yml" up -d --wait

cleanup() {
  docker compose -f "${DEMO_DIR}/docker-compose.yml" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Running end-to-end demo (SCRAM-SHA-256 + EXPLAIN + zero-leak check)..."
OUT_HTML="${ROOT_DIR}/querygate-diff.html"
OUT_MD="${ROOT_DIR}/querygate-diff.md"

(
  cd "${ROOT_DIR}"
  QUERYGATE_TEST_PG_ADDR="127.0.0.1:15432" \
  QUERYGATE_TEST_PG_USER="qg" \
  QUERYGATE_TEST_PG_PASS="qg_demo_password" \
  QUERYGATE_TEST_PG_DB="qgdemo" \
  QUERYGATE_TEST_BIN="${BIN}" \
  QUERYGATE_SAMPLE_HTML="${OUT_HTML}" \
  QUERYGATE_SAMPLE_MD="${OUT_MD}" \
  go test -tags=integration -v ./tests/integration/...
)

echo ""
echo "==> Generated reports:"
echo "    Markdown: ${OUT_MD}"
echo "    HTML:     ${OUT_HTML}"
