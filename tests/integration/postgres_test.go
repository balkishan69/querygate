//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/diff"
	"github.com/balkishan69/querygate/internal/pgwire"
	"github.com/balkishan69/querygate/internal/report"
)

func TestEndToEndRealPostgresSCRAMExplainAndDiff(t *testing.T) {
	pgAddr := os.Getenv("QUERYGATE_TEST_PG_ADDR")
	pgUser := os.Getenv("QUERYGATE_TEST_PG_USER")
	pgPass := os.Getenv("QUERYGATE_TEST_PG_PASS")
	pgDB := os.Getenv("QUERYGATE_TEST_PG_DB")
	binPath := os.Getenv("QUERYGATE_TEST_BIN")
	if pgAddr == "" || pgUser == "" || pgDB == "" || binPath == "" {
		t.Skip("set QUERYGATE_TEST_PG_ADDR, QUERYGATE_TEST_PG_USER, QUERYGATE_TEST_PG_PASS, QUERYGATE_TEST_PG_DB, QUERYGATE_TEST_BIN")
	}

	dsn := fmt.Sprintf("postgres://%s:%s@%s/%s?sslmode=disable", pgUser, pgPass, pgAddr, pgDB)
	dir := t.TempDir()
	baseOut := filepath.Join(dir, "base.json")
	headOut := filepath.Join(dir, "head.json")

	// Seed real schema via direct connection.
	seedConn := mustDialPG(t, pgAddr, pgUser, pgPass, pgDB)
	mustExecSimple(t, seedConn, `
		DROP TABLE IF EXISTS order_items;
		DROP TABLE IF EXISTS orders;
		CREATE TABLE orders (id INT PRIMARY KEY, customer TEXT NOT NULL);
		CREATE TABLE order_items (id INT PRIMARY KEY, order_id INT NOT NULL, sku TEXT NOT NULL, note TEXT NOT NULL);
		INSERT INTO orders SELECT g, 'cust-' || g FROM generate_series(1, 200) g;
		INSERT INTO order_items SELECT g, ((g - 1) % 200) + 1, 'SKU-' || g, repeat('x', 400) FROM generate_series(1, 2000) g;
		ANALYZE orders;
		ANALYZE order_items;
	`)
	_ = pgwire.WriteFrame(seedConn, 'X', nil)
	_ = seedConn.Close()

	// Capture BASE: single clean indexed lookup on orders.
	runCapture(t, binPath, pgAddr, dsn, baseOut, func(conn net.Conn) {
		mustExecSimple(t, conn, `/* qg:scope=GET/orders */ SELECT id, customer FROM orders WHERE id IN (1, 2, 3)`)
	})

	// Capture HEAD: N+1 loop hitting unindexed order_items with a secret literal.
	const secret = "super-secret-pg-token-123"
	runCapture(t, binPath, pgAddr, dsn, headOut, func(conn net.Conn) {
		for i := 1; i <= 25; i++ {
			q := fmt.Sprintf(`/* qg:scope=GET/orders */ SELECT * FROM order_items WHERE order_id = %d AND note <> '%s'`, i, secret)
			mustExecSimple(t, conn, q)
		}
	})

	baseRep, err := capture.LoadReport(baseOut)
	if err != nil {
		t.Fatalf("load base report: %v", err)
	}
	headRep, err := capture.LoadReport(headOut)
	if err != nil {
		t.Fatalf("load head report: %v", err)
	}

	res := diff.Compare(baseRep, headRep, diff.DefaultPolicy())
	if res.Passed {
		t.Fatalf("expected diff to FAIL on real Postgres N+1 + Seq Scan regression: %+v", res)
	}

	rules := map[string]bool{}
	for _, f := range res.Findings {
		rules[f.Rule] = true
	}
	for _, want := range []string{"n_plus_one", "query_count_increase", "bytes_increase", "new_seq_scan"} {
		if !rules[want] {
			t.Fatalf("expected finding rule %q, got rules=%v findings=%+v", want, rules, res.Findings)
		}
	}

	// Render Markdown & HTML and assert zero secret leakage.
	var mdBuf, htmlBuf bytes.Buffer
	if err := report.RenderDiff(&mdBuf, res, "markdown"); err != nil {
		t.Fatalf("render markdown: %v", err)
	}
	if err := report.RenderDiff(&htmlBuf, res, "html"); err != nil {
		t.Fatalf("render html: %v", err)
	}
	baseRaw, _ := os.ReadFile(baseOut)
	headRaw, _ := os.ReadFile(headOut)
	for label, content := range map[string]string{
		"base.json": string(baseRaw),
		"head.json": string(headRaw),
		"markdown":  mdBuf.String(),
		"html":      htmlBuf.String(),
	} {
		if strings.Contains(content, secret) {
			t.Fatalf("secret literal leaked into %s!", label)
		}
	}

	if samplePath := os.Getenv("QUERYGATE_SAMPLE_HTML"); samplePath != "" {
		if err := os.WriteFile(samplePath, htmlBuf.Bytes(), 0o644); err != nil {
			t.Fatalf("write sample html: %v", err)
		}
	}
	if sampleMD := os.Getenv("QUERYGATE_SAMPLE_MD"); sampleMD != "" {
		if err := os.WriteFile(sampleMD, mdBuf.Bytes(), 0o644); err != nil {
			t.Fatalf("write sample md: %v", err)
		}
	}
	t.Logf("PASS: real Postgres SCRAM + EXPLAIN detected %d regressions:\n%s", res.FailureCount, mdBuf.String())
}

func runCapture(t *testing.T, binPath, pgAddr, explainDSN, outPath string, workload func(conn net.Conn)) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, binPath, "proxy",
		"--listen", "127.0.0.1:0",
		"--upstream", pgAddr,
		"--explain-dsn", explainDSN,
		"--output", outPath,
		"--log-level", "debug",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start querygate: %v", err)
	}

	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() {
		t.Fatalf("querygate exited before READY: %s", stderr.String())
	}
	line := scanner.Text()
	if !strings.HasPrefix(line, "READY ") {
		t.Fatalf("unexpected startup line %q stderr=%s", line, stderr.String())
	}
	proxyAddr := strings.TrimPrefix(line, "READY ")

	pgUser := os.Getenv("QUERYGATE_TEST_PG_USER")
	pgPass := os.Getenv("QUERYGATE_TEST_PG_PASS")
	pgDB := os.Getenv("QUERYGATE_TEST_PG_DB")
	conn := mustDialPG(t, proxyAddr, pgUser, pgPass, pgDB)
	workload(conn)
	_ = pgwire.WriteFrame(conn, 'X', nil)
	_ = conn.Close()

	// Graceful SIGTERM so querygate runs EXPLAIN enrichment and flushes report atomically.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("sigterm: %v", err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("querygate wait err=%v stderr=%s", err, stderr.String())
	}
}

func mustDialPG(t *testing.T, addr, user, pass, db string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	var start bytes.Buffer
	_ = binary.Write(&start, binary.BigEndian, int32(0))
	_ = binary.Write(&start, binary.BigEndian, pgwire.ProtocolVersion3)
	start.WriteString("user\x00" + user + "\x00database\x00" + db + "\x00\x00")
	raw := start.Bytes()
	binary.BigEndian.PutUint32(raw[0:4], uint32(len(raw)))
	if _, err := conn.Write(raw); err != nil {
		t.Fatalf("write startup: %v", err)
	}

	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("read startup frame: %v", err)
		}
		switch mt {
		case 'R':
			code := binary.BigEndian.Uint32(payload[0:4])
			switch code {
			case 0:
			case 10:
				mustSCRAM(t, conn, user, pass)
			default:
				t.Fatalf("unexpected auth code %d", code)
			}
		case 'Z':
			return conn
		case 'E':
			t.Fatalf("pg error during startup: %q", string(payload))
		}
	}
}

func mustSCRAM(t *testing.T, conn net.Conn, user, pass string) {
	t.Helper()
	var rn [18]byte
	_, _ = rand.Read(rn[:])
	cn := base64.StdEncoding.EncodeToString(rn[:])
	bare := "n=" + user + ",r=" + cn
	first := "n,," + bare
	var p []byte
	p = append(p, "SCRAM-SHA-256"...)
	p = append(p, 0)
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(first)))
	p = append(p, lb[:]...)
	p = append(p, first...)
	_ = pgwire.WriteFrame(conn, 'p', p)

	mt, payload, err := pgwire.ReadFrame(conn, pgwire.MaxStartupBytes)
	if err != nil || mt != 'R' {
		t.Fatalf("scram continue err=%v mt=%q", err, mt)
	}
	sf := string(payload[4:])
	attrs := map[string]string{}
	for _, part := range strings.Split(sf, ",") {
		if len(part) >= 2 && part[1] == '=' {
			attrs[part[:1]] = part[2:]
		}
	}
	salt, _ := base64.StdEncoding.DecodeString(attrs["s"])
	iters, _ := strconv.Atoi(attrs["i"])
	sp, err := pbkdf2.Key(sha256.New, pass, salt, iters, sha256.Size)
	if err != nil {
		t.Fatalf("pbkdf2: %v", err)
	}
	ck := mac256(sp, []byte("Client Key"))
	sk := sha256.Sum256(ck)
	cfnp := "c=biws,r=" + attrs["r"]
	authMsg := bare + "," + sf + "," + cfnp
	cs := mac256(sk[:], []byte(authMsg))
	proof := make([]byte, len(ck))
	for i := range ck {
		proof[i] = ck[i] ^ cs[i]
	}
	_ = pgwire.WriteFrame(conn, 'p', []byte(cfnp+",p="+base64.StdEncoding.EncodeToString(proof)))

	mt, _, err = pgwire.ReadFrame(conn, pgwire.MaxStartupBytes)
	if err != nil || mt != 'R' {
		t.Fatalf("scram final err=%v mt=%q", err, mt)
	}
}

func mac256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func mustExecSimple(t *testing.T, conn net.Conn, sql string) {
	t.Helper()
	if err := pgwire.WriteFrame(conn, 'Q', append([]byte(sql), 0)); err != nil {
		t.Fatalf("write query: %v", err)
	}
	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("read query resp: %v", err)
		}
		if mt == 'E' {
			t.Fatalf("query error: %q", string(payload))
		}
		if mt == 'Z' {
			return
		}
	}
}
