package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/balkishan69/querygate/internal/capture"
)

func TestCLIExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != exitPass || !strings.Contains(out.String(), "querygate") {
		t.Fatalf("version failed: code=%d out=%q", code, out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"unknown"}, &out, &errBuf); code != exitErr {
		t.Fatalf("expected exitErr (2) for unknown subcommand, got %d", code)
	}

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.json")
	headPath := filepath.Join(dir, "head.json")

	baseRec := capture.NewRecorder(capture.DefaultConfig())
	baseRec.Record(capture.QueryEvent{Scope: "GET /orders", Fingerprint: "join1", Template: "SELECT * FROM orders JOIN items ON orders.id = items.order_id", Kind: "SELECT", WireBytes: 2048})
	if err := capture.SaveAtomic(basePath, baseRec.Snapshot()); err != nil {
		t.Fatal(err)
	}

	headRec := capture.NewRecorder(capture.DefaultConfig())
	for i := 0; i < 8; i++ {
		headRec.Record(capture.QueryEvent{Scope: "GET /orders", Fingerprint: "n1", Template: "SELECT * FROM items WHERE order_id = ?", Kind: "SELECT", WireBytes: 1024})
	}
	if err := capture.SaveAtomic(headPath, headRec.Snapshot()); err != nil {
		t.Fatal(err)
	}

	// Same report vs itself -> pass (0).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--base", basePath, "--head", basePath, "--format", "terminal"}, &out, &errBuf); code != exitPass {
		t.Fatalf("expected exitPass (0), got %d err=%q", code, errBuf.String())
	}

	// N+1 regression -> fail (1).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"diff", "--base", basePath, "--head", headPath, "--format", "markdown"}, &out, &errBuf); code != exitFail {
		t.Fatalf("expected exitFail (1), got %d err=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "n_plus_one") {
		t.Fatalf("expected n_plus_one in markdown output:\n%s", out.String())
	}
}
