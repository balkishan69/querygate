package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/balkishan69/querygate/internal/capture"
)

func TestControlServerSecurityAndLifecycle(t *testing.T) {
	if _, err := NewServer(Config{Addr: "0.0.0.0:5434"}, capture.NewRecorder(capture.DefaultConfig()), nil); err == nil {
		t.Fatalf("expected error on non-loopback bind without allow flag")
	}
	if _, err := NewServer(Config{Addr: "0.0.0.0:5434", AllowRemoteBind: true}, capture.NewRecorder(capture.DefaultConfig()), nil); err == nil {
		t.Fatalf("expected error on non-loopback bind without token")
	}

	rec := capture.NewRecorder(capture.DefaultConfig())
	srv, err := NewServer(Config{Addr: "127.0.0.1:0", Token: "secret-tok"}, rec, nil)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	h := srv.Handler()

	// Health requires no auth.
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest("GET", "/healthz", nil))
	if rw.Code != http.StatusOK {
		t.Fatalf("healthz status = %d", rw.Code)
	}

	// Unauthenticated scope begin -> 401.
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, httptest.NewRequest("POST", "/v1/scope/begin", bytes.NewBufferString(`{"scope":"test"}`)))
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rw.Code)
	}

	// Oversized body -> 413.
	req := httptest.NewRequest("POST", "/v1/scope/begin", strings.NewReader(`{"scope":"`+strings.Repeat("a", 20000)+`"}`))
	req.Header.Set("Authorization", "Bearer secret-tok")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for huge body, got %d", rw.Code)
	}

	// Valid scope begin -> record -> report -> end -> reset.
	req = httptest.NewRequest("POST", "/v1/scope/begin", strings.NewReader(`{"scope":"POST /orders"}`))
	req.Header.Set("Authorization", "Bearer secret-tok")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK || rec.ActiveScope() != "POST /orders" {
		t.Fatalf("scope begin failed: code=%d active=%q", rw.Code, rec.ActiveScope())
	}

	rec.Record(capture.QueryEvent{Fingerprint: "fp1", Template: "SELECT 1", Kind: "SELECT"})

	req = httptest.NewRequest("GET", "/v1/report", nil)
	req.Header.Set("Authorization", "Bearer secret-tok")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rw.Code != http.StatusOK {
		t.Fatalf("report status = %d", rw.Code)
	}
	var rep capture.Report
	if err := json.Unmarshal(rw.Body.Bytes(), &rep); err != nil || rep.TotalNonControl != 1 {
		t.Fatalf("unexpected report: err=%v rep=%+v", err, rep)
	}

	req = httptest.NewRequest("POST", "/v1/scope/end", nil)
	req.Header.Set("Authorization", "Bearer secret-tok")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rec.ActiveScope() != "default" {
		t.Fatalf("expected scope reverted to default, got %q", rec.ActiveScope())
	}

	req = httptest.NewRequest("POST", "/v1/reset", nil)
	req.Header.Set("Authorization", "Bearer secret-tok")
	rw = httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	if rec.Snapshot().TotalQueries != 0 {
		t.Fatalf("expected reset to clear queries")
	}
}
