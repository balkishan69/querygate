package capture

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestRecorderNPlusOneAndControlExclusion(t *testing.T) {
	rec := NewRecorder(Config{DefaultScope: "default", NPlusOneThreshold: 3, MaxScopes: 10, MaxFingerprints: 100})
	if err := rec.BeginScope("POST /orders"); err != nil {
		t.Fatalf("BeginScope failed: %v", err)
	}

	for i := 0; i < 3; i++ {
		rec.Record(QueryEvent{
			Template:    "SELECT * FROM order_items WHERE order_id = ?",
			Fingerprint: "fp1",
			Kind:        "SELECT",
			Rows:        10,
			WireBytes:   512,
			Duration:    2 * time.Millisecond,
		})
	}
	// Control queries repeated >= threshold must not trigger N+1.
	for i := 0; i < 5; i++ {
		rec.Record(QueryEvent{
			Template:    "BEGIN",
			Fingerprint: "fp_begin",
			Kind:        "BEGIN",
			IsControl:   true,
		})
	}

	snap := rec.Snapshot()
	sr := snap.Scopes["POST /orders"]
	if sr == nil {
		t.Fatalf("expected scope POST /orders")
	}
	if sr.NPlusOneCount != 1 {
		t.Fatalf("expected 1 N+1 finding, got %d", sr.NPlusOneCount)
	}
	if sr.NonControlCount != 3 || sr.TotalQueries != 8 {
		t.Fatalf("unexpected counts: nonControl=%d total=%d", sr.NonControlCount, sr.TotalQueries)
	}
	if sr.TotalBytes != 1536 || sr.TotalRows != 30 {
		t.Fatalf("unexpected bytes/rows: bytes=%d rows=%d", sr.TotalBytes, sr.TotalRows)
	}
	if !sr.Queries["fp1"].NPlusOne {
		t.Fatalf("expected fp1 flagged N+1")
	}
	if sr.Queries["fp_begin"].NPlusOne {
		t.Fatalf("control statement must never be flagged N+1")
	}
}

func TestRecorderBoundsPreventUnboundedMemory(t *testing.T) {
	rec := NewRecorder(Config{MaxScopes: 2, MaxFingerprints: 3, NPlusOneThreshold: 5})
	for i := 0; i < 5; i++ {
		rec.Record(QueryEvent{
			Scope:       fmt.Sprintf("scope-%d", i),
			Fingerprint: fmt.Sprintf("fp-%d", i),
			Template:    "SELECT ?",
			Kind:        "SELECT",
		})
	}
	snap := rec.Snapshot()
	if len(snap.Scopes) != 2 {
		t.Fatalf("expected at most 2 scopes, got %d", len(snap.Scopes))
	}
	if snap.DroppedScopes != 3 {
		t.Fatalf("expected 3 dropped scopes, got %d", snap.DroppedScopes)
	}
}

func TestRecorderConcurrencyRaceFree(t *testing.T) {
	rec := NewRecorder(DefaultConfig())
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				rec.Record(QueryEvent{
					Scope:       fmt.Sprintf("route-%d", id%4),
					Fingerprint: fmt.Sprintf("fp-%d", i%5),
					Template:    "SELECT * FROM t WHERE id = ?",
					Kind:        "SELECT",
					Rows:        1,
					WireBytes:   64,
				})
				if i%20 == 0 {
					_ = rec.Snapshot()
				}
			}
		}(g)
	}
	wg.Wait()
	snap := rec.Snapshot()
	if snap.TotalQueries != 1600 {
		t.Fatalf("expected 1600 queries, got %d", snap.TotalQueries)
	}
}

func TestSaveAtomicAndLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "reports", "base.json")
	rec := NewRecorder(DefaultConfig())
	rec.Record(QueryEvent{
		Scope:       "GET /users",
		Fingerprint: "abc123",
		Template:    "SELECT id FROM users WHERE org_id = ?",
		Kind:        "SELECT",
		Rows:        5,
		WireBytes:   200,
	})
	rec.AttachExplain("abc123", ExplainSummary{
		TotalCost:      12.5,
		PlanRows:       5,
		PlanWidth:      16,
		EstimatedBytes: 80,
		IndexesUsed:    []string{"users_org_id_idx"},
	})
	orig := rec.Snapshot()
	if err := SaveAtomic(path, orig); err != nil {
		t.Fatalf("SaveAtomic failed: %v", err)
	}
	loaded, err := LoadReport(path)
	if err != nil {
		t.Fatalf("LoadReport failed: %v", err)
	}
	if loaded.TotalQueries != 1 || loaded.Scopes["GET /users"].Queries["abc123"].Explain == nil {
		t.Fatalf("round-trip mismatch: %+v", loaded)
	}
	if loaded.Scopes["GET /users"].Queries["abc123"].Explain.IndexesUsed[0] != "users_org_id_idx" {
		t.Fatalf("explain metadata lost")
	}
}
