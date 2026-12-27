package diff

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/balkishan69/querygate/internal/capture"
)

func TestCompareDetectsNPlusOneQueryJumpBytesAndSeqScan(t *testing.T) {
	base := capture.Report{
		Version:         1,
		TotalNonControl: 2,
		TotalBytes:      4096,
		Scopes: map[string]*capture.ScopeReport{
			"POST /orders": {
				Name:            "POST /orders",
				NonControlCount: 2,
				TotalBytes:      4096,
				Queries: map[string]*capture.QueryStat{
					"fp_join": {
						Fingerprint: "fp_join",
						Template:    "SELECT * FROM orders JOIN order_items ON orders.id = order_items.order_id WHERE orders.id = ?",
						Executions:  2,
						Explain: &capture.ExplainSummary{
							PlanRows:       20,
							EstimatedBytes: 1200,
							IndexesUsed:    []string{"orders_pkey"},
						},
					},
				},
			},
		},
	}

	head := capture.Report{
		Version:         1,
		TotalNonControl: 47,
		TotalBytes:      512000,
		Scopes: map[string]*capture.ScopeReport{
			"POST /orders": {
				Name:            "POST /orders",
				NonControlCount: 47,
				TotalBytes:      512000,
				NPlusOneCount:   1,
				Queries: map[string]*capture.QueryStat{
					"fp_n1": {
						Fingerprint: "fp_n1",
						Template:    "SELECT * FROM order_items WHERE order_id = ?",
						Executions:  44,
						NPlusOne:    true,
						Explain: &capture.ExplainSummary{
							PlanRows:       1,
							TotalCost:      63.0,
							EstimatedBytes: 97,
							SeqScans:       []string{"order_items"},
							SeqScanRows:    map[string]float64{"order_items": 2000},
						},
					},
				},
			},
		},
	}

	res := Compare(base, head, DefaultPolicy())
	if res.Passed {
		t.Fatalf("expected diff to FAIL on N+1, query jump, bytes jump, and Seq Scan")
	}
	if res.FailureCount != 4 {
		t.Fatalf("expected 4 failing findings, got %d: %+v", res.FailureCount, res.Findings)
	}
}

func TestCompareRespectsSuppressionWithReason(t *testing.T) {
	base := capture.Report{Version: 1, Scopes: map[string]*capture.ScopeReport{}}
	head := capture.Report{
		Version: 1,
		Scopes: map[string]*capture.ScopeReport{
			"GET /export": {
				Name:            "GET /export",
				NonControlCount: 8,
				Queries: map[string]*capture.QueryStat{
					"abcdef1234567890": {
						Fingerprint: "abcdef1234567890",
						Template:    "SELECT * FROM items WHERE id = ?",
						Executions:  8,
						NPlusOne:    true,
					},
				},
			},
		},
	}
	pol := DefaultPolicy()
	pol.Suppressions = []Suppression{
		{Scope: "GET /export", Fingerprint: "abcdef", Rule: "n_plus_one", Reason: "Tracked in issue #99"},
	}
	if err := pol.Validate(); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	res := Compare(base, head, pol)
	if !res.Passed || res.SuppressedCount != 1 {
		t.Fatalf("expected suppressed pass, got %+v", res)
	}
}

func TestLoadPolicyRejectsSuppressionWithoutReasonAndUnknownFields(t *testing.T) {
	dir := t.TempDir()
	bad1 := filepath.Join(dir, "noreason.json")
	_ = os.WriteFile(bad1, []byte(`{"suppressions":[{"scope":"x","rule":"n_plus_one","reason":""}]}`), 0o600)
	if _, err := LoadPolicy(bad1); err == nil {
		t.Fatalf("expected error for suppression missing reason")
	}
	bad2 := filepath.Join(dir, "unknown.json")
	_ = os.WriteFile(bad2, []byte(`{"typo_field":true}`), 0o600)
	if _, err := LoadPolicy(bad2); err == nil {
		t.Fatalf("expected error for unknown policy field")
	}
}
