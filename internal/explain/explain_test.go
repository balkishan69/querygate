package explain

import (
	"reflect"
	"strings"
	"testing"
)

func TestParsePlanJSONNestedSeqAndIndexScans(t *testing.T) {
	raw := []byte(`[
	  {
	    "Plan": {
	      "Node Type": "Hash Join",
	      "Total Cost": 420.5,
	      "Plan Rows": 1000,
	      "Plan Width": 64,
	      "Plans": [
	        {
	          "Node Type": "Seq Scan",
	          "Relation Name": "order_items",
	          "Total Cost": 250.0,
	          "Plan Rows": 2000,
	          "Plan Width": 48
	        },
	        {
	          "Node Type": "Index Scan",
	          "Relation Name": "orders",
	          "Index Name": "orders_pkey",
	          "Total Cost": 40.0,
	          "Plan Rows": 200,
	          "Plan Width": 32
	        }
	      ]
	    }
	  }
	]`)

	got, err := ParsePlanJSON(raw)
	if err != nil {
		t.Fatalf("ParsePlanJSON failed: %v", err)
	}
	if !reflect.DeepEqual(got.SeqScans, []string{"order_items"}) {
		t.Fatalf("expected SeqScans=[order_items], got %v", got.SeqScans)
	}
	if !reflect.DeepEqual(got.IndexesUsed, []string{"orders_pkey"}) {
		t.Fatalf("expected IndexesUsed=[orders_pkey], got %v", got.IndexesUsed)
	}
	if got.TotalCost != 420.5 || got.PlanRows != 2000 || got.EstimatedBytes != 96000 {
		t.Fatalf("unexpected metrics: %+v", got)
	}
}

func TestBuildSafeExplainSQL(t *testing.T) {
	sql, ok := BuildSafeExplainSQL("SELECT * FROM items WHERE order_id = ? AND status = ?")
	if !ok {
		t.Fatalf("expected SELECT to be explainable")
	}
	if !strings.HasPrefix(sql, "EXPLAIN (FORMAT JSON) SELECT * FROM items WHERE order_id = $1 AND status = $2") {
		t.Fatalf("unexpected explain SQL: %q", sql)
	}
	for _, bad := range []string{
		"DELETE FROM items WHERE id = ?",
		"UPDATE items SET qty = ?",
		"DROP TABLE items",
		"SELECT * FROM items; DROP TABLE users",
	} {
		if _, ok := BuildSafeExplainSQL(bad); ok {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestParseDSNValidationAndSSLDefaults(t *testing.T) {
	local, err := ParseDSN("postgres://app:pw@127.0.0.1:5432/testdb")
	if err != nil {
		t.Fatalf("local ParseDSN failed: %v", err)
	}
	if local.SSLMode != "disable" || local.Database != "testdb" {
		t.Fatalf("unexpected local DSN: %+v", local)
	}

	remote, err := ParseDSN("postgresql://app:pw@db.internal:5432/prod")
	if err != nil {
		t.Fatalf("remote ParseDSN failed: %v", err)
	}
	if remote.SSLMode != "require" {
		t.Fatalf("expected remote DSN to default to sslmode=require, got %q", remote.SSLMode)
	}

	if _, err := ParseDSN("http://127.0.0.1:5432/db"); err == nil {
		t.Fatalf("expected error on non-postgres scheme")
	}
}
