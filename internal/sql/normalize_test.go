package sql

import (
	"strings"
	"testing"
)

func TestNormalizeRedactsSecretsAndLiterals(t *testing.T) {
	q := `SELECT "email", id FROM users WHERE password = 'super-secret-value' AND ssn = E'123\'45-6789' AND note = $tag$private token 'inside'$tag$ AND age >= 21 AND balance > 10.5e2 AND flags = 0xFF AND org_id = $1`
	got := Normalize(q)

	for _, forbidden := range []string{"super-secret-value", "123", "6789", "private token", "21", "10.5e2", "0xFF", "$1"} {
		if strings.Contains(got.Template, forbidden) {
			t.Fatalf("template leaked literal %q: %s", forbidden, got.Template)
		}
	}
	if !strings.Contains(got.Template, `"email"`) {
		t.Fatalf("expected double-quoted identifier preserved, got: %s", got.Template)
	}
	if got.Kind != "SELECT" {
		t.Fatalf("expected kind SELECT, got %s", got.Kind)
	}
	if got.IsControl {
		t.Fatalf("SELECT must not be classified as control")
	}
	if len(got.Fingerprint) != 16 {
		t.Fatalf("expected 16-hex-char fingerprint, got %q", got.Fingerprint)
	}
}

func TestNormalizeMatchesIdenticalQueriesWithDifferentLiterals(t *testing.T) {
	a := Normalize("SELECT * FROM order_items WHERE order_id = 101 AND status = 'paid'")
	b := Normalize("select   *  from order_items where order_id = 999 and status = 'pending'")
	if a.Fingerprint != b.Fingerprint {
		t.Fatalf("expected same fingerprint: %s (%s) vs %s (%s)", a.Fingerprint, a.Template, b.Fingerprint, b.Template)
	}
}

func TestNormalizeCollapsesINLists(t *testing.T) {
	a := Normalize("SELECT * FROM users WHERE id IN (1, 2, 3)")
	b := Normalize("SELECT * FROM users WHERE id IN ($1, $2, $3, $4, $5)")
	if a.Fingerprint != b.Fingerprint {
		t.Fatalf("expected IN lists to collapse identically: %q vs %q", a.Template, b.Template)
	}
	if !strings.Contains(a.Template, "IN (?)") {
		t.Fatalf("expected IN (?), got %q", a.Template)
	}

	sub := Normalize("SELECT * FROM users WHERE id IN (SELECT user_id FROM admins)")
	if !strings.Contains(sub.Template, "SELECT user_id FROM admins") {
		t.Fatalf("expected subquery IN clause preserved, got %q", sub.Template)
	}
}

func TestNormalizeNestedCommentsAndScopeTag(t *testing.T) {
	q := `/* qg:scope=POST/orders|bad<script> */ /* outer /* nested 'quote' */ still comment */ SELECT * FROM orders -- trailing secret 'abc'`
	got := Normalize(q)
	if got.ScopeTag != "POST/ordersbadscript" {
		t.Fatalf("unexpected sanitized scope tag: %q", got.ScopeTag)
	}
	if strings.Contains(got.Template, "nested") || strings.Contains(got.Template, "secret") || strings.Contains(got.Template, "script") {
		t.Fatalf("comments leaked into template: %q", got.Template)
	}
}

func TestSanitizeScopeLengthAndChars(t *testing.T) {
	huge := strings.Repeat("a", 300)
	if len(SanitizeScope(huge)) != MaxScopeLength {
		t.Fatalf("expected scope capped at %d", MaxScopeLength)
	}
	dirty := "GET /items\n| `DROP` <img src=x>"
	clean := SanitizeScope(dirty)
	for _, bad := range []string{"\n", "|", "`", "<", ">"} {
		if strings.Contains(clean, bad) {
			t.Fatalf("dirty char %q survived sanitization: %q", bad, clean)
		}
	}
}

func TestSplitStatements(t *testing.T) {
	raw := `/* a; b */ BEGIN; SELECT 'hello;world' AS x; INSERT INTO t VALUES ($$foo;bar$$); -- end;`
	stmts := SplitStatements(raw)
	if len(stmts) != 3 {
		t.Fatalf("expected 3 statements, got %d: %#v", len(stmts), stmts)
	}
	if !strings.HasPrefix(stmts[1], "SELECT") || !strings.Contains(stmts[1], "hello;world") {
		t.Fatalf("unexpected second statement: %q", stmts[1])
	}
}

func TestControlClassification(t *testing.T) {
	for _, q := range []string{"BEGIN", "COMMIT", "ROLLBACK", "SET search_path TO public", "SAVEPOINT sp1", "RELEASE SAVEPOINT sp1", "SHOW server_version"} {
		if !Normalize(q).IsControl {
			t.Fatalf("expected %q to be control statement", q)
		}
	}
}

func TestIsExplainableSafety(t *testing.T) {
	cases := []struct {
		sql  string
		want bool
	}{
		{"SELECT * FROM orders WHERE user_id = ?", true},
		{"WITH x AS (SELECT id FROM orders) SELECT * FROM x", true},
		{"INSERT INTO orders VALUES (?)", false},
		{"UPDATE orders SET status = ?", false},
		{"DELETE FROM orders WHERE id = ?", false},
		{"DROP TABLE orders", false},
		{"SELECT * FROM orders; DROP TABLE users", false},
		{"WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", false},
		{"SELECT * INTO backup_orders FROM orders", false},
		{"SET statement_timeout = ?", false},
	}
	for _, tc := range cases {
		if got := IsExplainable(tc.sql); got != tc.want {
			t.Fatalf("IsExplainable(%q) = %v, want %v", tc.sql, got, tc.want)
		}
	}
}
