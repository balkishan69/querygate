package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/balkishan69/querygate/internal/diff"
)

func TestMarkdownEscapesInjectionPayloads(t *testing.T) {
	res := diff.Result{
		Passed:       false,
		FailureCount: 1,
		Scopes: []diff.ScopeDiff{
			{Name: "GET /x | <script>alert(1)</script>\n`bad`", Status: "fail", BaseQueries: 1, HeadQueries: 10},
		},
		Findings: []diff.Finding{
			{
				Rule:     "n_plus_one",
				Severity: diff.SeverityFail,
				Scope:    "GET /x | <script>alert(1)</script>",
				Template: "SELECT `x` FROM t WHERE a = <img src=x onerror=alert(1)>",
				Detail:   "1 -> 10",
			},
		},
	}
	var buf bytes.Buffer
	if err := RenderDiff(&buf, res, "markdown"); err != nil {
		t.Fatalf("RenderDiff markdown: %v", err)
	}
	out := buf.String()
	// Scope and non-code fields must still escape raw HTML tags.
	if strings.Contains(out, "<script>") {
		t.Fatalf("raw <script> survived markdown escaping:\n%s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") {
		t.Fatalf("expected escaped script tag in markdown:\n%s", out)
	}
	// Backticks inside SQL must be neutralized so attackers cannot break out of the inline code span.
	if strings.Contains(out, "SELECT `x`") {
		t.Fatalf("backtick inside inline SQL was not neutralized:\n%s", out)
	}
	if !strings.Contains(out, "SELECT 'x' FROM t") {
		t.Fatalf("expected sanitized SQL inside inline code span:\n%s", out)
	}
}

func TestHTMLHasCSPAndEscapesXSS(t *testing.T) {
	res := diff.Result{
		Passed:       false,
		FailureCount: 1,
		Findings: []diff.Finding{
			{
				Rule:     "new_seq_scan",
				Severity: diff.SeverityFail,
				Scope:    `"><script>alert(1)</script>`,
				Template: "SELECT * FROM users WHERE name = ?",
				Detail:   "seq scan",
			},
		},
	}
	var buf bytes.Buffer
	if err := RenderDiff(&buf, res, "html"); err != nil {
		t.Fatalf("RenderDiff html: %v", err)
	}
	out := buf.String()
	if !strings.Contains(out, "Content-Security-Policy") || !strings.Contains(out, "default-src 'none'") {
		t.Fatalf("missing strict CSP header")
	}
	if strings.Contains(out, "<script>alert(1)</script>") {
		t.Fatalf("XSS payload not escaped in HTML")
	}
	if strings.Contains(out, "https://") || strings.Contains(out, "http://") {
		t.Fatalf("HTML report must have zero external resource URLs")
	}
}

func TestJSONOutputValid(t *testing.T) {
	var buf bytes.Buffer
	if err := RenderDiff(&buf, diff.Result{Passed: true}, "json"); err != nil {
		t.Fatalf("RenderDiff json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}
