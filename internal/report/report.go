package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/diff"
)

// RenderDiff writes a diff.Result in terminal, json, markdown, or html format.
func RenderDiff(w io.Writer, res diff.Result, format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "terminal", "text":
		return renderDiffTerminal(w, res)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	case "markdown", "md":
		return renderDiffMarkdown(w, res)
	case "html":
		return renderDiffHTML(w, res)
	default:
		return fmt.Errorf("unsupported format %q (expected terminal, json, markdown, html)", format)
	}
}

// RenderReport writes a single capture.Report in terminal, json, markdown, or html format.
func RenderReport(w io.Writer, rep capture.Report, format string) error {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "terminal", "text":
		return renderReportTerminal(w, rep)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	case "markdown", "md":
		return renderReportMarkdown(w, rep)
	case "html":
		return renderReportHTML(w, rep)
	default:
		return fmt.Errorf("unsupported format %q (expected terminal, json, markdown, html)", format)
	}
}

func renderDiffTerminal(w io.Writer, res diff.Result) error {
	status := "PASS"
	if !res.Passed {
		status = "FAIL"
	}
	if _, err := fmt.Fprintf(w, "querygate diff: %s  (queries: %d -> %d | bytes: %s -> %s | failures: %d | suppressed: %d)\n\n",
		status, res.BaseTotal, res.HeadTotal, formatBytes(res.BaseBytes), formatBytes(res.HeadBytes), res.FailureCount, res.SuppressedCount); err != nil {
		return err
	}
	if len(res.Scopes) > 0 {
		_, _ = fmt.Fprintf(w, "%-28s  %-8s  %12s  %16s  %8s\n", "SCOPE", "STATUS", "QUERIES", "BYTES", "N+1")
		_, _ = fmt.Fprintln(w, strings.Repeat("-", 80))
		for _, s := range res.Scopes {
			_, _ = fmt.Fprintf(w, "%-28s  %-8s  %4d -> %-4d  %6s -> %-6s  %2d -> %-2d\n",
				truncate(stripControls(s.Name), 28), strings.ToUpper(s.Status),
				s.BaseQueries, s.HeadQueries,
				formatBytes(s.BaseBytes), formatBytes(s.HeadBytes),
				s.BaseNPlus1, s.HeadNPlus1)
		}
	}
	if len(res.Findings) > 0 {
		_, _ = fmt.Fprintln(w, "\nFINDINGS:")
		for _, f := range res.Findings {
			tag := strings.ToUpper(f.Severity)
			if f.Suppressed {
				tag = "SUPPRESSED"
			}
			_, _ = fmt.Fprintf(w, "  [%s] %s (%s): %s\n", tag, f.Rule, stripControls(f.Scope), stripControls(f.Detail))
			if f.Template != "" {
				_, _ = fmt.Fprintf(w, "         sql: %s\n", truncate(stripControls(f.Template), 120))
			}
			if f.Suppressed && f.SuppressNote != "" {
				_, _ = fmt.Fprintf(w, "         reason: %s\n", stripControls(f.SuppressNote))
			}
		}
	}
	return nil
}

func renderDiffMarkdown(w io.Writer, res diff.Result) error {
	header := "### querygate — PASS"
	if !res.Passed {
		header = fmt.Sprintf("### querygate — FAIL (%d regression%s)", res.FailureCount, plural(res.FailureCount))
	}
	var b strings.Builder
	b.WriteString(header + "\n\n")
	fmt.Fprintf(&b, "**Totals:** queries `%d` → `%d` · wire bytes `%s` → `%s` · suppressed `%d`\n\n",
		res.BaseTotal, res.HeadTotal, formatBytes(res.BaseBytes), formatBytes(res.HeadBytes), res.SuppressedCount)

	if len(res.Scopes) > 0 {
		b.WriteString("| Scope | Status | Queries | Bytes | N+1 |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, s := range res.Scopes {
			fmt.Fprintf(&b, "| %s | %s | `%d` → `%d` | `%s` → `%s` | `%d` → `%d` |\n",
				escapeMDCell(s.Name),
				strings.ToUpper(s.Status),
				s.BaseQueries, s.HeadQueries,
				formatBytes(s.BaseBytes), formatBytes(s.HeadBytes),
				s.BaseNPlus1, s.HeadNPlus1)
		}
		b.WriteString("\n")
	}

	if len(res.Findings) > 0 {
		b.WriteString("#### Findings\n\n")
		for _, f := range res.Findings {
			tag := strings.ToUpper(f.Severity)
			if f.Suppressed {
				tag = "SUPPRESSED"
			}
			fmt.Fprintf(&b, "- **%s** `%s` in %s — %s",
				tag, escapeInlineCode(f.Rule), escapeMDCell(f.Scope), escapeMDText(f.Detail))
			if f.Template != "" {
				fmt.Fprintf(&b, "\n  - SQL: `%s`", escapeInlineCode(truncate(f.Template, 180)))
			}
			if f.Suppressed && f.SuppressNote != "" {
				fmt.Fprintf(&b, "\n  - Reason: %s", escapeMDText(f.SuppressNote))
			}
			b.WriteByte('\n')
		}
	} else {
		b.WriteString("No regressions detected.\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func renderReportTerminal(w io.Writer, rep capture.Report) error {
	_, err := fmt.Fprintf(w, "querygate report: %d non-control queries (%d total), %s wire bytes, %d scopes\n",
		rep.TotalNonControl, rep.TotalQueries, formatBytes(rep.TotalBytes), len(rep.Scopes))
	if err != nil {
		return err
	}
	for _, name := range rep.SortedScopeNames() {
		sr := rep.Scopes[name]
		_, _ = fmt.Fprintf(w, "\n[%s] queries=%d bytes=%s rows=%d n+1=%d\n",
			stripControls(name), sr.NonControlCount, formatBytes(sr.TotalBytes), sr.TotalRows, sr.NPlusOneCount)
		for _, qs := range sortedQueryStats(sr) {
			flag := ""
			if qs.NPlusOne {
				flag = " [N+1]"
			}
			if qs.Explain != nil && len(qs.Explain.SeqScans) > 0 {
				flag += " [SEQ SCAN: " + strings.Join(qs.Explain.SeqScans, ",") + "]"
			}
			_, _ = fmt.Fprintf(w, "  %4dx  %7s  %s%s\n", qs.Executions, formatBytes(qs.TotalBytes), truncate(stripControls(qs.Template), 96), flag)
		}
	}
	return nil
}

func renderReportMarkdown(w io.Writer, rep capture.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "### querygate capture report\n\n**Totals:** `%d` non-control queries · `%s` wire bytes · `%d` scopes\n\n",
		rep.TotalNonControl, formatBytes(rep.TotalBytes), len(rep.Scopes))
	b.WriteString("| Scope | Queries | Rows | Bytes | N+1 |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, name := range rep.SortedScopeNames() {
		sr := rep.Scopes[name]
		fmt.Fprintf(&b, "| %s | `%d` | `%d` | `%s` | `%d` |\n",
			escapeMDCell(name), sr.NonControlCount, sr.TotalRows, formatBytes(sr.TotalBytes), sr.NPlusOneCount)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// escapeMDText escapes Markdown/HTML injection characters and removes control chars.
func escapeMDText(s string) string {
	s = stripControls(s)
	repl := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"|", "\\|",
		"`", "'",
	)
	return repl.Replace(s)
}

func escapeMDCell(s string) string {
	return escapeMDText(s)
}

func escapeInlineCode(s string) string {
	s = stripControls(s)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

func stripControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
			continue
		}
		if c >= 32 && c != 127 {
			b.WriteByte(c)
		}
	}
	return b.String()
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 3 {
		return s[:max]
	}
	return s[:max-3] + "..."
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func sortedQueryStats(sr *capture.ScopeReport) []*capture.QueryStat {
	out := make([]*capture.QueryStat, 0, len(sr.Queries))
	for _, qs := range sr.Queries {
		out = append(out, qs)
	}
	// Highest execution count first, then fingerprint for stability.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Executions > out[i].Executions ||
				(out[j].Executions == out[i].Executions && out[j].Fingerprint < out[i].Fingerprint) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
