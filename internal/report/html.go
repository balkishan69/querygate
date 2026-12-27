package report

import (
	"html/template"
	"io"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/diff"
)

var diffHTMLTmpl = template.Must(template.New("diff").Funcs(template.FuncMap{
	"bytes": formatBytes,
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>querygate PR Regression Report</title>
<style>
  :root{--bg:#f6f7f9;--card:#fff;--ink:#111827;--muted:#6b7280;--line:#e5e7eb;--pass:#0f766e;--passbg:#ccfbf1;--fail:#b91c1c;--failbg:#fee2e2;--warn:#b45309;--warnbg:#fef3c7;--code:#f3f4f6}
  *{box-sizing:border-box}
  body{margin:0;padding:32px 20px;background:var(--bg);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  .wrap{max-width:1040px;margin:0 auto}
  .hdr{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:20px;flex-wrap:wrap}
  h1{margin:0;font-size:22px;letter-spacing:-.02em}
  .badge{padding:6px 14px;border-radius:999px;font-weight:700;font-size:12px;letter-spacing:.04em;text-transform:uppercase}
  .badge.pass{background:var(--passbg);color:var(--pass)}
  .badge.fail{background:var(--failbg);color:var(--fail)}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-bottom:20px}
  .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
  .k{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);margin-bottom:6px}
  .v{font-size:20px;font-weight:700}
  .sub{font-size:12px;color:var(--muted);margin-top:2px}
  table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:20px}
  th,td{padding:11px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
  th{background:#f9fafb;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
  tr:last-child td{border-bottom:none}
  .pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;text-transform:uppercase}
  .pill.fail{background:var(--failbg);color:var(--fail)}
  .pill.pass{background:var(--passbg);color:var(--pass)}
  .pill.warn{background:var(--warnbg);color:var(--warn)}
  .pill.info,.pill.new,.pill.removed{background:var(--code);color:var(--muted)}
  .finding{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--fail);border-radius:8px;padding:14px 16px;margin-bottom:10px}
  .finding.warn{border-left-color:var(--warn)}
  .finding.info{border-left-color:var(--muted)}
  code{background:var(--code);padding:2px 6px;border-radius:4px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;word-break:break-word}
  .sql{margin-top:8px;display:block;padding:8px 10px;background:#0f172a;color:#e2e8f0;border-radius:6px;overflow-x:auto}
  .foot{margin-top:24px;font-size:12px;color:var(--muted)}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>querygate — PR Regression Report</h1>
      <div class="sub">Zero-SDK PostgreSQL wire-protocol v3 diff (literals redacted)</div>
    </div>
    {{if .Passed}}<span class="badge pass">PASS</span>{{else}}<span class="badge fail">FAIL · {{.FailureCount}} regression(s)</span>{{end}}
  </div>

  <div class="grid">
    <div class="card"><div class="k">Non-Control Queries</div><div class="v">{{.BaseTotal}} → {{.HeadTotal}}</div><div class="sub">Across all captured scopes</div></div>
    <div class="card"><div class="k">Wire Payload Bytes</div><div class="v">{{bytes .BaseBytes}} → {{bytes .HeadBytes}}</div><div class="sub">DataRow + Copy bytes</div></div>
    <div class="card"><div class="k">Failing Findings</div><div class="v">{{.FailureCount}}</div><div class="sub">Gate threshold violations</div></div>
    <div class="card"><div class="k">Suppressed</div><div class="v">{{.SuppressedCount}}</div><div class="sub">Documented allowlist entries</div></div>
  </div>

  <h2>Scope Comparison</h2>
  <table>
    <thead><tr><th>Scope</th><th>Status</th><th>Queries</th><th>Wire Bytes</th><th>N+1 Loops</th></tr></thead>
    <tbody>
    {{range .Scopes}}
      <tr>
        <td><strong>{{.Name}}</strong></td>
        <td><span class="pill {{.Status}}">{{.Status}}</span></td>
        <td><code>{{.BaseQueries}} → {{.HeadQueries}}</code></td>
        <td><code>{{bytes .BaseBytes}} → {{bytes .HeadBytes}}</code></td>
        <td><code>{{.BaseNPlus1}} → {{.HeadNPlus1}}</code></td>
      </tr>
    {{else}}
      <tr><td colspan="5" class="sub">No scopes captured.</td></tr>
    {{end}}
    </tbody>
  </table>

  <h2>Findings</h2>
  {{range .Findings}}
    <div class="finding {{.Severity}}">
      <div><span class="pill {{.Severity}}">{{if .Suppressed}}suppressed{{else}}{{.Severity}}{{end}}</span> <strong>{{.Rule}}</strong> in <code>{{.Scope}}</code> — {{.Detail}}</div>
      {{if .Template}}<code class="sql">{{.Template}}</code>{{end}}
      {{if .Suppressed}}<div class="sub">Reason: {{.SuppressNote}}</div>{{end}}
    </div>
  {{else}}
    <div class="card">No regressions detected.</div>
  {{end}}

  <div class="foot">Generated offline by querygate. Zero external scripts, fonts, or network calls.</div>
</div>
</body>
</html>
`))

var reportHTMLTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"bytes": formatBytes,
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>querygate Capture Report</title>
<style>
  body{margin:0;padding:32px 20px;background:#f6f7f9;color:#111827;font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
  .wrap{max-width:1040px;margin:0 auto}
  table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e5e7eb;border-radius:10px;overflow:hidden}
  th,td{padding:11px 14px;border-bottom:1px solid #e5e7eb;text-align:left}
  th{background:#f9fafb;font-size:11px;text-transform:uppercase;color:#6b7280}
  code{background:#f3f4f6;padding:2px 6px;border-radius:4px;font-family:ui-monospace,monospace;font-size:12px}
</style>
</head>
<body>
<div class="wrap">
  <h1>querygate — Capture Report</h1>
  <p>Non-control queries: <strong>{{.TotalNonControl}}</strong> · Wire bytes: <strong>{{bytes .TotalBytes}}</strong></p>
  <table>
    <thead><tr><th>Scope</th><th>Queries</th><th>Rows</th><th>Bytes</th><th>N+1</th></tr></thead>
    <tbody>
    {{range .Scopes}}
      <tr><td><strong>{{.Name}}</strong></td><td>{{.NonControlCount}}</td><td>{{.TotalRows}}</td><td>{{bytes .TotalBytes}}</td><td>{{.NPlusOneCount}}</td></tr>
    {{end}}
    </tbody>
  </table>
</div>
</body>
</html>
`))

func renderDiffHTML(w io.Writer, res diff.Result) error {
	return diffHTMLTmpl.Execute(w, res)
}

func renderReportHTML(w io.Writer, rep capture.Report) error {
	return reportHTMLTmpl.Execute(w, rep)
}
