package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/balkishan69/querygate/internal/capture"
)

const (
	SeverityFail = "fail"
	SeverityWarn = "warn"
	SeverityInfo = "info"
)

// Finding describes a single detected regression (or suppressed finding).
type Finding struct {
	Rule          string `json:"rule"`
	Severity      string `json:"severity"`
	Scope         string `json:"scope"`
	Fingerprint   string `json:"fingerprint,omitempty"`
	Template      string `json:"template,omitempty"`
	Detail        string `json:"detail"`
	Suppressed    bool   `json:"suppressed,omitempty"`
	SuppressNote  string `json:"suppress_reason,omitempty"`
}

// ScopeDiff summarizes base vs head metrics for a single logical scope.
type ScopeDiff struct {
	Name        string `json:"name"`
	BaseQueries int    `json:"base_queries"`
	HeadQueries int    `json:"head_queries"`
	BaseBytes   int64  `json:"base_bytes"`
	HeadBytes   int64  `json:"head_bytes"`
	BaseRows    int64  `json:"base_rows"`
	HeadRows    int64  `json:"head_rows"`
	BaseNPlus1  int    `json:"base_n_plus_one"`
	HeadNPlus1  int    `json:"head_n_plus_one"`
	Status      string `json:"status"` // pass, fail, new, removed
}

// Result is the complete deterministic output of comparing base vs head reports.
type Result struct {
	Passed          bool        `json:"passed"`
	BaseTotal       int         `json:"base_total_queries"`
	HeadTotal       int         `json:"head_total_queries"`
	BaseBytes       int64       `json:"base_total_bytes"`
	HeadBytes       int64       `json:"head_total_bytes"`
	FailureCount    int         `json:"failure_count"`
	SuppressedCount int         `json:"suppressed_count"`
	Scopes          []ScopeDiff `json:"scopes"`
	Findings        []Finding   `json:"findings"`
}

// Compare diffs head against base according to policy and returns deterministic results.
func Compare(base, head capture.Report, policy Policy) Result {
	scopeSet := make(map[string]struct{}, len(base.Scopes)+len(head.Scopes))
	for k := range base.Scopes {
		scopeSet[k] = struct{}{}
	}
	for k := range head.Scopes {
		scopeSet[k] = struct{}{}
	}
	scopeNames := make([]string, 0, len(scopeSet))
	for k := range scopeSet {
		scopeNames = append(scopeNames, k)
	}
	sort.Strings(scopeNames)

	res := Result{
		Passed:    true,
		BaseTotal: base.TotalNonControl,
		HeadTotal: head.TotalNonControl,
		BaseBytes: base.TotalBytes,
		HeadBytes: head.TotalBytes,
		Scopes:    make([]ScopeDiff, 0, len(scopeNames)),
		Findings:  make([]Finding, 0),
	}

	addFinding := func(f Finding) {
		if sup, ok := policy.findSuppression(f.Scope, f.Rule, f.Fingerprint); ok {
			f.Suppressed = true
			f.Severity = SeverityInfo
			f.SuppressNote = sup.Reason
			res.SuppressedCount++
		} else if f.Severity == SeverityFail {
			res.FailureCount++
			res.Passed = false
		}
		res.Findings = append(res.Findings, f)
	}

	for _, name := range scopeNames {
		bs := base.Scopes[name]
		hs := head.Scopes[name]
		sd := ScopeDiff{Name: name, Status: "pass"}
		if bs != nil {
			sd.BaseQueries = bs.NonControlCount
			sd.BaseBytes = bs.TotalBytes
			sd.BaseRows = bs.TotalRows
			sd.BaseNPlus1 = bs.NPlusOneCount
		}
		if hs != nil {
			sd.HeadQueries = hs.NonControlCount
			sd.HeadBytes = hs.TotalBytes
			sd.HeadRows = hs.TotalRows
			sd.HeadNPlus1 = hs.NPlusOneCount
		}
		if bs == nil {
			sd.Status = "new"
		} else if hs == nil {
			sd.Status = "removed"
		}

		failBefore := res.FailureCount

		// 1. Per-scope absolute query budget.
		if budget, ok := policy.MaxQueriesPerScope[name]; ok && hs != nil && hs.NonControlCount > budget {
			addFinding(Finding{
				Rule:     "query_budget_exceeded",
				Severity: SeverityFail,
				Scope:    name,
				Detail:   fmt.Sprintf("queries %d exceeded budget %d", hs.NonControlCount, budget),
			})
		}

		// 2. Relative query-count regression (only when base existed).
		if bs != nil && hs != nil && bs.NonControlCount > 0 {
			delta := hs.NonControlCount - bs.NonControlCount
			ratio := float64(hs.NonControlCount) / float64(bs.NonControlCount)
			if delta >= policy.MinQueryDelta && ratio >= policy.MaxQueryIncreaseRatio {
				addFinding(Finding{
					Rule:     "query_count_increase",
					Severity: SeverityFail,
					Scope:    name,
					Detail:   fmt.Sprintf("queries %d → %d (+%d, %.2fx)", bs.NonControlCount, hs.NonControlCount, delta, ratio),
				})
			}
		}

		// 3. Relative payload byte regression.
		if bs != nil && hs != nil && bs.TotalBytes > 0 {
			byteDelta := hs.TotalBytes - bs.TotalBytes
			byteRatio := float64(hs.TotalBytes) / float64(bs.TotalBytes)
			if byteDelta >= policy.MinBytesDelta && byteRatio >= policy.MaxBytesIncreaseRatio {
				addFinding(Finding{
					Rule:     "bytes_increase",
					Severity: SeverityFail,
					Scope:    name,
					Detail:   fmt.Sprintf("wire bytes %s → %s (%.2fx)", formatBytes(bs.TotalBytes), formatBytes(hs.TotalBytes), byteRatio),
				})
			}
		}

		// 4. Per-query N+1 and EXPLAIN Seq Scan regressions in head.
		if hs != nil {
			fps := make([]string, 0, len(hs.Queries))
			for fp := range hs.Queries {
				fps = append(fps, fp)
			}
			sort.Strings(fps)

			for _, fp := range fps {
				hq := hs.Queries[fp]
				if hq.IsControl {
					continue
				}
				var bq *capture.QueryStat
				if bs != nil {
					bq = bs.Queries[fp]
				}

				// N+1 detection (triggers if newly N+1 or significantly worse).
				isNPlusOne := hq.NPlusOne || hq.Executions >= policy.NPlusOneThreshold
				wasNPlusOne := bq != nil && (bq.NPlusOne || bq.Executions >= policy.NPlusOneThreshold)
				if isNPlusOne && (!wasNPlusOne || hq.Executions > bq.Executions) {
					baseExec := 0
					if bq != nil {
						baseExec = bq.Executions
					}
					sev := SeverityWarn
					if policy.FailOnNPlusOne {
						sev = SeverityFail
					}
					addFinding(Finding{
						Rule:        "n_plus_one",
						Severity:    sev,
						Scope:       name,
						Fingerprint: fp,
						Template:    hq.Template,
						Detail:      fmt.Sprintf("executed %dx (base %dx, threshold %d)", hq.Executions, baseExec, policy.NPlusOneThreshold),
					})
				}

				// New Seq Scan detection from EXPLAIN (FORMAT JSON).
				// Prefer pg_class.reltuples (SeqScanRows) over post-filter Plan Rows so
				// filtered unindexed scans on large tables are never missed.
				if hq.Explain != nil && len(hq.Explain.SeqScans) > 0 {
					baseSeq := make(map[string]struct{})
					if bq != nil && bq.Explain != nil {
						for _, t := range bq.Explain.SeqScans {
							baseSeq[t] = struct{}{}
						}
					}
					var newTables []string
					maxRows := hq.Explain.PlanRows
					for _, t := range hq.Explain.SeqScans {
						if _, existed := baseSeq[t]; existed {
							continue
						}
						tableRows := hq.Explain.PlanRows
						if rt, ok := hq.Explain.SeqScanRows[t]; ok && rt > tableRows {
							tableRows = rt
						}
						if tableRows >= policy.MinSeqScanRows {
							newTables = append(newTables, t)
							if tableRows > maxRows {
								maxRows = tableRows
							}
						}
					}
					if len(newTables) > 0 {
						sev := SeverityWarn
						if policy.FailOnNewSeqScan {
							sev = SeverityFail
						}
						addFinding(Finding{
							Rule:        "new_seq_scan",
							Severity:    sev,
							Scope:       name,
							Fingerprint: fp,
							Template:    hq.Template,
							Detail:      fmt.Sprintf("new Seq Scan on %s (est. %.0f rows scanned, plan cost %.1f)", strings.Join(newTables, ", "), maxRows, hq.Explain.TotalCost),
						})
					}
				}
			}
		}

		if res.FailureCount > failBefore {
			sd.Status = "fail"
		}
		res.Scopes = append(res.Scopes, sd)
	}

	sort.SliceStable(res.Findings, func(i, j int) bool {
		if res.Findings[i].Scope != res.Findings[j].Scope {
			return res.Findings[i].Scope < res.Findings[j].Scope
		}
		if res.Findings[i].Rule != res.Findings[j].Rule {
			return res.Findings[i].Rule < res.Findings[j].Rule
		}
		return res.Findings[i].Fingerprint < res.Findings[j].Fingerprint
	})

	return res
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
