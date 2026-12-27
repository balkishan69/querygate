package explain

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/balkishan69/querygate/internal/capture"
	qgsql "github.com/balkishan69/querygate/internal/sql"
)

type explainRoot struct {
	Plan explainNode `json:"Plan"`
}

type explainNode struct {
	NodeType     string        `json:"Node Type"`
	RelationName string        `json:"Relation Name"`
	IndexName    string        `json:"Index Name"`
	TotalCost    float64       `json:"Total Cost"`
	PlanRows     float64       `json:"Plan Rows"`
	PlanWidth    int           `json:"Plan Width"`
	Plans        []explainNode `json:"Plans"`
}

// ParsePlanJSON extracts safe, structured plan metrics from PostgreSQL EXPLAIN (FORMAT JSON).
func ParsePlanJSON(data []byte) (capture.ExplainSummary, error) {
	var roots []explainRoot
	if err := json.Unmarshal(data, &roots); err != nil {
		return capture.ExplainSummary{}, fmt.Errorf("parse EXPLAIN JSON: %w", err)
	}
	if len(roots) == 0 {
		return capture.ExplainSummary{}, fmt.Errorf("EXPLAIN JSON returned no plan nodes")
	}

	seqSet := make(map[string]struct{})
	idxSet := make(map[string]struct{})
	nodeSet := make(map[string]struct{})
	var summary capture.ExplainSummary

	var walk func(n explainNode)
	walk = func(n explainNode) {
		if n.NodeType != "" {
			nodeSet[n.NodeType] = struct{}{}
		}
		if n.NodeType == "Seq Scan" {
			tbl := n.RelationName
			if tbl == "" {
				tbl = "<unknown>"
			}
			seqSet[tbl] = struct{}{}
		}
		if n.IndexName != "" {
			idxSet[n.IndexName] = struct{}{}
		}
		if n.TotalCost > summary.TotalCost {
			summary.TotalCost = n.TotalCost
		}
		if n.PlanRows > summary.PlanRows {
			summary.PlanRows = n.PlanRows
		}
		if n.PlanWidth > summary.PlanWidth {
			summary.PlanWidth = n.PlanWidth
		}
		estBytes := n.PlanRows * float64(n.PlanWidth)
		if estBytes > summary.EstimatedBytes {
			summary.EstimatedBytes = estBytes
		}
		for _, child := range n.Plans {
			walk(child)
		}
	}
	walk(roots[0].Plan)

	summary.SeqScans = sortedKeys(seqSet)
	summary.IndexesUsed = sortedKeys(idxSet)
	summary.NodeTypes = sortedKeys(nodeSet)
	return summary, nil
}

// BuildSafeExplainSQL converts a redacted template (with '?' placeholders) into a
// PostgreSQL generic EXPLAIN query using numbered parameters ($1, $2, ...) if it
// is strictly a single read-only query.
func BuildSafeExplainSQL(template string) (string, bool) {
	if !qgsql.IsExplainable(template) {
		return "", false
	}
	// Replace '?' placeholders with PostgreSQL positional params $1, $2, ...
	var b strings.Builder
	b.Grow(len(template) + 32)
	b.WriteString("EXPLAIN (FORMAT JSON) ")
	paramIdx := 0
	for i := 0; i < len(template); i++ {
		if template[i] == '?' {
			paramIdx++
			fmt.Fprintf(&b, "$%d", paramIdx)
			continue
		}
		b.WriteByte(template[i])
	}
	return b.String(), true
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
