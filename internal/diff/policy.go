package diff

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Policy controls CI regression thresholds and documented suppressions.
type Policy struct {
	MaxQueryIncreaseRatio float64        `json:"max_query_increase_ratio"`
	MinQueryDelta         int            `json:"min_query_delta"`
	MaxBytesIncreaseRatio float64        `json:"max_bytes_increase_ratio"`
	MinBytesDelta         int64          `json:"min_bytes_delta"`
	NPlusOneThreshold     int            `json:"n_plus_one_threshold"`
	FailOnNPlusOne        bool           `json:"fail_on_n_plus_one"`
	FailOnNewSeqScan      bool           `json:"fail_on_new_seq_scan"`
	MinSeqScanRows        float64        `json:"min_seq_scan_rows"`
	MaxQueriesPerScope    map[string]int `json:"max_queries_per_scope,omitempty"`
	Suppressions          []Suppression  `json:"suppressions,omitempty"`
}

// Suppression explicitly allows a known finding only with a non-empty reason.
type Suppression struct {
	Scope       string `json:"scope"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Rule        string `json:"rule"`
	Reason      string `json:"reason"`
}

// DefaultPolicy returns conservative, production-sensible CI gate defaults.
func DefaultPolicy() Policy {
	return Policy{
		MaxQueryIncreaseRatio: 1.5,
		MinQueryDelta:         3,
		MaxBytesIncreaseRatio: 2.0,
		MinBytesDelta:         65536,
		NPlusOneThreshold:     5,
		FailOnNPlusOne:        true,
		FailOnNewSeqScan:      true,
		MinSeqScanRows:        500,
	}
}

// LoadPolicy loads and strictly validates a JSON policy file (fail-closed).
func LoadPolicy(path string) (Policy, error) {
	if path == "" {
		return DefaultPolicy(), nil
	}
	const maxPolicyBytes = 1 << 20 // 1 MiB
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return Policy{}, fmt.Errorf("stat policy %s: %w", clean, err)
	}
	if info.Size() > maxPolicyBytes {
		return Policy{}, fmt.Errorf("policy %s exceeds max size %d bytes", clean, maxPolicyBytes)
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return Policy{}, fmt.Errorf("read policy %s: %w", clean, err)
	}
	p := DefaultPolicy()
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("parse policy %s: %w", clean, err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, fmt.Errorf("invalid policy %s: %w", clean, err)
	}
	return p, nil
}

// Validate enforces fail-closed invariants on Policy values.
func (p Policy) Validate() error {
	if p.MaxQueryIncreaseRatio < 1.0 {
		return errors.New("max_query_increase_ratio must be >= 1.0")
	}
	if p.MinQueryDelta < 0 {
		return errors.New("min_query_delta must be >= 0")
	}
	if p.MaxBytesIncreaseRatio < 1.0 {
		return errors.New("max_bytes_increase_ratio must be >= 1.0")
	}
	if p.MinBytesDelta < 0 {
		return errors.New("min_bytes_delta must be >= 0")
	}
	if p.NPlusOneThreshold < 2 {
		return errors.New("n_plus_one_threshold must be >= 2")
	}
	if p.MinSeqScanRows < 0 {
		return errors.New("min_seq_scan_rows must be >= 0")
	}
	for scope, budget := range p.MaxQueriesPerScope {
		if strings.TrimSpace(scope) == "" || budget < 0 {
			return fmt.Errorf("invalid max_queries_per_scope entry %q=%d", scope, budget)
		}
	}
	for i, s := range p.Suppressions {
		if strings.TrimSpace(s.Scope) == "" {
			return fmt.Errorf("suppressions[%d] missing scope", i)
		}
		if strings.TrimSpace(s.Rule) == "" {
			return fmt.Errorf("suppressions[%d] missing rule", i)
		}
		if strings.TrimSpace(s.Reason) == "" {
			return fmt.Errorf("suppressions[%d] requires a non-empty reason", i)
		}
		switch s.Rule {
		case "n_plus_one", "query_count_increase", "query_budget_exceeded", "bytes_increase", "new_seq_scan", "*":
		default:
			return fmt.Errorf("suppressions[%d] has unknown rule %q", i, s.Rule)
		}
	}
	return nil
}

func (p Policy) findSuppression(scope, rule, fingerprint string) (Suppression, bool) {
	for _, s := range p.Suppressions {
		if s.Scope != "*" && s.Scope != scope {
			continue
		}
		if s.Rule != "*" && s.Rule != rule {
			continue
		}
		if s.Fingerprint != "" && !strings.HasPrefix(fingerprint, s.Fingerprint) {
			continue
		}
		return s, true
	}
	return Suppression{}, false
}
