package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	qgsql "github.com/balkishan69/querygate/internal/sql"
)

const ReportVersion = 1

// Config controls bounded capture limits and N+1 detection defaults.
type Config struct {
	DefaultScope       string
	NPlusOneThreshold  int
	MaxScopes          int
	MaxFingerprints    int
}

func DefaultConfig() Config {
	return Config{
		DefaultScope:      "default",
		NPlusOneThreshold: 5,
		MaxScopes:         1024,
		MaxFingerprints:   4096,
	}
}

// QueryEvent is a single completed (or failed) query observation.
type QueryEvent struct {
	Scope       string
	Template    string
	Fingerprint string
	Kind        string
	IsControl   bool
	Rows        int64
	WireBytes   int64
	Duration    time.Duration
	Errored     bool
}

// ExplainSummary stores safe plan metadata extracted from EXPLAIN (FORMAT JSON).
type ExplainSummary struct {
	TotalCost      float64            `json:"total_cost"`
	PlanRows       float64            `json:"plan_rows"`
	PlanWidth      int                `json:"plan_width"`
	EstimatedBytes float64            `json:"estimated_bytes"`
	SeqScans       []string           `json:"seq_scans,omitempty"`
	SeqScanRows    map[string]float64 `json:"seq_scan_rows,omitempty"`
	IndexesUsed    []string           `json:"indexes_used,omitempty"`
	NodeTypes      []string           `json:"node_types,omitempty"`
	Error          string             `json:"error,omitempty"`
}

// QueryStat aggregates executions for one normalized fingerprint within a scope.
type QueryStat struct {
	Fingerprint  string          `json:"fingerprint"`
	Template     string          `json:"template"`
	Kind         string          `json:"kind"`
	IsControl    bool            `json:"is_control,omitempty"`
	Executions   int             `json:"executions"`
	TotalRows    int64           `json:"total_rows"`
	TotalBytes   int64           `json:"total_bytes"`
	TotalMicros  int64           `json:"total_micros"`
	Errors       int             `json:"errors,omitempty"`
	NPlusOne     bool            `json:"n_plus_one,omitempty"`
	Explain      *ExplainSummary `json:"explain,omitempty"`
}

// ScopeReport summarizes all observed queries in one logical scope (e.g. HTTP route or test).
type ScopeReport struct {
	Name            string                `json:"name"`
	TotalQueries    int                   `json:"total_queries"`
	NonControlCount int                   `json:"non_control_queries"`
	TotalRows       int64                 `json:"total_rows"`
	TotalBytes      int64                 `json:"total_bytes"`
	TotalMicros     int64                 `json:"total_micros"`
	NPlusOneCount   int                   `json:"n_plus_one_count"`
	Queries         map[string]*QueryStat `json:"queries"`
}

// Report is the immutable JSON artifact persisted by querygate.
type Report struct {
	Version             int                     `json:"version"`
	GeneratedAt         time.Time               `json:"generated_at"`
	NPlusOneThreshold   int                     `json:"n_plus_one_threshold"`
	TotalQueries        int                     `json:"total_queries"`
	TotalNonControl     int                     `json:"total_non_control_queries"`
	TotalBytes          int64                   `json:"total_bytes"`
	DroppedScopes       int                     `json:"dropped_scopes,omitempty"`
	DroppedFingerprints int                     `json:"dropped_fingerprints,omitempty"`
	Scopes              map[string]*ScopeReport `json:"scopes"`
}

// Recorder safely accumulates bounded query stats across concurrent connections.
type Recorder struct {
	mu                  sync.Mutex
	cfg                 Config
	activeScope         string
	scopes              map[string]*ScopeReport
	uniqueFingerprints  int
	droppedScopes       int
	droppedFingerprints int
	explains            map[string]ExplainSummary
}

// NewRecorder creates a bounded recorder with safe defaults applied.
func NewRecorder(cfg Config) *Recorder {
	def := DefaultConfig()
	if cfg.DefaultScope == "" {
		cfg.DefaultScope = def.DefaultScope
	} else if s := qgsql.SanitizeScope(cfg.DefaultScope); s != "" {
		cfg.DefaultScope = s
	} else {
		cfg.DefaultScope = def.DefaultScope
	}
	if cfg.NPlusOneThreshold < 2 {
		cfg.NPlusOneThreshold = def.NPlusOneThreshold
	}
	if cfg.MaxScopes <= 0 {
		cfg.MaxScopes = def.MaxScopes
	}
	if cfg.MaxFingerprints <= 0 {
		cfg.MaxFingerprints = def.MaxFingerprints
	}
	return &Recorder{
		cfg:         cfg,
		activeScope: cfg.DefaultScope,
		scopes:      make(map[string]*ScopeReport),
		explains:    make(map[string]ExplainSummary),
	}
}

// BeginScope sets the active global attribution scope.
func (r *Recorder) BeginScope(name string) error {
	clean := qgsql.SanitizeScope(name)
	if clean == "" {
		return errors.New("scope name must contain at least one valid character")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeScope = clean
	if _, ok := r.scopes[clean]; !ok {
		if len(r.scopes) >= r.cfg.MaxScopes {
			r.droppedScopes++
			return nil
		}
		r.scopes[clean] = &ScopeReport{
			Name:    clean,
			Queries: make(map[string]*QueryStat),
		}
	}
	return nil
}

// EndScope reverts the active scope back to DefaultScope.
func (r *Recorder) EndScope() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeScope = r.cfg.DefaultScope
}

// ActiveScope returns the currently active scope name.
func (r *Recorder) ActiveScope() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeScope
}

// Reset clears all captured metrics and restores the default scope.
func (r *Recorder) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.activeScope = r.cfg.DefaultScope
	r.scopes = make(map[string]*ScopeReport)
	r.uniqueFingerprints = 0
	r.droppedScopes = 0
	r.droppedFingerprints = 0
	r.explains = make(map[string]ExplainSummary)
}

// Record stores one already-normalized query observation.
func (r *Recorder) Record(ev QueryEvent) {
	if ev.Fingerprint == "" {
		return
	}
	scopeName := qgsql.SanitizeScope(ev.Scope)
	r.mu.Lock()
	defer r.mu.Unlock()
	if scopeName == "" {
		scopeName = r.activeScope
	}
	sr, ok := r.scopes[scopeName]
	if !ok {
		if len(r.scopes) >= r.cfg.MaxScopes {
			r.droppedScopes++
			return
		}
		sr = &ScopeReport{
			Name:    scopeName,
			Queries: make(map[string]*QueryStat),
		}
		r.scopes[scopeName] = sr
	}

	qs, exists := sr.Queries[ev.Fingerprint]
	if !exists {
		if r.uniqueFingerprints >= r.cfg.MaxFingerprints {
			r.droppedFingerprints++
			return
		}
		r.uniqueFingerprints++
		qs = &QueryStat{
			Fingerprint: ev.Fingerprint,
			Template:    ev.Template,
			Kind:        ev.Kind,
			IsControl:   ev.IsControl,
		}
		if ex, hasEx := r.explains[ev.Fingerprint]; hasEx {
			cp := cloneExplain(ex)
			qs.Explain = &cp
		}
		sr.Queries[ev.Fingerprint] = qs
	}

	qs.Executions++
	qs.TotalRows += ev.Rows
	qs.TotalBytes += ev.WireBytes
	qs.TotalMicros += ev.Duration.Microseconds()
	if ev.Errored {
		qs.Errors++
	}
	if !ev.IsControl && !qs.NPlusOne && qs.Executions >= r.cfg.NPlusOneThreshold {
		qs.NPlusOne = true
		sr.NPlusOneCount++
	}

	sr.TotalQueries++
	if !ev.IsControl {
		sr.NonControlCount++
	}
	sr.TotalRows += ev.Rows
	sr.TotalBytes += ev.WireBytes
	sr.TotalMicros += ev.Duration.Microseconds()
}

// AttachExplain attaches an ExplainSummary to all occurrences of fingerprint.
func (r *Recorder) AttachExplain(fingerprint string, summary ExplainSummary) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.explains[fingerprint] = cloneExplain(summary)
	for _, sr := range r.scopes {
		if qs, ok := sr.Queries[fingerprint]; ok {
			cp := cloneExplain(summary)
			qs.Explain = &cp
		}
	}
}

// Snapshot returns a deep copy of the current capture state.
func (r *Recorder) Snapshot() Report {
	r.mu.Lock()
	defer r.mu.Unlock()

	rep := Report{
		Version:             ReportVersion,
		GeneratedAt:         time.Now().UTC(),
		NPlusOneThreshold:   r.cfg.NPlusOneThreshold,
		DroppedScopes:       r.droppedScopes,
		DroppedFingerprints: r.droppedFingerprints,
		Scopes:              make(map[string]*ScopeReport, len(r.scopes)),
	}
	for name, sr := range r.scopes {
		cp := &ScopeReport{
			Name:            sr.Name,
			TotalQueries:    sr.TotalQueries,
			NonControlCount: sr.NonControlCount,
			TotalRows:       sr.TotalRows,
			TotalBytes:      sr.TotalBytes,
			TotalMicros:     sr.TotalMicros,
			NPlusOneCount:   sr.NPlusOneCount,
			Queries:         make(map[string]*QueryStat, len(sr.Queries)),
		}
		for fp, qs := range sr.Queries {
			qcp := *qs
			if qs.Explain != nil {
				ex := cloneExplain(*qs.Explain)
				qcp.Explain = &ex
			}
			cp.Queries[fp] = &qcp
		}
		rep.Scopes[name] = cp
		rep.TotalQueries += sr.TotalQueries
		rep.TotalNonControl += sr.NonControlCount
		rep.TotalBytes += sr.TotalBytes
	}
	return rep
}

// UniqueNonControlTemplates returns deterministic unique non-control query templates.
func (r Report) UniqueNonControlTemplates() map[string]string {
	out := make(map[string]string)
	for _, sr := range r.Scopes {
		for fp, qs := range sr.Queries {
			if qs.IsControl || qs.Template == "" {
				continue
			}
			if _, ok := out[fp]; !ok {
				out[fp] = qs.Template
			}
		}
	}
	return out
}

// SortedScopeNames returns scope names in stable lexicographical order.
func (r Report) SortedScopeNames() []string {
	names := make([]string, 0, len(r.Scopes))
	for n := range r.Scopes {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// SaveAtomic writes rep as formatted JSON using temp file + fsync + rename.
func SaveAtomic(path string, rep Report) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create report dir: %w", err)
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal report: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".querygate-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp report: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp report: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp report: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("fsync temp report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp report: %w", err)
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return fmt.Errorf("rename report: %w", err)
	}
	cleanup = false
	return nil
}

// LoadReport reads and validates a persisted Report JSON file.
func LoadReport(path string) (Report, error) {
	const maxReportBytes = 64 << 20 // 64 MiB defensive read cap
	clean := filepath.Clean(path)
	info, err := os.Stat(clean)
	if err != nil {
		return Report{}, fmt.Errorf("stat report %s: %w", clean, err)
	}
	if info.Size() > maxReportBytes {
		return Report{}, fmt.Errorf("report %s exceeds max size %d bytes", clean, maxReportBytes)
	}
	data, err := os.ReadFile(clean)
	if err != nil {
		return Report{}, fmt.Errorf("read report %s: %w", clean, err)
	}
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return Report{}, fmt.Errorf("parse report %s: %w", clean, err)
	}
	if rep.Version != ReportVersion {
		return Report{}, fmt.Errorf("unsupported report version %d in %s", rep.Version, clean)
	}
	if rep.Scopes == nil {
		rep.Scopes = make(map[string]*ScopeReport)
	}
	return rep, nil
}

func cloneExplain(e ExplainSummary) ExplainSummary {
	cp := e
	if e.SeqScans != nil {
		cp.SeqScans = append([]string(nil), e.SeqScans...)
	}
	if e.SeqScanRows != nil {
		cp.SeqScanRows = make(map[string]float64, len(e.SeqScanRows))
		for k, v := range e.SeqScanRows {
			cp.SeqScanRows[k] = v
		}
	}
	if e.IndexesUsed != nil {
		cp.IndexesUsed = append([]string(nil), e.IndexesUsed...)
	}
	if e.NodeTypes != nil {
		cp.NodeTypes = append([]string(nil), e.NodeTypes...)
	}
	return cp
}
