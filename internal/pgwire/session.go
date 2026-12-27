package pgwire

import (
	"encoding/binary"
	"sync"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
	qgsql "github.com/balkishan69/querygate/internal/sql"
)

const (
	maxPreparedStmts = 1024
	maxPortals       = 1024
	maxInFlight      = 4096
)

type inFlight struct {
	norm      qgsql.Normalized
	startTime time.Time
	wireBytes int64
	isCopy    bool
}

// sessionTracker maintains per-connection PostgreSQL v3 protocol state for
// accurate Simple & Extended Query correlation without retaining raw SQL literals.
type sessionTracker struct {
	mu        sync.Mutex
	rec       *capture.Recorder
	ready     bool
	inCopy    bool
	backendID int32
	secretKey int32
	stmts     map[string]qgsql.Normalized
	portals   map[string]string
	queue     []inFlight
	onKey     func(pid, key int32)
}

func newSessionTracker(rec *capture.Recorder, onKey func(pid, key int32)) *sessionTracker {
	return &sessionTracker{
		rec:     rec,
		stmts:   make(map[string]qgsql.Normalized),
		portals: make(map[string]string),
		onKey:   onKey,
	}
}

func (s *sessionTracker) onFrontend(msgType byte, payload []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.ready {
		// Never inspect or store startup/password/SASL/auth frames.
		return
	}

	switch msgType {
	case 'Q': // Simple Query: C-string SQL text (possibly multi-statement).
		query, _, err := ReadCString(payload, 0)
		if err != nil {
			return
		}
		now := time.Now()
		stmts := qgsql.SplitStatements(query)
		if len(stmts) == 0 {
			return
		}
		for _, stmt := range stmts {
			if len(s.queue) >= maxInFlight {
				return
			}
			// Immediately normalize so raw literals are discarded here.
			norm := qgsql.Normalize(stmt)
			s.queue = append(s.queue, inFlight{norm: norm, startTime: now})
		}

	case 'P': // Parse: stmtName (cstr), query (cstr), paramCount (int16), paramOIDs...
		stmtName, next, err := ReadCString(payload, 0)
		if err != nil {
			return
		}
		query, _, err := ReadCString(payload, next)
		if err != nil {
			return
		}
		if len(s.stmts) >= maxPreparedStmts {
			// Evict arbitrary entry only if adding a new name; keep unnamed slot safe.
			if _, exists := s.stmts[stmtName]; !exists {
				for k := range s.stmts {
					if k != "" {
						delete(s.stmts, k)
						break
					}
				}
			}
		}
		s.stmts[stmtName] = qgsql.Normalize(query)

	case 'B': // Bind: portalName (cstr), stmtName (cstr), ...
		portalName, next, err := ReadCString(payload, 0)
		if err != nil {
			return
		}
		stmtName, _, err := ReadCString(payload, next)
		if err != nil {
			return
		}
		if len(s.portals) >= maxPortals {
			if _, exists := s.portals[portalName]; !exists {
				for k := range s.portals {
					if k != "" {
						delete(s.portals, k)
						break
					}
				}
			}
		}
		s.portals[portalName] = stmtName

	case 'E': // Execute: portalName (cstr), maxRows (int32)
		portalName, _, err := ReadCString(payload, 0)
		if err != nil {
			return
		}
		stmtName, ok := s.portals[portalName]
		if !ok {
			// Unnamed portal may fall back to unnamed statement.
			stmtName = portalName
		}
		norm, ok := s.stmts[stmtName]
		if !ok {
			norm = qgsql.Normalized{Template: "<unknown-prepared>", Fingerprint: "unknown-prepared", Kind: "UNKNOWN"}
		}
		if len(s.queue) < maxInFlight {
			s.queue = append(s.queue, inFlight{norm: norm, startTime: time.Now()})
		}

	case 'C': // Close: kind ('S' or 'P'), name (cstr)
		if len(payload) < 2 {
			return
		}
		kind := payload[0]
		name, _, err := ReadCString(payload, 1)
		if err != nil {
			return
		}
		if kind == 'S' {
			delete(s.stmts, name)
		} else if kind == 'P' {
			delete(s.portals, name)
		}

	case 'd': // CopyData from frontend
		if s.inCopy && len(s.queue) > 0 {
			s.queue[0].wireBytes += int64(len(payload) + 5)
		}

	case 'p': // PasswordMessage / SASLResponse — explicitly ignored & never stored.
		return
	}
}

func (s *sessionTracker) onBackend(msgType byte, payload []byte) {
	s.mu.Lock()
	var ev *capture.QueryEvent

	switch msgType {
	case 'K': // BackendKeyData: pid (int32), secretKey (int32)
		if len(payload) == 8 {
			pid := int32(binary.BigEndian.Uint32(payload[0:4]))
			key := int32(binary.BigEndian.Uint32(payload[4:8]))
			s.backendID = pid
			s.secretKey = key
			cb := s.onKey
			s.mu.Unlock()
			if cb != nil {
				cb(pid, key)
			}
			return
		}

	case 'Z': // ReadyForQuery
		s.ready = true
		s.inCopy = false
		if len(s.queue) > 0 {
			// Clear any unmatched leftovers defensively to prevent drift.
			s.queue = s.queue[:0]
		}

	case 'G', 'H', 'W': // CopyInResponse / CopyOutResponse / CopyBothResponse
		s.inCopy = true
		if len(s.queue) > 0 {
			s.queue[0].isCopy = true
		}

	case 'd': // CopyData from backend
		if len(s.queue) > 0 {
			s.queue[0].wireBytes += int64(len(payload) + 5)
		}

	case 'D': // DataRow
		if len(s.queue) > 0 {
			s.queue[0].wireBytes += int64(len(payload) + 5)
		}

	case 'C': // CommandComplete
		s.inCopy = false
		tag, _, _ := ReadCString(payload, 0)
		rows := ParseCommandCompleteRows(tag)
		if len(s.queue) > 0 {
			cur := s.queue[0]
			s.queue = s.queue[1:]
			ev = &capture.QueryEvent{
				Scope:       cur.norm.ScopeTag,
				Template:    cur.norm.Template,
				Fingerprint: cur.norm.Fingerprint,
				Kind:        cur.norm.Kind,
				IsControl:   cur.norm.IsControl,
				Rows:        rows,
				WireBytes:   cur.wireBytes,
				Duration:    time.Since(cur.startTime),
			}
		}

	case 's': // PortalSuspended (partial fetch complete for this Execute)
		if len(s.queue) > 0 {
			cur := s.queue[0]
			s.queue = s.queue[1:]
			ev = &capture.QueryEvent{
				Scope:       cur.norm.ScopeTag,
				Template:    cur.norm.Template,
				Fingerprint: cur.norm.Fingerprint,
				Kind:        cur.norm.Kind,
				IsControl:   cur.norm.IsControl,
				WireBytes:   cur.wireBytes,
				Duration:    time.Since(cur.startTime),
			}
		}

	case 'I': // EmptyQueryResponse
		if len(s.queue) > 0 {
			s.queue = s.queue[1:]
		}

	case 'E': // ErrorResponse
		s.inCopy = false
		if s.ready && len(s.queue) > 0 {
			cur := s.queue[0]
			s.queue = s.queue[1:]
			ev = &capture.QueryEvent{
				Scope:       cur.norm.ScopeTag,
				Template:    cur.norm.Template,
				Fingerprint: cur.norm.Fingerprint,
				Kind:        cur.norm.Kind,
				IsControl:   cur.norm.IsControl,
				WireBytes:   cur.wireBytes,
				Duration:    time.Since(cur.startTime),
				Errored:     true,
			}
		}
	}

	s.mu.Unlock()

	if ev != nil && s.rec != nil {
		s.rec.Record(*ev)
	}
}
