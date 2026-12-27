package control

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/pgwire"
)

const maxControlBodyBytes = 16 << 10 // 16 KiB

// Config configures the optional HTTP control API used by test runners.
type Config struct {
	Addr            string
	Token           string
	AllowRemoteBind bool
}

// Server exposes loopback-default scope control and snapshot endpoints.
type Server struct {
	cfg    Config
	rec    *capture.Recorder
	logger *slog.Logger
	http   *http.Server
}

// NewServer validates security invariants and constructs the HTTP control server.
func NewServer(cfg Config, rec *capture.Recorder, logger *slog.Logger) (*Server, error) {
	if cfg.Addr == "" {
		return nil, errors.New("control addr is required")
	}
	isLoop := pgwire.IsLoopbackAddr(cfg.Addr)
	if !isLoop && !cfg.AllowRemoteBind {
		return nil, fmt.Errorf("refusing non-loopback control bind %q without --allow-remote-bind", cfg.Addr)
	}
	if !isLoop && strings.TrimSpace(cfg.Token) == "" {
		return nil, errors.New("non-loopback control API requires --control-token")
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	s := &Server{cfg: cfg, rec: rec, logger: logger}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /v1/scope/begin", s.withAuth(s.handleScopeBegin))
	mux.HandleFunc("POST /v1/scope/end", s.withAuth(s.handleScopeEnd))
	mux.HandleFunc("POST /v1/reset", s.withAuth(s.handleReset))
	mux.HandleFunc("GET /v1/report", s.withAuth(s.handleReport))

	s.http = &http.Server{
		Addr:              cfg.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	return s, nil
}

// Handler returns the underlying HTTP handler (useful for httptest).
func (s *Server) Handler() http.Handler {
	return s.http.Handler
}

// ListenAndServe serves until ctx is canceled, then shuts down gracefully.
func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = s.http.Shutdown(shutdownCtx)
	}()
	err = s.http.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Token != "" {
			auth := r.Header.Get("Authorization")
			const prefix = "Bearer "
			if !strings.HasPrefix(auth, prefix) {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bearer token"})
				return
			}
			got := []byte(strings.TrimPrefix(auth, prefix))
			want := []byte(s.cfg.Token)
			if subtle.ConstantTimeCompare(got, want) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid bearer token"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleScopeBegin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	var req struct {
		Scope string `json:"scope"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "body too large"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	if err := s.rec.BeginScope(req.Scope); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"scope": s.rec.ActiveScope()})
}

func (s *Server) handleScopeEnd(w http.ResponseWriter, _ *http.Request) {
	s.rec.EndScope()
	writeJSON(w, http.StatusOK, map[string]string{"scope": s.rec.ActiveScope()})
}

func (s *Server) handleReset(w http.ResponseWriter, _ *http.Request) {
	s.rec.Reset()
	writeJSON(w, http.StatusOK, map[string]string{"status": "reset"})
}

func (s *Server) handleReport(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.rec.Snapshot())
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
