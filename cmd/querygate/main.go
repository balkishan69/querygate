package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/control"
	"github.com/balkishan69/querygate/internal/diff"
	"github.com/balkishan69/querygate/internal/explain"
	"github.com/balkishan69/querygate/internal/pgwire"
	"github.com/balkishan69/querygate/internal/report"
)

// Version is overridden at build time via -ldflags "-X main.Version=...".
var Version = "0.1.0-dev"

const (
	exitPass = 0
	exitFail = 1
	exitErr  = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return exitErr
	}
	switch args[0] {
	case "proxy":
		return runProxy(args[1:], stdout, stderr)
	case "diff":
		return runDiff(args[1:], stdout, stderr)
	case "report":
		return runReport(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		_, _ = fmt.Fprintf(stdout, "querygate %s\n", Version)
		return exitPass
	case "help", "-h", "--help":
		printUsage(stdout)
		return exitPass
	default:
		_, _ = fmt.Fprintf(stderr, "querygate: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return exitErr
	}
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `querygate — Zero-SDK PostgreSQL wire-protocol v3 regression gate for CI

Usage:
  querygate proxy   --upstream host:port [options]
  querygate diff    --base base.json --head head.json [options]
  querygate report  --input report.json [options]
  querygate version

Exit codes:
  0  pass
  1  regression gate failed (diff)
  2  configuration, runtime, or protocol error`)
}

func runProxy(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)

	listen := fs.String("listen", "127.0.0.1:5433", "proxy listen address (loopback default)")
	upstream := fs.String("upstream", "", "upstream PostgreSQL host:port (required)")
	upstreamTLS := fs.Bool("upstream-tls", false, "negotiate TLS with upstream PostgreSQL")
	upstreamCA := fs.String("upstream-ssl-ca", "", "optional PEM CA bundle for upstream TLS")
	upstreamSNI := fs.String("upstream-server-name", "", "optional TLS ServerName override")
	allowRemote := fs.Bool("allow-remote-bind", false, "allow binding proxy/control to non-loopback addresses")
	controlAddr := fs.String("control-addr", "", "optional HTTP control API address (e.g. 127.0.0.1:5434)")
	controlToken := fs.String("control-token", os.Getenv("QUERYGATE_CONTROL_TOKEN"), "bearer token for HTTP control API (env QUERYGATE_CONTROL_TOKEN)")
	outputPath := fs.String("output", "querygate-report.json", "path to write captured report JSON on shutdown")
	defaultScope := fs.String("default-scope", "default", "default scope name when untagged")
	n1Threshold := fs.Int("n-plus-one-threshold", 5, "repeat count per scope triggering N+1 flag")
	explainDSN := fs.String("explain-dsn", os.Getenv("QUERYGATE_EXPLAIN_DSN"), "optional Postgres DSN for read-only EXPLAIN (FORMAT JSON) enrichment")
	explainTimeout := fs.Duration("explain-timeout", 2*time.Second, "per-query timeout for read-only EXPLAIN")
	maxConns := fs.Int("max-conns", 256, "maximum concurrent client connections")
	maxFrame := fs.Int("max-frame-bytes", pgwire.DefaultMaxFrameBytes, "maximum wire frame size in bytes")
	maxScopes := fs.Int("max-scopes", 1024, "maximum distinct scopes captured")
	maxFPs := fs.Int("max-fingerprints", 4096, "maximum distinct query fingerprints captured")
	dialTimeout := fs.Duration("dial-timeout", 5*time.Second, "upstream TCP dial timeout")
	idleTimeout := fs.Duration("idle-timeout", 10*time.Minute, "per-connection idle deadline")
	shutdownTimeout := fs.Duration("shutdown-timeout", 10*time.Second, "graceful connection drain timeout")
	logLevel := fs.String("log-level", "info", "log level: debug, info, warn, error")
	logFormat := fs.String("log-format", "json", "log format: json, text")

	if err := fs.Parse(args); err != nil {
		return exitErr
	}
	if *upstream == "" {
		_, _ = fmt.Fprintln(stderr, "querygate proxy: --upstream is required")
		return exitErr
	}

	logger := newLogger(stderr, *logLevel, *logFormat)
	rec := capture.NewRecorder(capture.Config{
		DefaultScope:      *defaultScope,
		NPlusOneThreshold: *n1Threshold,
		MaxScopes:         *maxScopes,
		MaxFingerprints:   *maxFPs,
	})

	proxy, err := pgwire.NewProxy(pgwire.ProxyConfig{
		ListenAddr:      *listen,
		UpstreamAddr:    *upstream,
		UpstreamTLS:     *upstreamTLS,
		UpstreamCAFile:  *upstreamCA,
		UpstreamSNI:     *upstreamSNI,
		AllowRemoteBind: *allowRemote,
		MaxConns:        *maxConns,
		MaxFrameBytes:   *maxFrame,
		DialTimeout:     *dialTimeout,
		IdleTimeout:     *idleTimeout,
		ShutdownTimeout: *shutdownTimeout,
	}, rec, logger)
	if err != nil {
		logger.Error("invalid proxy configuration", "err", err)
		return exitErr
	}

	var parsedExplainDSN *explain.DSN
	if strings.TrimSpace(*explainDSN) != "" {
		d, err := explain.ParseDSN(*explainDSN)
		if err != nil {
			logger.Error("invalid explain DSN", "err", err)
			return exitErr
		}
		parsedExplainDSN = &d
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *controlAddr != "" {
		ctrl, err := control.NewServer(control.Config{
			Addr:            *controlAddr,
			Token:           *controlToken,
			AllowRemoteBind: *allowRemote,
		}, rec, logger)
		if err != nil {
			logger.Error("invalid control server configuration", "err", err)
			return exitErr
		}
		go func() {
			logger.Info("control API listening", "addr", *controlAddr, "auth_enabled", *controlToken != "")
			if err := ctrl.ListenAndServe(ctx); err != nil {
				logger.Error("control API error", "err", err)
			}
		}()
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Error("failed to bind listen address", "addr", *listen, "err", err)
		return exitErr
	}
	logger.Info("querygate proxy listening", "listen", ln.Addr().String(), "upstream", *upstream, "upstream_tls", *upstreamTLS)
	_, _ = fmt.Fprintf(stdout, "READY %s\n", ln.Addr().String())

	if err := proxy.Serve(ctx, ln); err != nil && !errors.Is(err, context.Canceled) {
		logger.Error("proxy exited with error", "err", err)
		return exitErr
	}

	rep := rec.Snapshot()
	if parsedExplainDSN != nil {
		exCtx, exCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer exCancel()
		if err := explain.EnrichReport(exCtx, *parsedExplainDSN, &rep, *explainTimeout, logger); err != nil {
			logger.Warn("explain enrichment failed; continuing with wire telemetry", "err", err)
		}
	}

	if *outputPath != "" {
		if err := capture.SaveAtomic(*outputPath, rep); err != nil {
			logger.Error("failed to save report", "path", *outputPath, "err", err)
			return exitErr
		}
		logger.Info("saved capture report", "path", *outputPath, "non_control_queries", rep.TotalNonControl, "bytes", rep.TotalBytes)
	}
	return exitPass
}

func runDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	basePath := fs.String("base", "", "baseline report JSON path (required)")
	headPath := fs.String("head", "", "head report JSON path (required)")
	configPath := fs.String("config", "", "optional policy config JSON path")
	format := fs.String("format", "terminal", "output format: terminal, json, markdown, html")
	outputPath := fs.String("output", "", "optional file path to write rendered output")

	if err := fs.Parse(args); err != nil {
		return exitErr
	}
	if *basePath == "" || *headPath == "" {
		_, _ = fmt.Fprintln(stderr, "querygate diff: --base and --head are required")
		return exitErr
	}

	base, err := capture.LoadReport(*basePath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate diff: %v\n", err)
		return exitErr
	}
	head, err := capture.LoadReport(*headPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate diff: %v\n", err)
		return exitErr
	}
	pol, err := diff.LoadPolicy(*configPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate diff: %v\n", err)
		return exitErr
	}

	res := diff.Compare(base, head, pol)
	if err := writeRendered(*outputPath, stdout, func(w io.Writer) error {
		return report.RenderDiff(w, res, *format)
	}); err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate diff: %v\n", err)
		return exitErr
	}
	if !res.Passed {
		return exitFail
	}
	return exitPass
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)

	inputPath := fs.String("input", "", "capture report JSON path (required)")
	format := fs.String("format", "terminal", "output format: terminal, json, markdown, html")
	outputPath := fs.String("output", "", "optional file path to write rendered output")

	if err := fs.Parse(args); err != nil {
		return exitErr
	}
	if *inputPath == "" {
		_, _ = fmt.Fprintln(stderr, "querygate report: --input is required")
		return exitErr
	}
	rep, err := capture.LoadReport(*inputPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate report: %v\n", err)
		return exitErr
	}
	if err := writeRendered(*outputPath, stdout, func(w io.Writer) error {
		return report.RenderReport(w, rep, *format)
	}); err != nil {
		_, _ = fmt.Fprintf(stderr, "querygate report: %v\n", err)
		return exitErr
	}
	return exitPass
}

func writeRendered(path string, stdout io.Writer, render func(io.Writer) error) error {
	if path == "" {
		return render(stdout)
	}
	clean := filepath.Clean(path)
	if err := os.MkdirAll(filepath.Dir(clean), 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(clean), ".querygate-out-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := render(tmp); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func newLogger(w io.Writer, levelStr, format string) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(format, "text") {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}
