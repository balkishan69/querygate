package pgwire

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
)

// ProxyConfig configures the streaming PostgreSQL wire-protocol proxy.
type ProxyConfig struct {
	ListenAddr      string
	UpstreamAddr    string
	UpstreamTLS     bool
	UpstreamCAFile  string
	UpstreamSNI     string
	AllowRemoteBind bool
	MaxConns        int
	MaxFrameBytes   int
	DialTimeout     time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
}

type cancelKey struct {
	pid    int32
	secret int32
}

// Proxy transparently forwards PostgreSQL wire protocol v3 traffic while
// capturing redacted query telemetry in a bounded capture.Recorder.
type Proxy struct {
	cfg      ProxyConfig
	rec      *capture.Recorder
	logger   *slog.Logger
	tlsCfg   *tls.Config
	connSem  chan struct{}
	wg       sync.WaitGroup
	mu       sync.Mutex
	active   map[net.Conn]struct{}
	cancels  map[cancelKey]struct{}
	closed   atomic.Bool
	listener net.Listener
}

// NewProxy validates config and initializes a streaming proxy.
func NewProxy(cfg ProxyConfig, rec *capture.Recorder, logger *slog.Logger) (*Proxy, error) {
	if cfg.UpstreamAddr == "" {
		return nil, errors.New("upstream address is required")
	}
	if cfg.ListenAddr != "" && !cfg.AllowRemoteBind && !IsLoopbackAddr(cfg.ListenAddr) {
		return nil, fmt.Errorf("refusing to bind non-loopback address %q without --allow-remote-bind", cfg.ListenAddr)
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = 256
	}
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = 10 * time.Minute
	}
	if cfg.ShutdownTimeout <= 0 {
		cfg.ShutdownTimeout = 10 * time.Second
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	var tlsCfg *tls.Config
	if cfg.UpstreamTLS {
		host, _, err := net.SplitHostPort(cfg.UpstreamAddr)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream address %q: %w", cfg.UpstreamAddr, err)
		}
		serverName := cfg.UpstreamSNI
		if serverName == "" {
			serverName = host
		}
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: serverName,
		}
		if cfg.UpstreamCAFile != "" {
			pemBytes, err := os.ReadFile(cfg.UpstreamCAFile)
			if err != nil {
				return nil, fmt.Errorf("read upstream CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, errors.New("upstream CA file contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
	}

	return &Proxy{
		cfg:     cfg,
		rec:     rec,
		logger:  logger,
		tlsCfg:  tlsCfg,
		connSem: make(chan struct{}, cfg.MaxConns),
		active:  make(map[net.Conn]struct{}),
		cancels: make(map[cancelKey]struct{}),
	}, nil
}

// Serve accepts connections on ln until ctx is canceled or Close is called.
func (p *Proxy) Serve(ctx context.Context, ln net.Listener) error {
	if !p.cfg.AllowRemoteBind && !IsLoopbackAddr(ln.Addr().String()) {
		return fmt.Errorf("refusing to serve on non-loopback listener %s without --allow-remote-bind", ln.Addr())
	}
	p.mu.Lock()
	p.listener = ln
	p.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = p.Close()
	}()

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			if p.closed.Load() || errors.Is(err, net.ErrClosed) {
				p.waitWithTimeout()
				return nil
			}
			p.logger.Warn("accept failed", "err", err)
			continue
		}

		select {
		case p.connSem <- struct{}{}:
			p.trackConn(clientConn)
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				defer func() { <-p.connSem }()
				defer p.untrackConn(clientConn)
				defer func() { _ = clientConn.Close() }()
				p.handleConn(ctx, clientConn)
			}()
		default:
			p.logger.Warn("max connections reached; rejecting client", "max_conns", p.cfg.MaxConns)
			_ = clientConn.Close()
		}
	}
}

// Close stops accepting new connections and closes tracked active sockets.
func (p *Proxy) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	p.mu.Lock()
	ln := p.listener
	conns := make([]net.Conn, 0, len(p.active))
	for c := range p.active {
		conns = append(conns, c)
	}
	p.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (p *Proxy) waitWithTimeout() {
	done := make(chan struct{})
	go func() {
		p.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(p.cfg.ShutdownTimeout):
		p.logger.Warn("shutdown drain timeout exceeded", "timeout", p.cfg.ShutdownTimeout)
	}
}

func (p *Proxy) trackConn(c net.Conn) {
	p.mu.Lock()
	p.active[c] = struct{}{}
	p.mu.Unlock()
}

func (p *Proxy) untrackConn(c net.Conn) {
	p.mu.Lock()
	delete(p.active, c)
	p.mu.Unlock()
}

func (p *Proxy) registerCancel(pid, secret int32) {
	p.mu.Lock()
	p.cancels[cancelKey{pid: pid, secret: secret}] = struct{}{}
	p.mu.Unlock()
}

func (p *Proxy) unregisterCancel(pid, secret int32) {
	if pid == 0 && secret == 0 {
		return
	}
	p.mu.Lock()
	delete(p.cancels, cancelKey{pid: pid, secret: secret})
	p.mu.Unlock()
}

func (p *Proxy) isKnownCancel(pid, secret int32) bool {
	p.mu.Lock()
	_, ok := p.cancels[cancelKey{pid: pid, secret: secret}]
	p.mu.Unlock()
	return ok
}

func (p *Proxy) handleConn(ctx context.Context, clientConn net.Conn) {
	_ = clientConn.SetDeadline(time.Now().Add(p.cfg.IdleTimeout))
	clientReader := bufio.NewReaderSize(clientConn, 16<<10)

	// Handle zero or more pre-startup SSLRequest / GSSENCRequest probes, or a CancelRequest.
	var startupRaw []byte
	for {
		code, payload, raw, err := ReadStartupPacket(clientReader, MaxStartupBytes)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				p.logger.Debug("startup read failed", "err", err)
			}
			return
		}
		switch code {
		case SSLRequestCode, GSSENCRequestCode:
			// Decline encryption upgrade on client leg (loopback-default proxy).
			if _, err := clientConn.Write([]byte{'N'}); err != nil {
				return
			}
			continue
		case CancelRequestCode:
			p.handleCancelRequest(ctx, payload, raw)
			return
		case ProtocolVersion3:
			startupRaw = raw
		default:
			p.logger.Warn("unsupported startup protocol code", "code", code)
			return
		}
		break
	}

	upstreamConn, err := p.dialUpstream(ctx)
	if err != nil {
		p.logger.Warn("upstream dial failed", "upstream", p.cfg.UpstreamAddr, "err", err)
		writeErrorResponse(clientConn, "08006", "querygate: unable to connect to upstream database")
		return
	}
	p.trackConn(upstreamConn)
	defer p.untrackConn(upstreamConn)
	defer func() { _ = upstreamConn.Close() }()

	if _, err := upstreamConn.Write(startupRaw); err != nil {
		return
	}

	var myPID, mySecret int32
	tracker := newSessionTracker(p.rec, func(pid, key int32) {
		myPID = pid
		mySecret = key
		p.registerCancel(pid, key)
	})
	defer func() {
		p.unregisterCancel(myPID, mySecret)
	}()

	errCh := make(chan error, 2)
	// Client -> Upstream
	go func() {
		errCh <- p.pumpClient(clientConn, clientReader, upstreamConn, tracker)
	}()
	// Upstream -> Client
	go func() {
		errCh <- p.pumpUpstream(upstreamConn, clientConn, tracker)
	}()

	<-errCh
	// Closing both legs terminates the sibling goroutine cleanly.
	_ = clientConn.Close()
	_ = upstreamConn.Close()
	<-errCh
}

func (p *Proxy) dialUpstream(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: p.cfg.DialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", p.cfg.UpstreamAddr)
	if err != nil {
		return nil, err
	}
	if !p.cfg.UpstreamTLS {
		return conn, nil
	}
	// Negotiate PostgreSQL SSLRequest before starting TLS handshake.
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], uint32(SSLRequestCode))
	_ = conn.SetDeadline(time.Now().Add(p.cfg.DialTimeout))
	if _, err := conn.Write(req[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp[0] != 'S' {
		_ = conn.Close()
		return nil, errors.New("upstream database refused TLS (SSLRequest)")
	}
	tlsConn := tls.Client(conn, p.tlsCfg.Clone())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("upstream TLS handshake failed: %w", err)
	}
	_ = tlsConn.SetDeadline(time.Time{})
	return tlsConn, nil
}

func (p *Proxy) handleCancelRequest(ctx context.Context, payload []byte, raw []byte) {
	if len(payload) != 8 {
		return
	}
	pid := int32(binary.BigEndian.Uint32(payload[0:4]))
	secret := int32(binary.BigEndian.Uint32(payload[4:8]))
	if !p.isKnownCancel(pid, secret) {
		p.logger.Warn("ignoring CancelRequest for unknown session", "pid", pid)
		return
	}
	upstream, err := p.dialUpstream(ctx)
	if err != nil {
		return
	}
	defer func() { _ = upstream.Close() }()
	_ = upstream.SetDeadline(time.Now().Add(p.cfg.DialTimeout))
	_, _ = upstream.Write(raw)
}

func (p *Proxy) pumpClient(clientConn net.Conn, r *bufio.Reader, upstream net.Conn, tracker *sessionTracker) error {
	for {
		_ = clientConn.SetReadDeadline(time.Now().Add(p.cfg.IdleTimeout))
		msgType, payload, err := ReadFrame(r, p.cfg.MaxFrameBytes)
		if err != nil {
			return err
		}
		tracker.onFrontend(msgType, payload)
		_ = upstream.SetWriteDeadline(time.Now().Add(p.cfg.IdleTimeout))
		if err := WriteFrame(upstream, msgType, payload); err != nil {
			return err
		}
		if msgType == 'X' { // Terminate
			return io.EOF
		}
	}
}

func (p *Proxy) pumpUpstream(upstream net.Conn, client net.Conn, tracker *sessionTracker) error {
	r := bufio.NewReaderSize(upstream, 64<<10)
	for {
		_ = upstream.SetReadDeadline(time.Now().Add(p.cfg.IdleTimeout))
		msgType, payload, err := ReadFrame(r, p.cfg.MaxFrameBytes)
		if err != nil {
			return err
		}
		tracker.onBackend(msgType, payload)
		_ = client.SetWriteDeadline(time.Now().Add(p.cfg.IdleTimeout))
		if err := WriteFrame(client, msgType, payload); err != nil {
			return err
		}
	}
}

func writeErrorResponse(w io.Writer, sqlstate, msg string) {
	var body []byte
	body = append(body, 'S')
	body = append(body, "ERROR"...)
	body = append(body, 0)
	body = append(body, 'C')
	body = append(body, sqlstate...)
	body = append(body, 0)
	body = append(body, 'M')
	body = append(body, msg...)
	body = append(body, 0)
	body = append(body, 0)
	_ = WriteFrame(w, 'E', body)
}
