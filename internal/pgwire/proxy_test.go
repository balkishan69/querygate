package pgwire

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
)

func TestReadFrameRejectsMalformedAndOversized(t *testing.T) {
	var small [5]byte
	small[0] = 'Q'
	binary.BigEndian.PutUint32(small[1:5], 3) // < 4
	if _, _, err := ReadFrame(bytes.NewReader(small[:]), 1024); !errors.Is(err, ErrFrameTooSmall) {
		t.Fatalf("expected ErrFrameTooSmall, got %v", err)
	}

	var big [5]byte
	big[0] = 'Q'
	binary.BigEndian.PutUint32(big[1:5], 2048) // > 1024
	if _, _, err := ReadFrame(bytes.NewReader(big[:]), 1024); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge, got %v", err)
	}

	if _, _, err := ReadFrame(bytes.NewReader([]byte{'Q', 0, 0}), 1024); err == nil {
		t.Fatalf("expected error on truncated header")
	}
}

func TestProxyRefusesNonLoopbackWithoutFlag(t *testing.T) {
	_, err := NewProxy(ProxyConfig{
		ListenAddr:   "0.0.0.0:5433",
		UpstreamAddr: "127.0.0.1:5432",
	}, capture.NewRecorder(capture.DefaultConfig()), nil)
	if err == nil {
		t.Fatalf("expected error refusing non-loopback bind without AllowRemoteBind")
	}
}

func startFakePG(t *testing.T, handler func(conn net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake pg: %v", err)
	}
	var wg sync.WaitGroup
	var closed atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				if closed.Load() {
					return
				}
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				handler(c)
			}()
		}
	}()
	return ln.Addr().String(), func() {
		closed.Store(true)
		_ = ln.Close()
		wg.Wait()
	}
}

func TestProxySimpleAndExtendedPipelineAndRedactionAndCancel(t *testing.T) {
	var cancelForwarded atomic.Bool
	upstreamAddr, stopUpstream := startFakePG(t, func(c net.Conn) {
		code, payload, _, err := ReadStartupPacket(c, MaxStartupBytes)
		if err != nil {
			return
		}
		if code == CancelRequestCode {
			pid := int32(binary.BigEndian.Uint32(payload[0:4]))
			secret := int32(binary.BigEndian.Uint32(payload[4:8]))
			if pid == 4242 && secret == 9999 {
				cancelForwarded.Store(true)
			}
			return
		}
		// Send AuthenticationOk, BackendKeyData, ReadyForQuery.
		_ = WriteFrame(c, 'R', []byte{0, 0, 0, 0})
		var key [8]byte
		binary.BigEndian.PutUint32(key[0:4], 4242)
		binary.BigEndian.PutUint32(key[4:8], 9999)
		_ = WriteFrame(c, 'K', key[:])
		_ = WriteFrame(c, 'Z', []byte{'I'})

		for {
			mt, body, err := ReadFrame(c, DefaultMaxFrameBytes)
			if err != nil {
				return
			}
			switch mt {
			case 'Q':
				// Expect multi-statement: 2 commands.
				_ = WriteFrame(c, 'D', []byte{0, 1, 0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})
				_ = WriteFrame(c, 'C', append([]byte("SELECT 1"), 0))
				_ = WriteFrame(c, 'C', append([]byte("SELECT 0"), 0))
				_ = WriteFrame(c, 'Z', []byte{'I'})
			case 'P':
				_ = WriteFrame(c, '1', nil) // ParseComplete
			case 'B':
				_ = WriteFrame(c, '2', nil) // BindComplete
			case 'E':
				// Return error on second portal? Just succeed for named stmt, error if portal == "errp".
				portal, _, _ := ReadCString(body, 0)
				if portal == "errp" {
					_ = WriteFrame(c, 'E', []byte("SERROR\x00C42000\x00Mboom\x00\x00"))
				} else {
					_ = WriteFrame(c, 'D', []byte{0, 1, 0, 0, 0, 2, 'o', 'k'})
					_ = WriteFrame(c, 'C', append([]byte("SELECT 1"), 0))
				}
			case 'S':
				_ = WriteFrame(c, 'Z', []byte{'I'})
			case 'X':
				return
			}
		}
	})
	defer stopUpstream()

	rec := capture.NewRecorder(capture.Config{DefaultScope: "default", NPlusOneThreshold: 3})
	proxy, err := NewProxy(ProxyConfig{
		ListenAddr:   "127.0.0.1:0",
		UpstreamAddr: upstreamAddr,
		MaxConns:     16,
	}, rec, nil)
	if err != nil {
		t.Fatalf("NewProxy: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = proxy.Serve(ctx, ln)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	// Probe SSLRequest -> expect 'N'
	var ssl [8]byte
	binary.BigEndian.PutUint32(ssl[0:4], 8)
	binary.BigEndian.PutUint32(ssl[4:8], uint32(SSLRequestCode))
	_, _ = conn.Write(ssl[:])
	var ans [1]byte
	if _, err := io.ReadFull(conn, ans[:]); err != nil || ans[0] != 'N' {
		t.Fatalf("expected SSL decline 'N', got %q err=%v", ans[0], err)
	}

	// Send StartupMessage v3
	var startBody bytes.Buffer
	_ = binary.Write(&startBody, binary.BigEndian, int32(12))
	_ = binary.Write(&startBody, binary.BigEndian, ProtocolVersion3)
	startBody.WriteString("user\x00app\x00\x00")
	sb := startBody.Bytes()
	binary.BigEndian.PutUint32(sb[0:4], uint32(len(sb)))
	_, _ = conn.Write(sb)

	// Drain until ReadyForQuery
	for {
		mt, _, err := ReadFrame(conn, DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("startup read: %v", err)
		}
		if mt == 'Z' {
			break
		}
	}

	// Send Simple Query with 2 statements and a secret literal
	_ = WriteFrame(conn, 'Q', append([]byte("/* qg:scope=GET/orders */ SELECT * FROM secrets WHERE token = 'top-secret-xyz'; SELECT 1"), 0))
	for {
		mt, _, err := ReadFrame(conn, DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("simple query read: %v", err)
		}
		if mt == 'Z' {
			break
		}
	}

	// Send pipelined Extended Query reusing named statement "s1" 3x + 1 error execution
	var p bytes.Buffer
	p.WriteString("s1\x00/* qg:scope=POST/pay */ SELECT * FROM items WHERE order_id = $1\x00")
	_ = binary.Write(&p, binary.BigEndian, int16(0))
	_ = WriteFrame(conn, 'P', p.Bytes())
	for i := 0; i < 3; i++ {
		_ = WriteFrame(conn, 'B', []byte("\x00s1\x00\x00\x00\x00\x00\x00\x00"))
		_ = WriteFrame(conn, 'E', []byte("\x00\x00\x00\x00\x00"))
	}
	_ = WriteFrame(conn, 'B', []byte("errp\x00s1\x00\x00\x00\x00\x00\x00\x00"))
	_ = WriteFrame(conn, 'E', []byte("errp\x00\x00\x00\x00\x00"))
	_ = WriteFrame(conn, 'S', nil)
	for {
		mt, _, err := ReadFrame(conn, DefaultMaxFrameBytes)
		if err != nil {
			t.Fatalf("extended query read: %v", err)
		}
		if mt == 'Z' {
			break
		}
	}

	// Test CancelRequest forwarding for tracked PID/secret
	cc, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial cancel: %v", err)
	}
	var cancelPkt [16]byte
	binary.BigEndian.PutUint32(cancelPkt[0:4], 16)
	binary.BigEndian.PutUint32(cancelPkt[4:8], uint32(CancelRequestCode))
	binary.BigEndian.PutUint32(cancelPkt[8:12], 4242)
	binary.BigEndian.PutUint32(cancelPkt[12:16], 9999)
	_, _ = cc.Write(cancelPkt[:])
	_ = cc.Close()
	time.Sleep(50 * time.Millisecond)
	if !cancelForwarded.Load() {
		t.Fatalf("expected tracked CancelRequest to be forwarded to upstream")
	}

	_ = WriteFrame(conn, 'X', nil)
	cancel()
	<-done

	snap := rec.Snapshot()
	if snap.TotalNonControl != 6 {
		t.Fatalf("expected 6 recorded non-control queries, got %d (scopes=%v)", snap.TotalNonControl, snap.SortedScopeNames())
	}
	// Verify secret literal never leaked anywhere in snapshot
	for _, sr := range snap.Scopes {
		for _, qs := range sr.Queries {
			if strings.Contains(qs.Template, "top-secret-xyz") {
				t.Fatalf("secret leaked in captured template: %s", qs.Template)
			}
		}
	}
	pay := snap.Scopes["POST/pay"]
	if pay == nil || pay.NPlusOneCount != 1 {
		t.Fatalf("expected N+1 detected in POST/pay, got %+v", pay)
	}
	var totalErrs int
	for _, qs := range pay.Queries {
		totalErrs += qs.Errors
	}
	if totalErrs != 1 {
		t.Fatalf("expected 1 error recorded in POST/pay, got %d", totalErrs)
	}
}
