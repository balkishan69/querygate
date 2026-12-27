package pgwire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
)

const (
	// ProtocolVersion3 is PostgreSQL wire protocol v3.0.
	ProtocolVersion3 int32 = 196608
	// SSLRequestCode asks the server whether TLS is supported.
	SSLRequestCode int32 = 80877103
	// CancelRequestCode asks the server to cancel an active backend query.
	CancelRequestCode int32 = 80877102
	// GSSENCRequestCode asks the server whether GSSAPI encryption is supported.
	GSSENCRequestCode int32 = 80877104

	// DefaultMaxFrameBytes bounds any single PostgreSQL wire frame (64 MiB).
	DefaultMaxFrameBytes = 64 << 20
	// MaxStartupBytes bounds startup / cancel / SSL packets (16 KiB).
	MaxStartupBytes = 16 << 10
)

var (
	ErrFrameTooSmall = errors.New("pgwire: frame length smaller than header")
	ErrFrameTooLarge = errors.New("pgwire: frame exceeds max allowed size")
)

// ReadStartupPacket reads an untyped PostgreSQL startup/control packet:
// [int32 length (includes self)] [int32 code] [payload...].
// Returns code, payload after code, full raw bytes (for transparent forwarding), and err.
func ReadStartupPacket(r io.Reader, maxBytes int) (int32, []byte, []byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxStartupBytes
	}
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, nil, err
	}
	length := int(binary.BigEndian.Uint32(hdr[0:4]))
	code := int32(binary.BigEndian.Uint32(hdr[4:8]))
	if length < 8 {
		return 0, nil, nil, fmt.Errorf("%w: startup length %d", ErrFrameTooSmall, length)
	}
	if length > maxBytes {
		return 0, nil, nil, fmt.Errorf("%w: startup length %d > %d", ErrFrameTooLarge, length, maxBytes)
	}
	raw := make([]byte, length)
	copy(raw[0:8], hdr[:])
	if length > 8 {
		if _, err := io.ReadFull(r, raw[8:]); err != nil {
			return 0, nil, nil, err
		}
	}
	return code, raw[8:], raw, nil
}

// ReadFrame reads a typed PostgreSQL v3 message:
// [byte msgType] [int32 length (includes self, excludes msgType)] [payload...].
func ReadFrame(r io.Reader, maxBytes int) (byte, []byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFrameBytes
	}
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	msgType := hdr[0]
	length := int(binary.BigEndian.Uint32(hdr[1:5]))
	if length < 4 {
		return 0, nil, fmt.Errorf("%w: msg %q length %d", ErrFrameTooSmall, msgType, length)
	}
	if length > maxBytes {
		return 0, nil, fmt.Errorf("%w: msg %q length %d > %d", ErrFrameTooLarge, msgType, length, maxBytes)
	}
	payloadLen := length - 4
	var payload []byte
	if payloadLen > 0 {
		payload = make([]byte, payloadLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return 0, nil, err
		}
	}
	return msgType, payload, nil
}

// WriteFrame writes a typed PostgreSQL v3 message cleanly to w.
func WriteFrame(w io.Writer, msgType byte, payload []byte) error {
	var hdr [5]byte
	hdr[0] = msgType
	binary.BigEndian.PutUint32(hdr[1:5], uint32(len(payload)+4))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadCString extracts a NUL-terminated string starting at offset and returns
// the string and the next offset after the NUL byte.
func ReadCString(buf []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(buf) {
		return "", 0, io.ErrUnexpectedEOF
	}
	for i := offset; i < len(buf); i++ {
		if buf[i] == 0 {
			return string(buf[offset:i]), i + 1, nil
		}
	}
	return "", 0, io.ErrUnexpectedEOF
}

// ParseCommandCompleteRows extracts the affected/returned row count from a
// PostgreSQL CommandComplete tag (e.g. "SELECT 42", "INSERT 0 5", "UPDATE 3").
func ParseCommandCompleteRows(tag string) int64 {
	fields := strings.Fields(tag)
	if len(fields) < 2 {
		return 0
	}
	last := fields[len(fields)-1]
	n, err := strconv.ParseInt(last, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// IsLoopbackAddr returns true only when addr explicitly binds to a loopback host
// (127.0.0.0/8, ::1, or localhost).
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
