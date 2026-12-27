package explain

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/balkishan69/querygate/internal/capture"
	"github.com/balkishan69/querygate/internal/pgwire"
	qgsql "github.com/balkishan69/querygate/internal/sql"
)

// DSN holds parsed PostgreSQL connection parameters for safe read-only EXPLAIN.
type DSN struct {
	Host     string
	Port     string
	User     string
	Password string
	Database string
	SSLMode  string // disable, require
}

// ParseDSN parses a postgres:// or postgresql:// connection URI strictly.
func ParseDSN(raw string) (DSN, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return DSN{}, fmt.Errorf("invalid explain DSN: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return DSN{}, fmt.Errorf("unsupported DSN scheme %q (expected postgres or postgresql)", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return DSN{}, errors.New("DSN missing hostname")
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	db := strings.TrimPrefix(u.Path, "/")
	if db == "" {
		db = "postgres"
	}
	user := ""
	pass := ""
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if user == "" {
		return DSN{}, errors.New("DSN missing username")
	}
	sslMode := strings.ToLower(u.Query().Get("sslmode"))
	if sslMode == "" {
		if pgwire.IsLoopbackAddr(net.JoinHostPort(host, port)) {
			sslMode = "disable"
		} else {
			sslMode = "require"
		}
	}
	if sslMode != "disable" && sslMode != "require" {
		return DSN{}, fmt.Errorf("unsupported sslmode %q (supported: disable, require)", sslMode)
	}
	return DSN{
		Host:     host,
		Port:     port,
		User:     user,
		Password: pass,
		Database: db,
		SSLMode:  sslMode,
	}, nil
}

// EnrichReport runs safe read-only EXPLAIN (FORMAT JSON) using generic plans for
// every unique explainable non-control query template in rep.
// It uses only Go stdlib TCP/TLS + PostgreSQL wire protocol v3 (zero external driver).
// Always runs inside BEGIN READ ONLY with statement_timeout and lock_timeout, and always ROLLBACK.
func EnrichReport(ctx context.Context, dsn DSN, rep *capture.Report, timeout time.Duration, logger *slog.Logger) error {
	if rep == nil {
		return errors.New("nil report")
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	templates := rep.UniqueNonControlTemplates()
	if len(templates) == 0 {
		return nil
	}

	conn, err := dialAndAuth(ctx, dsn, timeout)
	if err != nil {
		return fmt.Errorf("explain connect: %w", err)
	}
	defer func() {
		_ = pgwire.WriteFrame(conn, 'X', nil)
		_ = conn.Close()
	}()

	timeoutMS := int(timeout.Milliseconds())
	if timeoutMS < 100 {
		timeoutMS = 100
	}
	setup := fmt.Sprintf("BEGIN READ ONLY; SET LOCAL statement_timeout = '%dms'; SET LOCAL lock_timeout = '500ms'; SET LOCAL plan_cache_mode = force_generic_plan;", timeoutMS)
	if _, err := simpleQuery(conn, setup, timeout); err != nil {
		return fmt.Errorf("explain read-only setup: %w", err)
	}
	defer func() {
		_, _ = simpleQuery(conn, "ROLLBACK;", timeout)
	}()

	// Fetch estimated table row counts once inside the read-only transaction so
	// filtered Seq Scans (where Plan Rows is post-filter selectivity) still flag
	// large unindexed scans accurately.
	relRows := fetchTableRowEstimates(conn, timeout)

	// Re-use a single connection with savepoints so one unexplainable query
	// never aborts the read-only transaction for subsequent queries.
	results := make(map[string]capture.ExplainSummary, len(templates))
	for fp, tmpl := range templates {
		if ctx.Err() != nil {
			break
		}
		if !qgsql.IsExplainable(tmpl) {
			continue
		}
		summary, err := explainOne(conn, tmpl, timeout)
		if err != nil {
			logger.Debug("explain skipped for fingerprint", "fingerprint", fp, "err", err)
			results[fp] = capture.ExplainSummary{Error: sanitizeExplainErr(err)}
			continue
		}
		if len(summary.SeqScans) > 0 && len(relRows) > 0 {
			summary.SeqScanRows = make(map[string]float64, len(summary.SeqScans))
			for _, tbl := range summary.SeqScans {
				if est, ok := relRows[tbl]; ok {
					summary.SeqScanRows[tbl] = est
				}
			}
		}
		results[fp] = summary
	}

	for _, sr := range rep.Scopes {
		for fp, qs := range sr.Queries {
			if ex, ok := results[fp]; ok {
				cp := ex
				qs.Explain = &cp
			}
		}
	}
	return nil
}

func explainOne(conn net.Conn, tmpl string, timeout time.Duration) (capture.ExplainSummary, error) {
	// Convert '?' placeholders into $1, $2, ... and replace IN (?) carefully.
	// Using PREPARE + EXPLAIN (FORMAT JSON) EXECUTE with NULL args and
	// force_generic_plan yields a safe generic plan without guessing column types.
	// For queries with zero placeholders we run direct EXPLAIN (FORMAT JSON).
	if !strings.Contains(tmpl, "?") {
		rows, err := simpleQuery(conn, "SAVEPOINT qg_sp;", timeout)
		if err != nil {
			return capture.ExplainSummary{}, err
		}
		_ = rows
		dataRows, qErr := simpleQuery(conn, "EXPLAIN (FORMAT JSON) "+tmpl, timeout)
		if qErr != nil {
			_, _ = simpleQuery(conn, "ROLLBACK TO SAVEPOINT qg_sp; RELEASE SAVEPOINT qg_sp;", timeout)
			return capture.ExplainSummary{}, qErr
		}
		_, _ = simpleQuery(conn, "RELEASE SAVEPOINT qg_sp;", timeout)
		if len(dataRows) == 0 {
			return capture.ExplainSummary{}, errors.New("empty EXPLAIN output")
		}
		return ParsePlanJSON([]byte(dataRows[0]))
	}

	// Parameterized template: build $1, $2, ...
	var sqlBody strings.Builder
	paramCount := 0
	for i := 0; i < len(tmpl); i++ {
		if tmpl[i] == '?' {
			paramCount++
			fmt.Fprintf(&sqlBody, "$%d", paramCount)
			continue
		}
		sqlBody.WriteByte(tmpl[i])
	}

	_, err := simpleQuery(conn, "SAVEPOINT qg_sp;", timeout)
	if err != nil {
		return capture.ExplainSummary{}, err
	}
	defer func() {
		_, _ = simpleQuery(conn, "DEALLOCATE qg_ex;", timeout)
	}()

	// Parse/Describe via Extended Query protocol so Postgres infers parameter types natively!
	stmtName := "qg_ex"
	var p bytes.Buffer
	p.WriteString(stmtName)
	p.WriteByte(0)
	p.WriteString(sqlBody.String())
	p.WriteByte(0)
	_ = binary.Write(&p, binary.BigEndian, int16(0)) // Let PG infer all param types.

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := pgwire.WriteFrame(conn, 'P', p.Bytes()); err != nil {
		return capture.ExplainSummary{}, err
	}
	if err := pgwire.WriteFrame(conn, 'S', nil); err != nil {
		return capture.ExplainSummary{}, err
	}
	if err := drainUntilReady(conn, timeout); err != nil {
		_, _ = simpleQuery(conn, "ROLLBACK TO SAVEPOINT qg_sp; RELEASE SAVEPOINT qg_sp;", timeout)
		return capture.ExplainSummary{}, err
	}

	// Execute generic EXPLAIN with NULL arguments (safe with force_generic_plan).
	args := make([]string, paramCount)
	for i := range args {
		args[i] = "NULL"
	}
	execSQL := fmt.Sprintf("EXPLAIN (FORMAT JSON) EXECUTE %s(%s)", stmtName, strings.Join(args, ", "))
	dataRows, qErr := simpleQuery(conn, execSQL, timeout)
	if qErr != nil {
		_, _ = simpleQuery(conn, "ROLLBACK TO SAVEPOINT qg_sp; RELEASE SAVEPOINT qg_sp;", timeout)
		return capture.ExplainSummary{}, qErr
	}
	_, _ = simpleQuery(conn, "RELEASE SAVEPOINT qg_sp;", timeout)
	if len(dataRows) == 0 {
		return capture.ExplainSummary{}, errors.New("empty EXPLAIN output")
	}
	return ParsePlanJSON([]byte(dataRows[0]))
}

func dialAndAuth(ctx context.Context, dsn DSN, timeout time.Duration) (net.Conn, error) {
	addr := net.JoinHostPort(dsn.Host, dsn.Port)
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	if dsn.SSLMode == "require" {
		var sslReq [8]byte
		binary.BigEndian.PutUint32(sslReq[0:4], 8)
		binary.BigEndian.PutUint32(sslReq[4:8], uint32(pgwire.SSLRequestCode))
		_ = conn.SetDeadline(time.Now().Add(timeout))
		if _, err := conn.Write(sslReq[:]); err != nil {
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
			return nil, errors.New("server refused SSLRequest for sslmode=require")
		}
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: dsn.Host,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	// Send StartupMessage v3
	var start bytes.Buffer
	_ = binary.Write(&start, binary.BigEndian, int32(0))
	_ = binary.Write(&start, binary.BigEndian, pgwire.ProtocolVersion3)
	start.WriteString("user\x00" + dsn.User + "\x00")
	start.WriteString("database\x00" + dsn.Database + "\x00")
	start.WriteString("application_name\x00querygate-explain\x00\x00")
	raw := start.Bytes()
	binary.BigEndian.PutUint32(raw[0:4], uint32(len(raw)))

	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		_ = conn.Close()
		return nil, err
	}

	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		switch mt {
		case 'R':
			if len(payload) < 4 {
				_ = conn.Close()
				return nil, errors.New("malformed Authentication frame")
			}
			authType := binary.BigEndian.Uint32(payload[0:4])
			switch authType {
			case 0: // AuthenticationOk
			case 3: // CleartextPassword
				if err := pgwire.WriteFrame(conn, 'p', append([]byte(dsn.Password), 0)); err != nil {
					_ = conn.Close()
					return nil, err
				}
			case 5: // MD5Password
				if len(payload) < 8 {
					_ = conn.Close()
					return nil, errors.New("malformed MD5 salt")
				}
				salt := payload[4:8]
				h1 := md5.Sum([]byte(dsn.Password + dsn.User))
				h1Hex := hex.EncodeToString(h1[:])
				h2 := md5.Sum(append([]byte(h1Hex), salt...))
				pw := "md5" + hex.EncodeToString(h2[:])
				if err := pgwire.WriteFrame(conn, 'p', append([]byte(pw), 0)); err != nil {
					_ = conn.Close()
					return nil, err
				}
			case 10: // AuthenticationSASL
				if !strings.Contains(string(payload[4:]), "SCRAM-SHA-256") {
					_ = conn.Close()
					return nil, errors.New("server did not offer SCRAM-SHA-256")
				}
				if err := authSCRAMSHA256(conn, dsn.User, dsn.Password); err != nil {
					_ = conn.Close()
					return nil, err
				}
			default:
				_ = conn.Close()
				return nil, fmt.Errorf("unsupported auth type %d", authType)
			}
		case 'Z':
			return conn, nil
		case 'E':
			_ = conn.Close()
			return nil, errors.New(extractPGErrorMessage(payload))
		}
	}
}

func fetchTableRowEstimates(conn net.Conn, timeout time.Duration) map[string]float64 {
	const q = "SELECT c.relname, GREATEST(c.reltuples, 0)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind IN ('r','m','p') AND n.nspname = current_schema()"
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := pgwire.WriteFrame(conn, 'Q', append([]byte(q), 0)); err != nil {
		return nil
	}
	out := make(map[string]float64)
	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			return out
		}
		switch mt {
		case 'D':
			if len(payload) < 2 {
				continue
			}
			colCount := int(binary.BigEndian.Uint16(payload[0:2]))
			if colCount < 2 {
				continue
			}
			off := 2
			nameLen := int(int32(binary.BigEndian.Uint32(payload[off : off+4])))
			off += 4
			if nameLen < 0 || off+nameLen+4 > len(payload) {
				continue
			}
			name := string(payload[off : off+nameLen])
			off += nameLen
			rowsLen := int(int32(binary.BigEndian.Uint32(payload[off : off+4])))
			off += 4
			if rowsLen < 0 || off+rowsLen > len(payload) {
				continue
			}
			if v, err := strconv.ParseFloat(string(payload[off:off+rowsLen]), 64); err == nil {
				out[name] = v
			}
		case 'Z':
			return out
		}
	}
}

func simpleQuery(conn net.Conn, sql string, timeout time.Duration) ([]string, error) {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := pgwire.WriteFrame(conn, 'Q', append([]byte(sql), 0)); err != nil {
		return nil, err
	}
	var rows []string
	var firstErr error
	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			return nil, err
		}
		switch mt {
		case 'D':
			if len(payload) >= 6 {
				colCount := int(binary.BigEndian.Uint16(payload[0:2]))
				if colCount >= 1 {
					colLen := int(int32(binary.BigEndian.Uint32(payload[2:6])))
					if colLen >= 0 && 6+colLen <= len(payload) {
						rows = append(rows, string(payload[6:6+colLen]))
					}
				}
			}
		case 'E':
			if firstErr == nil {
				firstErr = errors.New(extractPGErrorMessage(payload))
			}
		case 'Z':
			return rows, firstErr
		}
	}
}

func drainUntilReady(conn net.Conn, timeout time.Duration) error {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var firstErr error
	for {
		mt, payload, err := pgwire.ReadFrame(conn, pgwire.DefaultMaxFrameBytes)
		if err != nil {
			return err
		}
		if mt == 'E' && firstErr == nil {
			firstErr = errors.New(extractPGErrorMessage(payload))
		}
		if mt == 'Z' {
			return firstErr
		}
	}
}

func extractPGErrorMessage(payload []byte) string {
	i := 0
	for i < len(payload) {
		fieldType := payload[i]
		if fieldType == 0 {
			break
		}
		val, next, err := pgwire.ReadCString(payload, i+1)
		if err != nil {
			break
		}
		if fieldType == 'M' {
			return val
		}
		i = next
	}
	return "postgres error"
}

func sanitizeExplainErr(err error) string {
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160]
	}
	// Strip control chars defensively.
	var b strings.Builder
	for i := 0; i < len(msg); i++ {
		if msg[i] >= 32 && msg[i] != 127 {
			b.WriteByte(msg[i])
		}
	}
	return b.String()
}

// FormatRows formats plan rows compactly for reports.
func FormatRows(r float64) string {
	if r >= 1000 {
		return strconv.FormatInt(int64(r+0.5), 10)
	}
	return strconv.FormatFloat(r, 'f', 0, 64)
}
