package explain

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/balkishan69/querygate/internal/pgwire"
)

// authSCRAMSHA256 performs a pure-stdlib SCRAM-SHA-256 client exchange over
// PostgreSQL wire protocol v3 (AuthenticationSASL type 10).
func authSCRAMSHA256(conn net.Conn, user, password string) error {
	var rawNonce [18]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		return fmt.Errorf("scram nonce: %w", err)
	}
	clientNonce := base64.StdEncoding.EncodeToString(rawNonce[:])
	// Escape '=' and ',' per RFC 5802 §5.1 (saslname).
	escapedUser := strings.ReplaceAll(strings.ReplaceAll(user, "=", "=3D"), ",", "=2C")
	clientFirstBare := "n=" + escapedUser + ",r=" + clientNonce
	clientFirst := "n,," + clientFirstBare

	const mech = "SCRAM-SHA-256"
	var initPayload []byte
	initPayload = append(initPayload, mech...)
	initPayload = append(initPayload, 0)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(clientFirst)))
	initPayload = append(initPayload, lenBuf[:]...)
	initPayload = append(initPayload, clientFirst...)

	if err := pgwire.WriteFrame(conn, 'p', initPayload); err != nil {
		return err
	}

	// Expect AuthenticationSASLContinue (11).
	mt, payload, err := pgwire.ReadFrame(conn, pgwire.MaxStartupBytes)
	if err != nil {
		return err
	}
	if mt == 'E' {
		return errors.New(extractPGErrorMessage(payload))
	}
	if mt != 'R' || len(payload) < 4 || binary.BigEndian.Uint32(payload[0:4]) != 11 {
		return fmt.Errorf("expected SASLContinue, got msg=%q", mt)
	}
	serverFirst := string(payload[4:])
	attrs := parseSCRAMAttrs(serverFirst)
	serverNonce := attrs["r"]
	saltB64 := attrs["s"]
	iterStr := attrs["i"]
	if !strings.HasPrefix(serverNonce, clientNonce) || saltB64 == "" || iterStr == "" {
		return errors.New("invalid SCRAM server-first message")
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return errors.New("invalid SCRAM salt")
	}
	iters, err := strconv.Atoi(iterStr)
	if err != nil || iters < 4096 || iters > 1_000_000 {
		return fmt.Errorf("invalid SCRAM iteration count %q", iterStr)
	}

	saltedPassword, err := pbkdf2.Key(sha256.New, password, salt, iters, sha256.Size)
	if err != nil {
		return fmt.Errorf("scram pbkdf2: %w", err)
	}
	clientKey := hmacSHA256(saltedPassword, []byte("Client Key"))
	storedKey := sha256.Sum256(clientKey)
	serverKey := hmacSHA256(saltedPassword, []byte("Server Key"))

	clientFinalWithoutProof := "c=biws,r=" + serverNonce
	authMessage := clientFirstBare + "," + serverFirst + "," + clientFinalWithoutProof
	clientSig := hmacSHA256(storedKey[:], []byte(authMessage))
	clientProof := make([]byte, len(clientKey))
	for i := range clientKey {
		clientProof[i] = clientKey[i] ^ clientSig[i]
	}
	expectedServerSig := hmacSHA256(serverKey, []byte(authMessage))
	clientFinal := clientFinalWithoutProof + ",p=" + base64.StdEncoding.EncodeToString(clientProof)

	if err := pgwire.WriteFrame(conn, 'p', []byte(clientFinal)); err != nil {
		return err
	}

	// Expect AuthenticationSASLFinal (12).
	mt, payload, err = pgwire.ReadFrame(conn, pgwire.MaxStartupBytes)
	if err != nil {
		return err
	}
	if mt == 'E' {
		return errors.New(extractPGErrorMessage(payload))
	}
	if mt != 'R' || len(payload) < 4 || binary.BigEndian.Uint32(payload[0:4]) != 12 {
		return fmt.Errorf("expected SASLFinal, got msg=%q", mt)
	}
	finalAttrs := parseSCRAMAttrs(string(payload[4:]))
	serverSig, err := base64.StdEncoding.DecodeString(finalAttrs["v"])
	if err != nil || !hmac.Equal(serverSig, expectedServerSig) {
		return errors.New("SCRAM server signature verification failed")
	}
	return nil
}

func parseSCRAMAttrs(s string) map[string]string {
	m := make(map[string]string)
	for _, part := range strings.Split(s, ",") {
		if len(part) >= 2 && part[1] == '=' {
			m[part[:1]] = part[2:]
		}
	}
	return m
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}
