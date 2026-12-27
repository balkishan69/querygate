package sql

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode"
)

const MaxScopeLength = 128

// Normalized represents a redacted, fingerprinted SQL statement.
type Normalized struct {
	Template    string
	Fingerprint string
	ScopeTag    string
	Kind        string
	IsControl   bool
}

var controlKeywords = map[string]struct{}{
	"BEGIN":      {},
	"START":      {},
	"COMMIT":     {},
	"END":        {},
	"ROLLBACK":   {},
	"ABORT":      {},
	"SAVEPOINT":  {},
	"RELEASE":    {},
	"SET":        {},
	"RESET":      {},
	"SHOW":       {},
	"DISCARD":    {},
	"DEALLOCATE": {},
	"CLOSE":      {},
	"UNLISTEN":   {},
	"LISTEN":     {},
	"NOTIFY":     {},
	"CHECKPOINT": {},
	"PING":       {},
}

// SanitizeScope keeps only safe characters for scope attribution and caps length.
// Returns empty string when no valid characters remain.
func SanitizeScope(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw) && b.Len() < MaxScopeLength; i++ {
		c := raw[i]
		isValid := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '/' || c == ':' || c == '-' || c == ' '
		if isValid {
			b.WriteByte(c)
		}
	}
	s := strings.TrimSpace(b.String())
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > MaxScopeLength {
		s = s[:MaxScopeLength]
	}
	return s
}

// SplitStatements splits a Simple Query payload on top-level semicolons outside
// quotes, dollar-quoted strings, and SQL comments.
func SplitStatements(raw string) []string {
	var stmts []string
	start := 0
	n := len(raw)
	i := 0
	for i < n {
		c := raw[i]
		switch {
		case c == '-' && i+1 < n && raw[i+1] == '-':
			i += 2
			for i < n && raw[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && raw[i+1] == '*':
			i = skipBlockComment(raw, i)
		case (c == 'E' || c == 'e') && i+1 < n && raw[i+1] == '\'' && !isIdentPartPrev(raw, i):
			i = skipSingleQuoted(raw, i+1, true)
		case c == '\'':
			i = skipSingleQuoted(raw, i, false)
		case c == '"':
			i = skipDoubleQuoted(raw, i)
		case c == '$':
			if tag, ok := matchDollarTag(raw, i); ok {
				i = skipDollarQuoted(raw, i, tag)
			} else {
				i++
			}
		case c == ';':
			part := strings.TrimSpace(raw[start:i])
			if hasMeaningfulSQL(part) {
				stmts = append(stmts, part)
			}
			i++
			start = i
		default:
			i++
		}
	}
	if start < n {
		part := strings.TrimSpace(raw[start:])
		if hasMeaningfulSQL(part) {
			stmts = append(stmts, part)
		}
	}
	return stmts
}

// Normalize strips comments (extracting safe qg:scope tags), replaces all
// literals with '?' placeholders, collapses IN lists, preserves identifiers,
// and computes a stable SHA-256 fingerprint over the normalized template.
func Normalize(raw string) Normalized {
	var b strings.Builder
	b.Grow(len(raw))

	scopeTag := ""
	firstWord := ""
	inParenDepth := 0
	prevWord := ""
	lastWasSpace := true

	writeSpace := func() {
		if !lastWasSpace && b.Len() > 0 {
			b.WriteByte(' ')
			lastWasSpace = true
		}
	}
	writeToken := func(tok string) {
		b.WriteString(tok)
		lastWasSpace = false
	}

	n := len(raw)
	i := 0
	for i < n {
		c := raw[i]
		if isSpace(c) {
			writeSpace()
			i++
			continue
		}

		// Line comment: -- ...
		if c == '-' && i+1 < n && raw[i+1] == '-' {
			start := i + 2
			i += 2
			for i < n && raw[i] != '\n' {
				i++
			}
			if scopeTag == "" {
				if tag := extractScopeTag(raw[start:i]); tag != "" {
					scopeTag = tag
				}
			}
			writeSpace()
			continue
		}

		// Nested block comment: /* ... */
		if c == '/' && i+1 < n && raw[i+1] == '*' {
			end := skipBlockComment(raw, i)
			if scopeTag == "" && end >= i+4 {
				if tag := extractScopeTag(raw[i+2 : end-2]); tag != "" {
					scopeTag = tag
				}
			}
			i = end
			writeSpace()
			continue
		}

		// E'...' escaped string literal
		if (c == 'E' || c == 'e') && i+1 < n && raw[i+1] == '\'' && !isIdentPartPrev(raw, i) {
			i = skipSingleQuoted(raw, i+1, true)
			writeToken("?")
			continue
		}

		// Single-quoted string literal
		if c == '\'' {
			i = skipSingleQuoted(raw, i, false)
			writeToken("?")
			continue
		}

		// Double-quoted identifier (preserved)
		if c == '"' {
			end := skipDoubleQuoted(raw, i)
			writeToken(raw[i:end])
			prevWord = ""
			i = end
			continue
		}

		// Dollar-quoted literal or positional parameter ($1, $2, ...)
		if c == '$' {
			if tag, ok := matchDollarTag(raw, i); ok {
				i = skipDollarQuoted(raw, i, tag)
				writeToken("?")
				continue
			}
			if i+1 < n && isDigit(raw[i+1]) {
				i++
				for i < n && isDigit(raw[i]) {
					i++
				}
				writeToken("?")
				continue
			}
		}

		// Numeric literal (int, float, scientific, hex)
		if isDigit(c) || (c == '.' && i+1 < n && isDigit(raw[i+1])) {
			i = skipNumber(raw, i)
			writeToken("?")
			continue
		}

		// Word / identifier / keyword
		if isIdentStart(c) {
			start := i
			i++
			for i < n && isIdentPart(raw[i]) {
				i++
			}
			word := raw[start:i]
			upper := strings.ToUpper(word)
			if firstWord == "" {
				firstWord = upper
			}
			// Collapse IN (?, ?, ...) or IN (1, 2, 3) into IN (?)
			if upper == "IN" {
				writeToken(word)
				prevWord = upper
				continue
			}
			writeToken(word)
			prevWord = upper
			continue
		}

		// Detect parenthesized IN list right after IN keyword
		if c == '(' && prevWord == "IN" {
			end, ok := consumeSimplePlaceholderList(raw, i)
			if ok {
				writeToken("(?)")
				i = end
				prevWord = ""
				continue
			}
			inParenDepth++
			writeToken("(")
			i++
			prevWord = ""
			continue
		}
		if c == ')' && inParenDepth > 0 {
			inParenDepth--
		}

		// Punctuation / operators
		if c == ';' {
			i++
			continue
		}
		b.WriteByte(c)
		lastWasSpace = false
		if c != '(' && c != ' ' {
			prevWord = ""
		}
		i++
	}

	tmpl := collapseNormalized(b.String())
	kind := firstWord
	if kind == "" {
		kind = "UNKNOWN"
	}
	_, isCtrl := controlKeywords[kind]
	fp := fingerprintSQL(tmpl)
	return Normalized{
		Template:    tmpl,
		Fingerprint: fp,
		ScopeTag:    scopeTag,
		Kind:        kind,
		IsControl:   isCtrl,
	}
}

// IsExplainable returns true only for single read-only SELECT/WITH queries
// (never DDL, DML, COPY, SET, or multi-statement strings).
func IsExplainable(template string) bool {
	s := strings.TrimSpace(template)
	if s == "" {
		return false
	}
	// Reject any embedded semicolon or comment markers defensively.
	if strings.Contains(s, ";") || strings.Contains(s, "--") || strings.Contains(s, "/*") {
		return false
	}
	fields := strings.Fields(strings.ToUpper(s))
	if len(fields) == 0 {
		return false
	}
	first := fields[0]
	if first != "SELECT" && first != "WITH" && first != "VALUES" && first != "TABLE" {
		return false
	}
	// Reject CTEs that contain mutating verbs.
	if first == "WITH" {
		for _, tok := range fields {
			clean := strings.Trim(tok, "(),")
			switch clean {
			case "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE", "COPY":
				return false
			}
		}
	}
	// Reject SELECT ... INTO which creates a table.
	if first == "SELECT" {
		for _, tok := range fields {
			if strings.Trim(tok, "(),") == "INTO" {
				return false
			}
		}
	}
	return true
}

func extractScopeTag(comment string) string {
	idx := strings.Index(comment, "qg:scope=")
	if idx < 0 {
		return ""
	}
	rest := comment[idx+len("qg:scope="):]
	// Stop at whitespace or end unless quoted? Keep simple & safe: stop at comma/semicolon/newline.
	end := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == ',' || rest[i] == ';' || rest[i] == '\n' || rest[i] == '\r' || rest[i] == ' ' || rest[i] == '\t' {
			end = i
			break
		}
	}
	return SanitizeScope(rest[:end])
}

func hasMeaningfulSQL(s string) bool {
	i := 0
	n := len(s)
	for i < n {
		c := s[i]
		if isSpace(c) {
			i++
			continue
		}
		if c == '-' && i+1 < n && s[i+1] == '-' {
			i += 2
			for i < n && s[i] != '\n' {
				i++
			}
			continue
		}
		if c == '/' && i+1 < n && s[i+1] == '*' {
			i = skipBlockComment(s, i)
			continue
		}
		return true
	}
	return false
}

func skipBlockComment(s string, start int) int {
	n := len(s)
	i := start + 2
	depth := 1
	for i < n && depth > 0 {
		if s[i] == '/' && i+1 < n && s[i+1] == '*' {
			depth++
			i += 2
			continue
		}
		if s[i] == '*' && i+1 < n && s[i+1] == '/' {
			depth--
			i += 2
			continue
		}
		i++
	}
	return i
}

func skipSingleQuoted(s string, start int, backslashEscape bool) int {
	n := len(s)
	i := start + 1
	for i < n {
		c := s[i]
		if backslashEscape && c == '\\' {
			i += 2
			continue
		}
		if c == '\'' {
			if i+1 < n && s[i+1] == '\'' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func skipDoubleQuoted(s string, start int) int {
	n := len(s)
	i := start + 1
	for i < n {
		if s[i] == '"' {
			if i+1 < n && s[i+1] == '"' {
				i += 2
				continue
			}
			return i + 1
		}
		i++
	}
	return n
}

func matchDollarTag(s string, start int) (string, bool) {
	n := len(s)
	if start >= n || s[start] != '$' {
		return "", false
	}
	i := start + 1
	if i < n && s[i] == '$' {
		return "$$", true
	}
	if i >= n || !isIdentStart(s[i]) {
		return "", false
	}
	i++
	for i < n && (isIdentStart(s[i]) || isDigit(s[i])) {
		i++
	}
	if i < n && s[i] == '$' {
		return s[start : i+1], true
	}
	return "", false
}

func skipDollarQuoted(s string, start int, tag string) int {
	idx := strings.Index(s[start+len(tag):], tag)
	if idx < 0 {
		return len(s)
	}
	return start + len(tag) + idx + len(tag)
}

func skipNumber(s string, start int) int {
	n := len(s)
	i := start
	if s[i] == '0' && i+1 < n && (s[i+1] == 'x' || s[i+1] == 'X') {
		i += 2
		for i < n && isHexDigit(s[i]) {
			i++
		}
		return i
	}
	for i < n && isDigit(s[i]) {
		i++
	}
	if i < n && s[i] == '.' && !(i+1 < n && s[i+1] == '.') {
		i++
		for i < n && isDigit(s[i]) {
			i++
		}
	}
	if i < n && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < n && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < n && isDigit(s[j]) {
			i = j
			for i < n && isDigit(s[i]) {
				i++
			}
		}
	}
	return i
}

// consumeSimplePlaceholderList checks if (...) contains only comma-separated
// scalar literals or positional parameters (no subquery) and returns the index
// immediately after ')'.
func consumeSimplePlaceholderList(s string, open int) (int, bool) {
	n := len(s)
	i := open + 1
	count := 0
	for i < n {
		for i < n && isSpace(s[i]) {
			i++
		}
		if i >= n {
			return 0, false
		}
		if s[i] == ')' {
			if count == 0 {
				return 0, false
			}
			return i + 1, true
		}
		if count > 0 {
			if s[i] != ',' {
				return 0, false
			}
			i++
			for i < n && isSpace(s[i]) {
				i++
			}
			if i >= n {
				return 0, false
			}
		}
		c := s[i]
		switch {
		case c == '\'':
			i = skipSingleQuoted(s, i, false)
		case (c == 'E' || c == 'e') && i+1 < n && s[i+1] == '\'':
			i = skipSingleQuoted(s, i+1, true)
		case c == '$' && i+1 < n && isDigit(s[i+1]):
			i++
			for i < n && isDigit(s[i]) {
				i++
			}
		case isDigit(c) || (c == '-' && i+1 < n && isDigit(s[i+1])):
			if c == '-' {
				i++
			}
			i = skipNumber(s, i)
		case strings.HasPrefix(strings.ToUpper(s[i:]), "NULL") && (i+4 >= n || !isIdentPart(s[i+4])):
			i += 4
		case strings.HasPrefix(strings.ToUpper(s[i:]), "TRUE") && (i+4 >= n || !isIdentPart(s[i+4])):
			i += 4
		case strings.HasPrefix(strings.ToUpper(s[i:]), "FALSE") && (i+5 >= n || !isIdentPart(s[i+5])):
			i += 5
		default:
			return 0, false
		}
		count++
	}
	return 0, false
}

func collapseNormalized(s string) string {
	s = strings.TrimSpace(s)
	// Clean spacing around common punctuation consistently for stable hashing.
	var b strings.Builder
	b.Grow(len(s))
	lastSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if c == ',' && lastSpace && b.Len() > 0 {
			out := b.String()
			if out[len(out)-1] == ' ' {
				b.Reset()
				b.WriteString(out[:len(out)-1])
			}
		}
		b.WriteByte(c)
		lastSpace = false
	}
	return strings.TrimSpace(b.String())
}

func fingerprintSQL(template string) string {
	canonical := strings.ToLower(strings.Join(strings.Fields(template), " "))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:8])
}

func isSpace(c byte) bool {
	return unicode.IsSpace(rune(c))
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isHexDigit(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
}

func isIdentPart(c byte) bool {
	return isIdentStart(c) || isDigit(c) || c == '$'
}

func isIdentPartPrev(s string, i int) bool {
	return i > 0 && isIdentPart(s[i-1])
}
