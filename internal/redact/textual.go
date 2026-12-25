package redact

import (
	"bytes"
	"slices"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/catalog"
)

// Result is what the textual pass made of one file.
type Result struct {
	// Text is the redacted text, nil when the file was skipped.
	Text []byte
	// Redactions counts replaced occurrences.
	Redactions int
	// Skipped says why the file was not copied, empty when it was.
	Skipped string
}

// SkipNotText is the reason given for a file with a NUL byte or invalid UTF-8.
// Such a file is never copied, because the twins could not agree on it.
const SkipNotText = "not UTF-8 text"

// SkipUnstable is the reason given when repeating the pass kept changing the
// text, so it could not be shown to be fully redacted.
const SkipUnstable = "redaction did not settle"

// maxRounds bounds how often the pass is repeated.
const maxRounds = 4

// Textual runs the textual pass: private key blocks, then token shapes in
// table order, then the key-value rule. A placeholder next to other text can
// complete a new match, so the pass repeats until the text stops changing.
// The shell and PowerShell twins do the same, byte for byte.
func (e *Engine) Textual(b []byte, k Key) Result {
	if bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return Result{Skipped: SkipNotText}
	}
	t, total := slices.Clone(b), 0
	for range maxRounds {
		next, n := e.round(t, k)
		if n == 0 {
			return Result{Text: t, Redactions: total}
		}
		t, total = next, total+n
	}
	return Result{Skipped: SkipUnstable}
}

func (e *Engine) round(t []byte, k Key) ([]byte, int) {
	var n, c int
	t, c = pem(t, k)
	n += c
	for _, s := range e.shapes {
		t, c = e.applyShape(t, s, k)
		n += c
	}
	t, c = e.applyKV(t, k)
	return t, n + c
}

// uniqueByLength keeps the first occurrence of each match and orders them
// longest first, so replacing a short match never cuts into a longer one.
func uniqueByLength(ms [][]byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	for _, m := range ms {
		if !seen[string(m)] {
			seen[string(m)] = true
			out = append(out, m)
		}
	}
	slices.SortStableFunc(out, func(a, b []byte) int { return len(b) - len(a) })
	return out
}

// lineMatches finds every match line by line, as grep -o does.
func lineMatches(t []byte, find func([]byte) [][]byte) [][]byte {
	var all [][]byte
	for line := range bytes.SplitSeq(t, []byte("\n")) {
		all = append(all, find(line)...)
	}
	return all
}

func (e *Engine) applyShape(t []byte, s shape, k Key) ([]byte, int) {
	ms := uniqueByLength(lineMatches(t, func(l []byte) [][]byte { return s.re.FindAll(l, -1) }))
	n := 0
	for _, m := range ms {
		pre, secret, post, ok := splitShape(s.kind, m)
		if !ok || bytes.HasPrefix(secret, []byte(PlaceholderPrefix)) {
			continue
		}
		repl := slices.Concat(pre, k.Placeholder(secret), post)
		n += bytes.Count(t, m)
		t = bytes.ReplaceAll(t, m, repl)
	}
	return t, n
}

// splitShape cuts a match into what is kept before, the secret, and what is
// kept after.
func splitShape(kind catalog.RedactionKind, m []byte) (pre, secret, post []byte, ok bool) {
	switch kind {
	case catalog.KindWhole:
		return nil, m, nil, true
	case catalog.KindAfterEq:
		i := bytes.IndexByte(m, '=')
		if i < 0 {
			return nil, nil, nil, false
		}
		return m[:i+1], m[i+1:], nil, true
	case catalog.KindAfterSpace:
		i := bytes.IndexByte(m, ' ')
		if i < 0 {
			return nil, nil, nil, false
		}
		return m[:i+1], m[i+1:], nil, true
	case catalog.KindUserinfo:
		// ://user:secret@ — user has no colon, the match ends at the @.
		i := bytes.IndexByte(m[3:], ':')
		if i < 0 || m[len(m)-1] != '@' {
			return nil, nil, nil, false
		}
		i += 3
		return m[:i+1], m[i+1 : len(m)-1], []byte("@"), true
	}
	return nil, nil, nil, false
}

// bom is the UTF-8 byte order mark. The key-value rule looks past it, so a
// key on the first line of a file that starts with one is still at the start
// of its line.
var bom = []byte("\xef\xbb\xbf")

func (e *Engine) applyKV(t []byte, k Key) ([]byte, int) {
	ms := uniqueByLength(lineMatches(bytes.TrimPrefix(t, bom), func(l []byte) [][]byte { return e.kv.FindAll(l, -1) }))
	n := 0
	for _, m := range ms {
		key, v := splitKV(m)
		if v < 0 || !e.IsSecretKey(key) || e.KeepValue(string(m[v:])) {
			continue
		}
		repl := slices.Concat(m[:v], k.Placeholder(m[v:]))
		n += bytes.Count(t, m)
		t = bytes.ReplaceAll(t, m, repl)
	}
	return t, n
}

// splitKV finds the key name and where the value starts in a key-value match.
func splitKV(m []byte) (key string, value int) {
	i := 0
	if len(m) > 0 && bytes.IndexByte([]byte(" \t\"'{,?&;"), m[0]) >= 0 {
		i = 1
	}
	j := i
	for j < len(m) && isKeyChar(m[j]) {
		j++
	}
	key = string(m[i:j])
	if j < len(m) && (m[j] == '"' || m[j] == '\'') {
		j++
	}
	for j < len(m) && (m[j] == ' ' || m[j] == '\t') {
		j++
	}
	if j >= len(m) || (m[j] != ':' && m[j] != '=') {
		return key, -1
	}
	j++
	for j < len(m) && (m[j] == ' ' || m[j] == '\t') {
		j++
	}
	if j < len(m) && (m[j] == '"' || m[j] == '\'') {
		j++
	}
	return key, j
}

func isKeyChar(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-'
}
