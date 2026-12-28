package redact

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// StringValue is one string a parser found in a file: the nearest key above
// it (empty for an array item or a top-level string), the decoded value, and
// the value exactly as written in the file, quotes and escapes included. A key
// whose value is not a string is passed with an empty Value.
type StringValue struct {
	Key   string
	Value string
	Raw   string
}

// StructuralResult is what the structural pass made of one file.
type StructuralResult struct {
	Text []byte
	// Redactions counts replaced occurrences.
	Redactions int
	// Unresolved counts secrets that could not be found in the text as
	// written. The caller must not keep such a file.
	Unresolved int
}

// Structural runs the structural pass over text that has been through the
// textual pass; values must come from parsing that same text. It sees what a
// line-based pass cannot: a secret under a secret-like key whatever its
// quoting, escaping or line breaks; a token, key-value pair or key block
// inside an escaped string; and the same wrapped in base64. Each such value is replaced where it is
// written, by its raw form first (keeping its quotes) and its decoded form if
// the raw form is absent; the placeholder carries the decoded value's fingerprint, so it
// links with the textual pass. A key that holds a secret is replaced the same
// way. Values are handled longest first.
func (e *Engine) Structural(text []byte, values []StringValue, k Key) StructuralResult {
	r := StructuralResult{Text: bytes.Clone(text)}
	type hit struct{ raw, value string }
	var hits []hit
	seen := map[string]bool{}
	add := func(raw, value string) {
		if raw == "" || !bytes.Contains(r.Text, []byte(raw)) {
			raw = value
		}
		if !seen[raw] {
			seen[raw] = true
			hits = append(hits, hit{raw, value})
		}
	}
	for _, v := range values {
		if v.Key != "" && !strings.HasPrefix(v.Key, PlaceholderPrefix) && e.carriesSecret(v.Key, k) {
			add("", v.Key)
		}
		if e.secretValue(v, k) {
			add(v.Raw, v.Value)
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int { return len(b.raw) - len(a.raw) })
	for _, h := range hits {
		c := bytes.Count(r.Text, []byte(h.raw))
		if c == 0 {
			// A longer value that held this one may already have taken it.
			if !bytes.Contains(text, []byte(h.raw)) {
				r.Unresolved++
			}
			continue
		}
		r.Text = bytes.ReplaceAll(r.Text, []byte(h.raw), replacement(h.raw, h.value, k))
		r.Redactions += c
	}
	return r
}

// Without the quotes a JSON file would no longer parse.
func replacement(raw, value string, k Key) []byte {
	ph := k.Placeholder([]byte(value))
	if raw != value && len(raw) > 1 && (raw[0] == '"' || raw[0] == '\'') && raw[len(raw)-1] == raw[0] {
		return []byte(raw[:1] + string(ph) + raw[:1])
	}
	return ph
}

var wholePlaceholder = regexp.MustCompile(`^` + PlaceholderPrefix + `l(8|16|32|64|128|x)-(b[0-9a-f]{11}|[0-9a-f]{12}|none)$`)

var schemeAndNoSecret = regexp.MustCompile(`^([Bb]earer|[Tt]oken|[Bb]asic) ` +
	`(\$\{(env:|input:)[A-Za-z_][A-Za-z0-9_.-]*\}|\$\{[A-Za-z_][A-Za-z0-9_.]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{env:[A-Za-z_][A-Za-z0-9_]*\}|` +
	PlaceholderPrefix + `l(8|16|32|64|128|x)-(b[0-9a-f]{11}|[0-9a-f]{12}|none))$`)

func (e *Engine) secretValue(v StringValue, k Key) bool {
	if wholePlaceholder.MatchString(v.Value) {
		return false
	}
	// The line pass stops at a space or comma: the rest of the secret follows.
	cut := strings.HasPrefix(v.Value, PlaceholderPrefix)
	if v.Key != "" && e.IsSecretKey(v.Key) && (cut || !e.KeepValue(v.Value) && !schemeAndNoSecret.MatchString(v.Value)) {
		return true
	}
	return e.carriesSecret(v.Value, k)
}

// carriesSecret reports a secret in a string, plain or wrapped in base64 as
// Docker's "auth" is.
func (e *Engine) carriesSecret(s string, k Key) bool {
	if e.holdsSecret([]byte(s), k) {
		return true
	}
	dec, ok := decodeBase64(s)
	return ok && e.holdsSecret(dec, k)
}

// holdsSecret runs the textual pass over a decoded value, which catches a
// key-value pair or key block that escaping hid from the pass over the file.
func (e *Engine) holdsSecret(b []byte, k Key) bool {
	r := e.Textual(b, k)
	return r.Skipped == SkipUnstable || r.Redactions > 0
}

// decodeBase64 decodes a value of at least 16 bytes that is entirely
// standard or URL-safe base64 and decodes to UTF-8 text.
func decodeBase64(v string) ([]byte, bool) {
	if len(v) < 16 {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(v); err == nil && utf8.Valid(b) {
			return b, true
		}
	}
	return nil, false
}
