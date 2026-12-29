// Package mcpconf reads the MCP server entries and the secret-bearing values
// that several tools write in the same shape (Claude Code, Claude Desktop,
// Cursor): an entry with command, args and env, or with type, url and headers.
package mcpconf

import (
	"regexp"
	"strings"
	"sync"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
)

var placeholderRe = regexp.MustCompile(`MUSTER-REDACTED-(l8|l16|l32|l64|l128|lx)-([0-9a-f]{12}|b[0-9a-f]{11}|none)`)

// Placeholder is a redaction placeholder found in a value.
type Placeholder struct {
	Length      model.LengthClass
	Fingerprint string // empty when the redactor gave none
}

// FindPlaceholder returns the first placeholder in s.
func FindPlaceholder(s string) (Placeholder, bool) {
	m := placeholderRe.FindStringSubmatch(s)
	if m == nil {
		return Placeholder{}, false
	}
	p := Placeholder{Length: model.LengthClass(m[1])}
	if m[2] != "none" {
		p.Fingerprint = m[2]
	}
	return p, true
}

// refRe matches the variable references the tools expand at start-up, and the
// secrets and vars expressions of a Copilot agent file.
var refRe = regexp.MustCompile(`\$\{\{\s*(secrets|vars)\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}|\$\{[A-Za-z_][A-Za-z0-9_.]*(:-[^}]*)?\}|\$\{(env|input):[^}]+\}|\{env:[A-Za-z_][A-Za-z0-9_]*\}|^env:[A-Za-z_][A-Za-z0-9_]*$|\$[A-Za-z_][A-Za-z0-9_]*`)

// IsReference reports whether s names a variable instead of holding a value.
func IsReference(s string) bool { return refRe.MatchString(strings.TrimSpace(s)) }

var (
	engineOnce sync.Once
	engine     *redact.Engine
)

// SecretKey reports whether a key name is secret-like, with the redaction
// engine's key list. When the list cannot load, every key is secret-like:
// reporting more is the safe side.
func SecretKey(name string) bool {
	engineOnce.Do(func() { engine, _ = redact.Default() })
	if engine == nil {
		return true
	}
	return engine.IsSecretKey(name)
}

// Value classifies a value of a key: a literal secret (placeholder, or any
// non-empty value of a secret-like key), a reference, or nothing to record.
type Value int

const (
	NotSecret Value = iota
	Literal
	Reference
)

// Classify decides what a key's value is. A placeholder always means a
// literal secret was there, whatever the key is called.
func Classify(key, value string) (Value, Placeholder) {
	if p, ok := FindPlaceholder(value); ok {
		return Literal, p
	}
	if strings.TrimSpace(value) == "" {
		return NotSecret, Placeholder{}
	}
	secret := SecretKey(key)
	if IsReference(value) && residue(value) < 8 {
		if secret || SecretKey(refName(value)) {
			return Reference, Placeholder{}
		}
		return NotSecret, Placeholder{}
	}
	if secret {
		return Literal, Placeholder{Length: model.LengthClassOf(len(value))}
	}
	return NotSecret, Placeholder{}
}

// residue is how much text a value holds besides its references and an
// auth scheme word: a secret with a reference glued on is still a literal.
func residue(v string) int {
	r := strings.TrimSpace(refRe.ReplaceAllString(v, ""))
	for _, w := range []string{"Bearer", "bearer", "Token", "token", "Basic", "basic"} {
		r = strings.TrimSpace(strings.TrimPrefix(r, w))
	}
	return len(r)
}

// refName is the variable a reference names, for the secret-key check.
func refName(v string) string {
	v = strings.TrimSpace(v)
	if rest, ok := strings.CutPrefix(v, "${{"); ok {
		_, name, _ := strings.Cut(rest, ".")
		return strings.TrimSpace(strings.TrimSuffix(name, "}}"))
	}
	for _, p := range []string{"${env:", "${input:", "{env:", "${", "env:", "$"} {
		if strings.HasPrefix(v, p) {
			v = strings.TrimPrefix(v, p)
			break
		}
	}
	if i := strings.IndexAny(v, ":}"); i >= 0 {
		v = v[:i]
	}
	return v
}

// KindGuess names the kind of secret from its key, for the report.
func KindGuess(key string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "oauth") || strings.Contains(k, "refresh"):
		return "oauth-token"
	case strings.Contains(k, "authorization") || strings.Contains(k, "bearer"):
		return "bearer-token"
	case strings.Contains(k, "password") || strings.Contains(k, "passwd"):
		return "password"
	case strings.Contains(k, "key"):
		return "api-key"
	case strings.Contains(k, "token"):
		return "token"
	case strings.Contains(k, "secret"):
		return "secret"
	}
	return ""
}
