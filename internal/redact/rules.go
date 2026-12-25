package redact

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/Vasant18/muster/internal/catalog"
)

// Engine holds the compiled rules. It is safe for concurrent use.
type Engine struct {
	shapes []shape
	kv     *regexp.Regexp
	exact  map[string]bool
	suffix []string
	never  map[string]bool
	keep   catalog.Keep
}

type shape struct {
	name string
	kind catalog.RedactionKind
	re   *regexp.Regexp
}

// The pieces of the key-value rule. Tab is a literal tab: POSIX grep has no
// \t. "?", "&" and ";" are boundaries so query strings and connection strings
// are covered. ":" and "=" are an alternation because GNU grep reads a
// bracket list opening with ":" as a misspelt class name.
const (
	kvBoundary = "(^|[ \t\"'{,?&;])"
	kvKeyChars = "[A-Za-z0-9_.-]"
	kvSep      = "[\"']?[ \t]*(:|=)[ \t]*[\"']?"
	// KVValueClass is printable ASCII without space, quotes, comma, braces,
	// brackets, backslash and backtick.
	KVValueClass = "[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]"
	kvValue      = KVValueClass + "{4,}"
)

// New compiles rules from redaction data.
func New(r *catalog.Redaction) (*Engine, error) {
	e := &Engine{exact: map[string]bool{}, never: map[string]bool{}, keep: r.Keep}
	for _, s := range r.Shapes {
		if err := CheckPortable(s.Pattern, false); err != nil {
			return nil, fmt.Errorf("shape %s: %w", s.Name, err)
		}
		re, err := regexp.CompilePOSIX(s.Pattern)
		if err != nil {
			return nil, fmt.Errorf("shape %s: %w", s.Name, err)
		}
		e.shapes = append(e.shapes, shape{s.Name, s.Kind, re})
	}
	for _, k := range r.Keys.Exact {
		e.exact[k] = true
	}
	e.suffix = slices.Clone(r.Keys.Suffix)
	for _, k := range r.Keys.Never {
		e.never[k] = true
	}
	pat := KVPattern(r.Keys)
	if err := CheckPortable(pat, true); err != nil {
		return nil, fmt.Errorf("key-value rule: %w", err)
	}
	re, err := regexp.CompilePOSIX(pat)
	if err != nil {
		return nil, fmt.Errorf("key-value rule: %w", err)
	}
	e.kv = re
	return e, nil
}

var defaultEngine = sync.OnceValues(func() (*Engine, error) {
	r, err := catalog.RedactionRules()
	if err != nil {
		return nil, err
	}
	return New(r)
})

// Default is the engine built from the embedded catalogue.
func Default() (*Engine, error) { return defaultEngine() }

// KVPattern is the key-value rule: a boundary, a secret-like key name, a
// separator and a value. Key names are spelled out case by case, and an
// underscore also matches "-" and ".", so api-key and api.key are caught.
// Alternatives run longest first, so leftmost-first and leftmost-longest
// engines agree.
func KVPattern(k catalog.KeyNames) string {
	var alts []string
	var sufs []string
	for _, s := range k.Suffix {
		sufs = append(sufs, spell(s))
	}
	alts = append(alts, kvKeyChars+"*("+strings.Join(sufs, "|")+")")
	exact := slices.Clone(k.Exact)
	slices.SortStableFunc(exact, func(a, b string) int { return len(b) - len(a) })
	for _, x := range exact {
		alts = append(alts, spell(x))
	}
	return kvBoundary + "(" + strings.Join(alts, "|") + ")" + kvSep + kvValue
}

// spell writes a lowercase key name as a case-insensitive portable pattern.
func spell(name string) string {
	var b strings.Builder
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteString("[" + strings.ToUpper(string(c)) + string(c) + "]")
		case c == '_':
			b.WriteString("[._-]")
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// NormalKey lowercases a key name and turns "-" and "." into "_".
func NormalKey(name string) string {
	return strings.NewReplacer("-", "_", ".", "_").Replace(strings.ToLower(name))
}

// IsSecretKey reports whether a key name holds a secret.
func (e *Engine) IsSecretKey(name string) bool {
	n := NormalKey(name)
	if e.never[n] {
		return false
	}
	if e.exact[n] {
		return true
	}
	for _, s := range e.suffix {
		if strings.HasSuffix(n, s) {
			return true
		}
	}
	return false
}

// KeepValue reports whether a value under a secret-like key is left alone: a
// reference, a placeholder, a literal like true or none, a mask, or shorter
// than four bytes.
func (e *Engine) KeepValue(v string) bool {
	if len(v) < 4 {
		return true
	}
	for _, p := range e.keep.Prefixes {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	if e.keep.DollarLetter && v[0] == '$' && len(v) > 1 && isLetter(v[1]) {
		return true
	}
	if slices.Contains(e.keep.Exact, v) {
		return true
	}
	if e.keep.OnlyChars != "" && strings.Trim(v, e.keep.OnlyChars) == "" {
		return true
	}
	return false
}

func isLetter(c byte) bool { return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

// Shapes lists the shape names in the order they are applied.
func (e *Engine) Shapes() []string {
	var out []string
	for _, s := range e.shapes {
		out = append(out, s.name)
	}
	return out
}

// MatchesShape reports whether any token shape matches somewhere in s.
func (e *Engine) MatchesShape(s []byte) bool {
	for _, sh := range e.shapes {
		if sh.re.Match(s) {
			return true
		}
	}
	return false
}
