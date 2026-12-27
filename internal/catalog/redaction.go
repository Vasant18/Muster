package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
)

//go:embed data/redaction.json
var redactionJSON []byte

// RedactionKind says how a shape's match becomes a placeholder.
type RedactionKind string

const (
	KindWhole    RedactionKind = "whole"
	KindAfterEq  RedactionKind = "after-eq"
	KindUserinfo RedactionKind = "userinfo"
	// KindAfterSpace keeps the text through the first space, as in
	// "Bearer <secret>".
	KindAfterSpace RedactionKind = "after-space"
)

// Shape is a token shape: a portable pattern and how its match is redacted.
type Shape struct {
	Name    string        `json:"name"`
	Kind    RedactionKind `json:"kind"`
	Pattern string        `json:"pattern"`
}

// KeyNames are the secret-like key names.
type KeyNames struct {
	Exact  []string `json:"exact"`
	Suffix []string `json:"suffix"`
	Never  []string `json:"never"`
}

// Keep lists the values a key-value rule leaves alone.
type Keep struct {
	Prefixes     []string `json:"prefixes"`
	DollarLetter bool     `json:"dollar_letter"`
	Exact        []string `json:"exact"`
	OnlyChars    string   `json:"only_chars"`
}

// Redaction is the data both redaction passes and the collection scripts use.
type Redaction struct {
	Schema  string   `json:"schema"`
	Version string   `json:"version"`
	Shapes  []Shape  `json:"shapes"`
	Keys    KeyNames `json:"keys"`
	Keep    Keep     `json:"keep"`
}

var (
	redactionOnce sync.Once
	redaction     *Redaction
	redactionErr  error
)

// RedactionRules is the embedded redaction data, loaded and checked once. The
// result is shared: callers must not change it.
func RedactionRules() (*Redaction, error) {
	redactionOnce.Do(func() { redaction, redactionErr = ParseRedaction(redactionJSON) })
	return redaction, redactionErr
}

var keyName = regexp.MustCompile(`^_?[a-z0-9_]+$`)
var keepWord = regexp.MustCompile(`^[A-Za-z0-9_]+$`)

// ParseRedaction reads and checks redaction data.
func ParseRedaction(b []byte) (*Redaction, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r Redaction
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("redaction data: %w", err)
	}
	if r.Schema != "muster.redaction/1.0" || r.Version == "" {
		return nil, fmt.Errorf("redaction data: schema %q version %q", r.Schema, r.Version)
	}
	seen := map[string]bool{}
	for _, s := range r.Shapes {
		if s.Name == "" || seen[s.Name] {
			return nil, fmt.Errorf("redaction data: shape name %q empty or repeated", s.Name)
		}
		seen[s.Name] = true
		switch s.Kind {
		case KindWhole, KindAfterEq, KindUserinfo, KindAfterSpace:
		default:
			return nil, fmt.Errorf("redaction data: shape %s: kind %q", s.Name, s.Kind)
		}
		if _, err := regexp.CompilePOSIX(s.Pattern); err != nil {
			return nil, fmt.Errorf("redaction data: shape %s: %w", s.Name, err)
		}
	}
	if len(r.Shapes) == 0 || len(r.Keys.Exact) == 0 || len(r.Keys.Suffix) == 0 {
		return nil, fmt.Errorf("redaction data: shapes and key names are required")
	}
	for _, list := range [][]string{r.Keys.Exact, r.Keys.Suffix, r.Keys.Never} {
		for _, k := range list {
			if !keyName.MatchString(k) {
				return nil, fmt.Errorf("redaction data: key name %q is not lowercase letters, digits and underscores", k)
			}
		}
	}
	for _, v := range r.Keep.Exact {
		if !keepWord.MatchString(v) {
			return nil, fmt.Errorf("redaction data: kept value %q is not a plain word", v)
		}
	}
	for _, s := range r.Keys.Suffix {
		if !strings.HasPrefix(s, "_") {
			return nil, fmt.Errorf("redaction data: suffix %q must start with an underscore", s)
		}
	}
	return &r, nil
}
