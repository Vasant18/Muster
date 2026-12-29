package catalog

import (
	"embed"
	"sync"
)

//go:embed data/plain.json
var plainData embed.FS

var (
	plainOnce sync.Once
	plain     map[string]string
	plainErr  error
)

// PlainMeaning is what a finding of rule means, in plain words for a client
// who is not a security engineer. It comes from the embedded catalogue, never
// from input. ok is false for a rule with no entry.
func PlainMeaning(rule string) (text string, ok bool) {
	plainOnce.Do(func() { plain, plainErr = loadPlain() })
	text, ok = plain[rule]
	return text, ok && plainErr == nil
}

// PlainError is why the built-in plain meanings could not be read, or nil.
func PlainError() error {
	plainOnce.Do(func() { plain, plainErr = loadPlain() })
	return plainErr
}

func loadPlain() (map[string]string, error) {
	b, err := plainData.ReadFile("data/plain.json")
	if err != nil {
		return nil, err
	}
	return parsePlain(b)
}

func parsePlain(b []byte) (map[string]string, error) {
	var f struct {
		Schema  string            `json:"schema"`
		Version string            `json:"version"`
		Rules   map[string]string `json:"rules"`
	}
	if err := strict(b, &f, "plain"); err != nil {
		return nil, err
	}
	if f.Version == "" {
		return nil, invalid("plain: no version")
	}
	for rule, text := range f.Rules {
		if !fixRule.MatchString(rule) || !fixText.MatchString(text) {
			return nil, invalid("plain: entry %q is not a rule ID with printable ASCII text of 1 to 400 characters", rule)
		}
	}
	return f.Rules, nil
}
