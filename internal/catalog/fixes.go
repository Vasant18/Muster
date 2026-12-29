package catalog

import (
	"embed"
	"regexp"
	"sync"
)

//go:embed data/fixes.json
var fixesData embed.FS

var (
	fixesOnce sync.Once
	fixes     map[string]string
	fixesErr  error
)

var (
	fixRule = regexp.MustCompile(`^MS-[0-9]{3}$`)
	fixText = regexp.MustCompile(`^[ -~]{1,400}$`)
)

// FixText is what to do about a finding of rule: one short plain sentence or
// two, written for a ticket. It comes from the embedded catalogue, never from
// input. ok is false for a rule with no entry.
func FixText(rule string) (text string, ok bool) {
	fixesOnce.Do(func() { fixes, fixesErr = loadFixes() })
	text, ok = fixes[rule]
	return text, ok && fixesErr == nil
}

// FixesError is why the built-in fix text could not be read, or nil.
func FixesError() error {
	fixesOnce.Do(func() { fixes, fixesErr = loadFixes() })
	return fixesErr
}

func loadFixes() (map[string]string, error) {
	b, err := fixesData.ReadFile("data/fixes.json")
	if err != nil {
		return nil, err
	}
	return parseFixes(b)
}

func parseFixes(b []byte) (map[string]string, error) {
	var f struct {
		Schema  string            `json:"schema"`
		Version string            `json:"version"`
		Rules   map[string]string `json:"rules"`
	}
	if err := strict(b, &f, "fixes"); err != nil {
		return nil, err
	}
	if f.Version == "" {
		return nil, invalid("fixes: no version")
	}
	for rule, text := range f.Rules {
		if !fixRule.MatchString(rule) || !fixText.MatchString(text) {
			return nil, invalid("fixes: entry %q is not a rule ID with printable ASCII text of 1 to 400 characters", rule)
		}
	}
	return f.Rules, nil
}
