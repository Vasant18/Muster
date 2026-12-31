package zed_test

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/Vasant18/muster/internal/model"
)

// A hidden character must not reach a rule: the analysis cannot read one that
// holds it, and an allow rule it cannot read counts for nothing.
func TestNoRuleHoldsACharacterTheAnalysisRefuses(t *testing.T) {
	for _, c := range []rune{0x200B, 0x200D, 0x2060, 0xFEFF, 0x202E, 0x00AD, 0xFFFD, 0x2028, 0x0007} {
		h := string(c)
		for name, res := range map[string]struct {
			tool, pattern string
		}{
			"in the pattern": {"terminal", "^bash -c" + h},
			"in the program": {"terminal", "^ba" + h + "sh"},
			"in the tool":    {"term" + h + "inal", "^bash"},
			"in a server":    {"mcp:srv" + h + ":write", "x"},
			"in a mcp tool":  {"mcp:srv:wri" + h + "te", "x"},
			"match-all":      {"terminal" + h, ".*"},
		} {
			got := allowOne(t, res.tool, res.pattern)
			perms := kinds[*model.Permission](got)
			if len(perms) == 0 {
				t.Errorf("U+%04X %s: no rule", c, name)
			}
			for _, p := range perms {
				if i := strings.IndexFunc(p.Rule.Raw(), func(r rune) bool {
					return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029
				}); i >= 0 {
					t.Errorf("U+%04X %s: %q", c, name, p.Rule.Raw())
				}
			}
		}
	}
}

// Only a pattern that matches every input, lines and the empty one included,
// takes a tool away when it denies or asks.
func TestOnlyAPatternThatMatchesEverythingRefusesEveryUse(t *testing.T) {
	for _, list := range []string{"always_deny", "always_confirm"} {
		for pattern, every := range map[string]bool{
			"": true, ".*": true, "^.*": true, ".*$": true, "(?s).*": true,
			"^.*$": false, ".+": false, "rm": false,
		} {
			got := rules(tool(t, "terminal", `{"`+list+`":[{"pattern":`+quote(pattern)+`}]}`))
			whole := slices.ContainsFunc(got, func(s string) bool { return strings.HasSuffix(s, " terminal(*)") })
			if whole != every {
				t.Errorf("%s %q: %v", list, pattern, got)
			}
		}
	}
	// An allow is still read the wider way.
	for _, pattern := range []string{"^.*$", ".+"} {
		if got := rules(allowOne(t, "terminal", pattern)); !slices.Contains(got, "allow terminal(*)") {
			t.Errorf("allow %q: %v", pattern, got)
		}
	}
}
