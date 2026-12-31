package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// A rule writes a server's name without the characters that would end it, so
// the server's own name is read the same way.
func TestARuleFindsAServerWhoseNameItCannotSpell(t *testing.T) {
	for _, server := range []string{"db (prod)", "a\u200bb", "two\tlines"} {
		b := &bld{}
		_, c := editor(b, "zed", nil)
		b.stdio(c, server, "srv", nil, "", model.PinNotApplicable)
		b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp:"+model.RuleName(server)+":write")
		if got := severities(b.run(), "MS-025"); got == nil {
			t.Errorf("%q: no MS-025", server)
		}
	}
}

// A hidden character in a rule of any editor never takes it out: an allow still
// counts, and no narrow rule becomes a whole one.
func TestAHiddenCharacterDoesNotDropARule(t *testing.T) {
	for _, c := range []string{"\u200b", "\u2060", "\ufeff", "\u00ad", "\n", "\x07", "\u2028", "\ufffd"} {
		if r := parseRule("Exec(bash" + c + " -c)"); !r.ok || r.tool != "Exec" || r.whole() {
			t.Errorf("%q in the text: %+v", c, r)
		}
		if r := parseRule("Exec(*" + c + ")"); !r.ok || r.whole() {
			t.Errorf("%q beside a star: %+v", c, r)
		}
		if r := parseRule("Ex" + c + "ec(*)"); !r.ok || r.matches([]string{"Exec"}, true) {
			t.Errorf("%q in the name: %+v", c, r)
		}
	}
}

// The lenient spelling only ever widens: it takes no tool away.
func TestALenientSpellingNeverRefuses(t *testing.T) {
	for _, text := range []string{"Ex\u200bec", "mcp__db__wri\u2060te", "mcp:db \ufffdprod\ufffd:write"} {
		r := parseRule(text)
		if !r.ok || !r.lossy {
			t.Errorf("%q: %+v", text, r)
		}
		if r.matches([]string{r.tool}, false) {
			t.Errorf("%q refuses", text)
		}
		if !r.matches([]string{r.tool}, true) {
			t.Errorf("%q allows nothing", text)
		}
	}
	if r := parseRule("Exec"); !r.matches([]string{"Exec"}, false) || r.lossy {
		t.Error("a plain rule no longer refuses")
	}
	written := "mcp__" + model.RuleName("db (prod)") + "__write"
	ref := toolRef{names: []string{"mcp__db (prod)__write"}, spelt: []string{written}}
	// As Zed writes it; reading it gives the other spelling.
	r := parseRule("mcp:" + model.RuleName("db (prod)") + ":write")
	if !r.allows(ref) || r.matches(ref.names, false) || r.matches([]string{"mcp__db _prod___write"}, true) {
		t.Errorf("the other spelling: %+v", r)
	}
}

// A server that only spells like another must not speak for it.
func TestAReadOnlyServerDoesNotVouchForALookAlike(t *testing.T) {
	const files = "@modelcontextprotocol/server-filesystem"
	for _, known := range []bool{true, false} {
		b := &bld{}
		_, c := editor(b, "zed", nil)
		if known {
			b.stdio(c, "files_one_", "npx", []string{"-y", files}, files, model.PinNone)
		}
		b.stdio(c, "files(one)", "srv", nil, "", model.PinNotApplicable)
		name := "files_one_"
		if !known {
			name = model.RuleName("files(one)")
		}
		b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp:"+name+":read_file")
		got := severities(b.run(), "MS-025")
		if known && got != nil {
			t.Errorf("the rule names the catalogued server itself: %v", got)
		}
		if !known && got == nil {
			t.Error("the only server of that spelling is not found")
		}
	}
}

func TestAKnownServerDoesNotVouchForAnUnknownOneOfTheSameSpelling(t *testing.T) {
	const files = "@modelcontextprotocol/server-filesystem"
	for _, rules := range [][]string{{"read_file"}, {"read_file", "list_directory"}} {
		b := &bld{}
		_, c := editor(b, "zed", nil)
		b.stdio(c, "files(one)", "npx", []string{"-y", files}, files, model.PinNone)
		b.stdio(c, "files)one(", "srv", nil, "", model.PinNotApplicable)
		for _, r := range rules {
			b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp:"+model.RuleName("files(one)")+":"+r)
		}
		if got := severities(b.run(), "MS-025"); got == nil {
			t.Errorf("%v: no MS-025", rules)
		}
	}
}
