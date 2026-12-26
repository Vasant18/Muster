package claudecode_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudecode"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

var claudecodeCollector = claudecode.Collector{}

func TestAnotherUsersSettingsNeverApply(t *testing.T) {
	ins := load(t, nil)
	other := collecttest.Input(t, collecttest.Spec{Path: "/Users/mallory/.claude/settings.json",
		Kind: "claude-code/settings", Scope: "user", User: "mallory"},
		[]byte(`{"deniedMcpServers":[{"serverName":"wiki"}],"allowedMcpServers":[]}`))
	ins = append(ins, other)
	collecttest.Relate(ins)
	c := run(t, ins)
	got := active(c, ctxID(""))
	if !slices.Contains(got, "wiki") || !slices.Contains(got, "calendar") {
		t.Errorf("a deny or allow list in another user's settings reached this user: %v", got)
	}
}

func TestDisabledBeatsEnabled(t *testing.T) {
	c := run(t, load(t, patch("home/.claude.json", `"disabledMcpjsonServers": [
        "alpha-shell"
      ]`, `"disabledMcpjsonServers": [
        "alpha-shell", "alpha-db"
      ]`)))
	if got := active(c, ctxID("~fixture/proj-alpha")); slices.Contains(got, "alpha-db") {
		t.Errorf("a server named in both lists is disabled: %v", got)
	}
}

func TestEqualVersionIsNotNewer(t *testing.T) {
	edit := func(version string) func(string, []byte) []byte {
		return func(name string, b []byte) []byte {
			if name != "home/.claude.json" {
				return b
			}
			s := strings.Replace(string(b), `"2.1.0"`, `"`+version+`"`, 1)
			return []byte(strings.Replace(s, `"oauth": {`, `"transportPolicy": "x", "oauth": {`, 1))
		}
	}
	for version, want := range map[string]bool{"2.1.0": false, "2.1.9": false, "2.0.9": false, "2.2.0": true, "3.0.0": true, "v2.2.0": true} {
		c := run(t, load(t, edit(version)))
		got := false
		for _, n := range c.notes {
			got = got || n.Rule == "MS-901"
		}
		if got != want {
			t.Errorf("version %s: MS-901 %v, want %v", version, got, want)
		}
	}
}

func TestDuplicateKeysKeepEveryReading(t *testing.T) {
	// The tool keeps the last defaultMode; the census keeps both and marks the agent ambiguous.
	c := run(t, load(t, patch("home/.claude/settings.json", `"defaultMode": "acceptEdits"`, `"defaultMode": "acceptEdits", "defaultMode": "bypassPermissions"`)))
	seen := map[string]bool{}
	ambiguous := false
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes["user."+model.ModePermission]; ok {
			seen[v.Raw()] = true
			ambiguous = ambiguous || a.Ambiguous
		}
	}
	record := false
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes["user."+model.ModePermission]; ok && v.Raw() == "bypassPermissions" && a.Ambiguous {
			record = true // the record that holds the second reading says so itself
		}
	}
	if !record {
		t.Error("the record with the second value is marked ambiguous")
	}
	if !seen["acceptEdits"] || !seen["bypassPermissions"] || !ambiguous {
		t.Errorf("both values must be present and the agent ambiguous: %v %v", seen, ambiguous)
	}
	// A rule list written twice: both lists count, every rule is ambiguous.
	c = run(t, load(t, patch("home/.claude/settings.json", `"deny": [
      "Read(./secrets/**)"
    ],`, `"deny": [
      "Read(./secrets/**)"
    ],
    "deny": ["WebFetch"],`)))
	var n, amb int
	for _, p := range of[*model.Permission](c) {
		if p.Scope == model.ScopeUser && p.Decision == model.DecisionDeny {
			n++
			if p.Ambiguous {
				amb++
			}
		}
	}
	if n != 2 || amb != 2 {
		t.Errorf("two deny rules from a repeated key, both ambiguous: %d %d", n, amb)
	}
}

func TestToolPattern(t *testing.T) {
	c := run(t, load(t, nil))
	want := map[string]string{"Bash(git status)": "Bash", "mcp__notes": "mcp__notes", "Read": "Read", "Bash(git push:*)": "Bash"}
	for _, p := range of[*model.Permission](c) {
		if w, ok := want[p.Rule.Raw()]; ok && p.ToolPattern.Raw() != w {
			t.Errorf("rule %q: tool pattern %q, want %q", p.Rule.Raw(), p.ToolPattern.Raw(), w)
		}
	}
}

func TestAPlaceholderNoFieldClaimedIsACredential(t *testing.T) {
	c := run(t, load(t, patch("home/.claude/settings.json", `"model": "sonnet",`,
		`"model": "sonnet", "statusLine": {"type": "command", "command": "echo MUSTER-REDACTED-l16-0123456789ab"},`)))
	found := false
	for _, cr := range of[*model.Credential](c) {
		if cr.Place == model.PlaceConfigLiteral && cr.Fingerprint == "0123456789ab" && cr.LengthClass == model.L16 {
			found = true
		}
	}
	if !found {
		t.Error("a placeholder in a field the collector does not read is still a literal secret that was there")
	}
}

func TestCredentialFileModeIsAConstant(t *testing.T) {
	spec := collecttest.Spec{Path: "/Users/fixture/.claude/.credentials.json", Kind: "claude-code/credentials", Scope: "user",
		User: "fixture", Metadata: true, Mode: "0600 <script>", JSONKeys: []string{"claudeAiOauth", "a\nb"}}
	in := collecttest.Input(t, spec, nil)
	res := collect.Run(claudecodeCollector, in)
	collecttest.Check(t, res.Records, res.Notes)
	for _, cr := range of[*model.Credential](census{recs: res.Records}) {
		if cr.FileMode != "" {
			t.Errorf("a mode that is not octal digits is dropped: %q", cr.FileMode)
		}
		if cr.Place != model.PlaceFile {
			t.Errorf("place %s", cr.Place)
		}
	}
	spec.Mode = "0600"
	res = collect.Run(claudecodeCollector, collecttest.Input(t, spec, nil))
	for _, cr := range of[*model.Credential](census{recs: res.Records}) {
		if cr.FileMode != "0600" {
			t.Errorf("a real mode is kept: %q", cr.FileMode)
		}
	}
}

func TestManyOSUsersAreCappedAndReported(t *testing.T) {
	var ins []collect.Input
	ins = append(ins, collecttest.Input(t, collecttest.Spec{Path: "/etc/claude-code/managed-settings.json",
		Kind: "claude-code/settings", Scope: "managed"}, []byte(`{"disableAllHooks":true}`)))
	for i := 0; i < 600; i++ {
		u := "user" + string(rune('a'+i%26)) + strings.Repeat("x", i/26)
		ins = append(ins, collecttest.Input(t, collecttest.Spec{Path: "/home/" + u + "/.claude/settings.json",
			Kind: "claude-code/settings", Scope: "user", User: u}, []byte(`{}`)))
	}
	collecttest.Relate(ins[:1])
	ins[0].Related = ins[1:]
	res := collect.Run(claudecodeCollector, ins[0])
	agents := 0
	for _, r := range res.Records {
		if _, ok := r.(*model.Agent); ok {
			agents++
		}
	}
	if agents > 500 {
		t.Errorf("a managed file speaks for at most 500 users, got %d agents", agents)
	}
	reported := false
	for _, n := range res.Notes {
		reported = reported || (n.Rule == "MS-900" && n.Reason == collect.ReasonUsers)
	}
	if !reported {
		t.Error("the cap on users reports itself")
	}
}

func TestServerCapAndVariantsCapAreBothReportedInOneFile(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{"many":{`)
	for i := 0; i < 20; i++ {
		b.WriteString(`"command":"c` + string(rune('a'+i)) + `",`)
	}
	b.WriteString(`"args":[]}`)
	for i := 0; i < 2100; i++ {
		b.WriteString(`,"s` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + `":{"command":"c"}`)
	}
	b.WriteString(`}}`)
	c := run(t, load(t, func(name string, old []byte) []byte {
		if name == "proj-gamma/.mcp.json" {
			return []byte(b.String())
		}
		return old
	}))
	seen := map[string]int{}
	for _, n := range c.notes {
		if n.Rule == "MS-900" && (n.Reason == collect.ReasonVariants || n.Reason == collect.ReasonServers) {
			seen[n.Reason]++
		}
	}
	if seen[collect.ReasonVariants] != 1 || seen[collect.ReasonServers] != 1 {
		t.Errorf("each cap reports itself once: %v", seen)
	}
}

func TestJunkEntriesDoNotHideTheRealServers(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	for i := 0; i < 2500; i++ {
		b.WriteString(`"j` + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + `":1,`)
	}
	b.WriteString(`"gamma-remote":{"type":"http","url":"https://gamma.example.test/mcp"}}}`)
	c := run(t, load(t, func(name string, old []byte) []byte {
		if name == "proj-gamma/.mcp.json" {
			return []byte(b.String())
		}
		return old
	}))
	if got := declared(c, ctxID("~fixture/proj-gamma")); !slices.Equal(got, []string{"gamma-remote"}) {
		t.Errorf("the real server is read among the junk: %v", got)
	}
	shape := false
	for _, n := range c.notes {
		shape = shape || (n.Reason == collect.ReasonShape && n.Pointer.Raw() == "/mcpServers")
	}
	if !shape {
		t.Error("the entries that are not maps are reported")
	}
}
