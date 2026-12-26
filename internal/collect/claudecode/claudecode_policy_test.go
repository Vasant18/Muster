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

// patch edits one fixture file: every occurrence of old becomes repl.
func patch(file, old, repl string) func(string, []byte) []byte {
	return func(name string, b []byte) []byte {
		if name != file {
			return b
		}
		if !strings.Contains(string(b), old) {
			panic("fixture " + file + " has no " + old)
		}
		return []byte(strings.ReplaceAll(string(b), old, repl))
	}
}

func chain(fs ...func(string, []byte) []byte) func(string, []byte) []byte {
	return func(name string, b []byte) []byte {
		for _, f := range fs {
			b = f(name, b)
		}
		return b
	}
}

const (
	managed   = "managed/managed-settings.json"
	userSet   = "home/.claude/settings.json"
	alphaSet  = "proj-alpha/.claude/settings.json"
	managedOn = `"allowManagedPermissionRulesOnly": false,`
)

func userActive(t testing.TB, edit func(string, []byte) []byte) []string {
	t.Helper()
	return active(run(t, load(t, edit)), ctxID(""))
}

func TestAllowListsMergeUnlessManagedOnly(t *testing.T) {
	managedAllow := patch(managed, managedOn, managedOn+`"allowedMcpServers":[{"serverName":"corp-search"}],`)
	userAllow := patch(userSet, `"enableAllProjectMcpServers": false,`,
		`"enableAllProjectMcpServers": false, "allowedMcpServers":[{"serverName":"filesystem"}],`)

	// A managed allow list alone: only what it names.
	if got := userActive(t, managedAllow); !slices.Equal(got, []string{"corp-search"}) {
		t.Errorf("managed allow list alone: %v", got)
	}
	// Without allowManagedMcpServersOnly the user's own allow list widens it.
	if got := userActive(t, chain(managedAllow, userAllow)); !slices.Equal(got, []string{"corp-search", "filesystem"}) {
		t.Errorf("allow lists merge: %v", got)
	}
	// With it, only the managed list counts.
	only := patch(managed, managedOn, managedOn+`"allowManagedMcpServersOnly": true,`)
	if got := userActive(t, chain(managedAllow, userAllow, only)); !slices.Equal(got, []string{"corp-search"}) {
		t.Errorf("managed-only: %v", got)
	}
	// The flag is also read when it is written as a string.
	onlyStr := patch(managed, managedOn, managedOn+`"allowManagedMcpServersOnly": "true",`)
	if got := userActive(t, chain(managedAllow, userAllow, onlyStr)); !slices.Equal(got, []string{"corp-search"}) {
		t.Errorf("managed-only as a string: %v", got)
	}
}

func TestEmptyAllowListAllowsNothing(t *testing.T) {
	got := userActive(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[],`))
	if len(got) != 0 {
		t.Errorf("an empty allow list is a lockdown: %v", got)
	}
}

func TestDenyListsMergeFromEveryScopeThatApplies(t *testing.T) {
	// The user's own deny list.
	userDeny := patch(userSet, `"enableAllProjectMcpServers": false,`,
		`"enableAllProjectMcpServers": false, "deniedMcpServers":[{"serverName":"wiki"}],`)
	got := userActive(t, userDeny)
	if slices.Contains(got, "wiki") || !slices.Contains(got, "calendar") {
		t.Errorf("user deny list: %v", got)
	}
	// A project deny list applies to that project's servers only.
	alphaDeny := patch(alphaSet, `"defaultMode": "bypassPermissions"`, `"defaultMode": "bypassPermissions"},"deniedMcpServers":[{"serverName":"alpha-db"},{"serverName":"corp-search"}],"x":{"y":0`)
	c := run(t, load(t, alphaDeny))
	if got := active(c, ctxID("~fixture/proj-alpha")); slices.Contains(got, "alpha-db") || !slices.Contains(got, "alpha-local") {
		t.Errorf("alpha active %v: alpha-db is denied by its own project", got)
	}
	if !slices.Contains(active(c, ctxID("")), "corp-search") {
		t.Error("a project's deny list does not reach the user context")
	}
}

func TestEnableAllProjectServersWrittenAsString(t *testing.T) {
	c := run(t, load(t, patch(userSet, `"enableAllProjectMcpServers": false`, `"enableAllProjectMcpServers": "true"`)))
	if got := active(c, ctxID("~fixture/proj-gamma")); !slices.Equal(got, []string{"gamma-remote"}) {
		t.Errorf("the riskier reading wins for a string true: %v", got)
	}
	c = run(t, load(t, patch(userSet, `"enableAllProjectMcpServers": false`, `"enableAllProjectMcpServers": true`)))
	if got := active(c, ctxID("~fixture/proj-gamma")); !slices.Equal(got, []string{"gamma-remote"}) {
		t.Errorf("a real true: %v", got)
	}
	c = run(t, load(t, patch(userSet, `"enableAllProjectMcpServers": false`, `"enableAllProjectMcpServers": "false"`)))
	if got := active(c, ctxID("~fixture/proj-gamma")); len(got) != 0 {
		t.Errorf("a string false enables nothing: %v", got)
	}
}

func TestAdditionalDirectoriesAreKept(t *testing.T) {
	m := modes(run(t, load(t, nil)))
	if got := m["user."+model.ModeAdditionalDirs]; got != "~/shared-docs" {
		t.Errorf("additionalDirectories %q", got)
	}
}

func TestManyReadingsOfOneServerAreCappedAndReported(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{"gamma-remote":{`)
	for i := 0; i < 30; i++ {
		b.WriteString(`"command":"c` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `",`)
	}
	b.WriteString(`"args":[]}}}`)
	c := run(t, load(t, func(name string, old []byte) []byte {
		if name == "proj-gamma/.mcp.json" {
			return []byte(b.String())
		}
		return old
	}))
	n := 0
	for _, note := range c.notes {
		if note.Rule == "MS-900" && note.Reason == collect.ReasonVariants {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the cap reports itself once, got %d", n)
	}
}

func TestPlainFieldsHoldNoFileText(t *testing.T) {
	c := run(t, load(t, nil))
	collecttest.Check(t, c.recs, c.notes)
	// The same, with hostile text in every value that becomes a name.
	hostile := "a‮ b\n<script>\"'"
	c = run(t, load(t, func(name string, b []byte) []byte {
		s := string(b)
		for _, old := range []string{"alpha-db", "gamma-remote", "wiki", "corp-search", "deploy", "reviewer"} {
			s = strings.ReplaceAll(s, `"`+old+`"`, `"`+strings.ReplaceAll(hostile, `"`, `\"`)+`"`)
		}
		return []byte(strings.ReplaceAll(s, "https://", "ja\\nva\\u202escript://"))
	}))
	collecttest.Check(t, c.recs, c.notes)
}

func TestNoPanicOnTruncatedFiles(t *testing.T) {
	ins := load(t, nil)
	col := claudecode.Collector{}
	for _, in := range ins {
		if !col.Claims(in.File) || in.Text == nil {
			continue
		}
		step := max(1, len(in.Text)/40)
		for n := 0; n <= len(in.Text); n += step {
			cut := in
			cut.Text = in.Text[:n]
			res := collect.Run(col, cut)
			for _, note := range res.Notes {
				if note.Reason == collect.ReasonInternal {
					t.Fatalf("%s cut at %d bytes: the collector failed", in.File.Kind, n)
				}
			}
			collecttest.Check(t, res.Records, res.Notes)
		}
	}
}
