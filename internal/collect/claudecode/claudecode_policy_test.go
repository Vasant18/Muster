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

func stateKnown(c census, ctx model.ID) bool {
	return modes(c)[model.ModeMcpState+"@"+string(ctx)] == "known"
}

func shapeNotes(c census, path string) []model.Note {
	var out []model.Note
	for _, n := range c.notes {
		if n.Reason == collect.ReasonShape && n.Path.Raw() == path {
			out = append(out, n)
		}
	}
	return out
}

func TestMalformedAllowListIsNotALockdownAndIsNotKnown(t *testing.T) {
	const managedPath = "/Library/Application Support/ClaudeCode/managed-settings.json"
	for name, repl := range map[string]string{
		"a string":      `"allowedMcpServers":"corp-search",`,
		"a map":         `"allowedMcpServers":{"serverName":"corp-search"},`,
		"a bool":        `"allowedMcpServers":true,`,
		"string items":  `"allowedMcpServers":["corp-search"],`,
		"junk items":    `"allowedMcpServers":[1,null,{"nothing":"here"}],`,
		"no known keys": `"allowedMcpServers":[{}],`,
	} {
		c := run(t, load(t, patch(managed, managedOn, managedOn+repl)))
		got := active(c, ctxID(""))
		if !slices.Contains(got, "calendar") || !slices.Contains(got, "wiki") {
			t.Errorf("%s: a list the collector cannot read must not lock every server out: %v", name, got)
		}
		if stateKnown(c, ctxID("")) {
			t.Errorf("%s: the user context must not be marked known when a filter list is malformed", name)
		}
		if len(shapeNotes(c, managedPath)) == 0 {
			t.Errorf("%s: the malformed list is reported", name)
		}
	}
}

func TestMalformedDenyListIsReportedAndNotKnown(t *testing.T) {
	c := run(t, load(t, patch(userSet, `"enableAllProjectMcpServers": false,`,
		`"enableAllProjectMcpServers": false, "deniedMcpServers":["wiki"],`)))
	if !slices.Contains(active(c, ctxID("")), "wiki") {
		t.Error("a deny list the collector cannot read is not applied: the server stays active")
	}
	if stateKnown(c, ctxID("")) {
		t.Error("not known with an unreadable deny list")
	}
	ns := shapeNotes(c, "/Users/fixture/.claude/settings.json")
	if len(ns) != 1 || ns[0].Pointer.Raw() != "/deniedMcpServers/0" || ns[0].Rule != "MS-901" {
		t.Errorf("the item that is not a map is reported at its place: %+v", ns)
	}
}

func TestAWellFormedFilterKeepsTheContextKnown(t *testing.T) {
	c := run(t, load(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[{"serverName":"corp-search"},{"serverUrl":"https://x.example.test/*"}],`)))
	if !stateKnown(c, ctxID("")) {
		t.Error("a readable filter does not stop the state file from being the whole truth")
	}
	if n := shapeNotes(c, "/Library/Application Support/ClaudeCode/managed-settings.json"); len(n) != 0 {
		t.Errorf("no shape note for a good list: %+v", n)
	}
}

func TestUnreadableSettingsFileMakesTheFilterUnknown(t *testing.T) {
	// The managed settings file does not parse: its deny list is lost, so the
	// census cannot say which servers run.
	c := run(t, load(t, func(name string, b []byte) []byte {
		if name == managed {
			return []byte("{broken")
		}
		return b
	}))
	if stateKnown(c, ctxID("")) {
		t.Error("an unreadable managed file means the server set is not known")
	}
}

func TestAnItemIsReadableOnlyByTheTypeOfItsValue(t *testing.T) {
	const managedPath = "/Library/Application Support/ClaudeCode/managed-settings.json"
	for name, item := range map[string]string{
		"name is a number":        `{"serverName":5}`,
		"name is empty":           `{"serverName":""}`,
		"name is a list":          `{"serverName":["a"]}`,
		"url is a map":            `{"serverUrl":{"x":1}}`,
		"url is empty":            `{"serverUrl":""}`,
		"command is a string":     `{"serverCommand":"npx"}`,
		"command is empty":        `{"serverCommand":[]}`,
		"command holds a map":     `{"serverCommand":["npx",{"a":1}]}`,
		"command holds a list":    `{"serverCommand":[["npx"]]}`,
		"only a null name":        `{"serverName":null}`,
		"name ok but url is junk": `{"serverName":"x","serverUrl":5}`,
	} {
		c := run(t, load(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[`+item+`],`)))
		got := active(c, ctxID(""))
		if !slices.Contains(got, "calendar") {
			t.Errorf("%s: an item the collector cannot read must not lock the servers out: %v", name, got)
		}
		if stateKnown(c, ctxID("")) {
			t.Errorf("%s: not known", name)
		}
		if len(shapeNotes(c, managedPath)) == 0 {
			t.Errorf("%s: reported", name)
		}
	}
	// What is readable stays readable: each of the three forms.
	for name, item := range map[string]string{
		"name":    `{"serverName":"calendar"}`,
		"url":     `{"serverUrl":"https://calendar.example.test/*"}`,
		"command": `{"serverCommand":["npx","-y","x"]}`,
	} {
		c := run(t, load(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[`+item+`],`)))
		if n := shapeNotes(c, managedPath); len(n) != 0 {
			t.Errorf("%s: a good item raises no shape note: %+v", name, n)
		}
		if !stateKnown(c, ctxID("")) {
			t.Errorf("%s: a readable filter keeps the context known", name)
		}
	}
}

func TestOneMalformedItemAmongValidOnesDisablesAllowFiltering(t *testing.T) {
	got := userActive(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[{"serverName":"corp-search"},{"serverName":5}],`))
	if !slices.Contains(got, "calendar") || !slices.Contains(got, "wiki") {
		t.Errorf("the allow set may be smaller than the tool's: the census must not filter by it: %v", got)
	}
	c := run(t, load(t, patch(managed, managedOn, managedOn+`"allowedMcpServers":[{"serverName":"corp-search"},{"serverName":5}],`)))
	if stateKnown(c, ctxID("")) {
		t.Error("not known")
	}
}

func TestValidManagedListWithMalformedUserListDisablesAllowFiltering(t *testing.T) {
	edit := chain(
		patch(managed, managedOn, managedOn+`"allowedMcpServers":[{"serverName":"corp-search"}],`),
		patch(userSet, `"enableAllProjectMcpServers": false,`, `"enableAllProjectMcpServers": false, "allowedMcpServers":"filesystem",`),
	)
	got := userActive(t, edit)
	if !slices.Contains(got, "calendar") || !slices.Contains(got, "filesystem") {
		t.Errorf("a malformed list among the lists that apply: the valid one must not hide servers: %v", got)
	}
	if stateKnown(run(t, load(t, edit)), ctxID("")) {
		t.Error("not known")
	}
	// The managed-only flag makes the user's list not apply at all, so it is
	// not read, and the managed list filters.
	only := chain(edit, patch(managed, managedOn, managedOn+`"allowManagedMcpServersOnly": true,`))
	if got := userActive(t, only); !slices.Equal(got, []string{"corp-search"}) {
		t.Errorf("managed-only ignores the user's list, malformed or not: %v", got)
	}
}
