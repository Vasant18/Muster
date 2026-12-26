package claudecode_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const subagentUser = `---
name: helper
description: Helps.
permissionMode: bypassPermissions
tools: Bash, WebFetch, Write
model: sonnet
mcpServers:
  inline:
    command: npx
    args: ["-y", "inline-pkg@1.0.0"]
hooks:
  PreToolUse:
    - matcher: Bash
      hooks:
        - type: command
          command: ./check.sh
---

Body.
`

func agentBundle(t testing.TB, scope, path, project, doc, settings string) []collect.Input {
	ins := []collect.Input{
		collecttest.Input(t, collecttest.Spec{Path: path, Kind: "claude-code/agent", Scope: scope, User: "fixture", Project: project}, []byte(doc)),
		collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.claude/settings.json", Kind: "claude-code/settings", Scope: "user", User: "fixture"}, []byte(settings)),
	}
	collecttest.Relate(ins)
	return ins
}

func rules(c census) map[string]bool {
	cat, _ := catalog.Builtin()
	r := analysis.Run(analysis.Input{Records: c.recs, Notes: c.notes, Catalog: cat})
	out := map[string]bool{}
	for _, f := range r.Findings {
		out[f.Rule] = true
	}
	return out
}

func TestSubagentPermissionModeReachesTheAgent(t *testing.T) {
	// The user's own settings are strict; the subagent definition is not.
	// The agent can run as the subagent, so the census says bypass.
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/helper.md", "", subagentUser, `{"permissions":{"defaultMode":"default"}}`))
	seen := map[string]string{}
	for _, a := range of[*model.Agent](c) {
		for k, v := range a.Modes {
			seen[k] = v.Raw()
		}
	}
	if seen["user."+model.ModePermission] != "default" || seen["user."+model.ModeSubagentPermission] != "bypassPermissions" {
		t.Errorf("the settings' mode and the subagent's are separate candidates: %v", seen)
	}
	if !rules(c)["MS-030"] {
		t.Errorf("a subagent that runs without asking raises MS-030: %v", rules(c))
	}
}

func TestAStricterSubagentDoesNotHideALooserSetting(t *testing.T) {
	doc := "---\nname: calm\npermissionMode: plan\n---\nBody.\n"
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/calm.md", "", doc, `{"permissions":{"defaultMode":"bypassPermissions"}}`))
	if !rules(c)["MS-030"] {
		t.Errorf("the settings' bypass mode still counts: %v", rules(c))
	}
}

func TestSubagentToolsAreKept(t *testing.T) {
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/helper.md", "", subagentUser, `{}`))
	found := false
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes["user."+model.ModeSubagentTools]; ok {
			found = v.Raw() == "helper: Bash, WebFetch, Write"
		}
	}
	if !found {
		t.Error("the subagent's tool list is recorded with its name")
	}
}

func TestSubagentInlineServersAndHooksAreRecorded(t *testing.T) {
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/helper.md", "", subagentUser, `{}`))
	if got := declared(c, ctxID("")); !slices.Contains(got, "inline") {
		t.Errorf("an inline server is declared: %v", got)
	}
	if got := active(c, ctxID("")); !slices.Contains(got, "inline") {
		t.Errorf("and active while the subagent runs: %v", got)
	}
	hooks := of[*model.Hook](c)
	if len(hooks) != 1 || hooks[0].Command.Raw() != "./check.sh" || hooks[0].Scope != model.ScopeUser {
		t.Errorf("hooks %+v", hooks)
	}
	if s := servers(c)["inline"]; s == nil || s.Pin != model.PinExact {
		t.Errorf("inline server %+v", s)
	}
}

func TestProjectSubagentModeIsScopedToItsProject(t *testing.T) {
	c := run(t, agentBundle(t, "project", "/Users/fixture/p1/.claude/agents/helper.md", "", subagentUser, `{}`))
	want := "project." + model.ModeSubagentPermission + "@" + string(ctxID("~fixture/p1"))
	found := false
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes[want]; ok && v.Raw() == "bypassPermissions" {
			found = true
		}
	}
	if !found {
		t.Errorf("a project subagent's mode is a project-scope subagent mode of that project's context (%s)", want)
	}
}

func TestSubagentShapes(t *testing.T) {
	for name, doc := range map[string]string{
		"mcpServers is a string": "---\nname: a\nmcpServers: ./servers.json\n---\n",
		"hooks is a string":      "---\nname: a\nhooks: ./hooks.json\n---\n",
		"hooks is a list":        "---\nname: a\nhooks:\n  - x\n---\n",
		"tools is a map":         "---\nname: a\ntools:\n  x: 1\n---\n",
		"permissionMode a list":  "---\nname: a\npermissionMode:\n  - plan\n---\n",
	} {
		c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/a.md", "", doc, `{}`))
		got := false
		for _, n := range c.notes {
			got = got || n.Reason == collect.ReasonShape
		}
		if !got {
			t.Errorf("%s: a value the collector cannot read is reported", name)
		}
		collecttest.Check(t, c.recs, c.notes)
	}
	// A list of server names refers to servers defined elsewhere: nothing to read, nothing to report.
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/a.md", "", "---\nname: a\nmcpServers:\n  - github\n  - slack\n---\n", `{}`))
	for _, n := range c.notes {
		if n.Reason == collect.ReasonShape {
			t.Errorf("names of servers defined elsewhere are fine: %+v", n)
		}
	}
}

func TestSubagentServerListForms(t *testing.T) {
	doc := "---\nname: a\nmcpServers:\n  - github\n  - inline2:\n      command: node\n      args: [x.js]\n  - 5\n---\n"
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/a.md", "", doc, `{}`))
	if got := declared(c, ctxID("")); !slices.Equal(got, []string{"inline2"}) {
		t.Errorf("a name refers to a server defined elsewhere; a map is an inline definition: %v", got)
	}
	shape := 0
	for _, n := range c.notes {
		if n.Reason == collect.ReasonShape {
			shape++
			if n.Pointer.Raw() != "/mcpServers/2" {
				t.Errorf("only the number is reported, at its place: %+v", n)
			}
		}
	}
	if shape != 1 {
		t.Errorf("one shape note, got %d", shape)
	}
}

func modeSeen(c census, key string) (string, bool) {
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes[key]; ok {
			return v.Raw(), true
		}
	}
	return "", false
}

func TestSubagentModeKeyFollowsItsTools(t *testing.T) {
	for name, tc := range map[string]struct {
		tools string
		key   string
	}{
		"no tools list inherits everything": {"", model.ModeSubagentPermission},
		"a shell tool":                      {"tools: Read, Bash(git:*)\n", model.ModeSubagentPermission},
		"a write tool":                      {"tools: Read, Edit\n", model.ModeSubagentPermission},
		"an mcp tool the catalogue lacks":   {"tools: Read, mcp__x__y\n", model.ModeSubagentPermission},
		"a tool nobody knows":               {"tools: Read, Mystery\n", model.ModeSubagentPermission},
		"read-only tools only":              {"tools: Read, Grep, Glob, LS\n", model.ModeSubagentPermissionReadOnly},
		"read-only as a list":               {"tools:\n  - Read\n  - Grep\n", model.ModeSubagentPermissionReadOnly},
	} {
		doc := "---\nname: s\npermissionMode: bypassPermissions\n" + tc.tools + "---\nBody.\n"
		c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/s.md", "", doc, `{}`))
		if v, ok := modeSeen(c, "user."+tc.key); !ok || v != "bypassPermissions" {
			t.Errorf("%s: want key %s, modes %v", name, tc.key, modes(c))
		}
		other := model.ModeSubagentPermission
		if tc.key == other {
			other = model.ModeSubagentPermissionReadOnly
		}
		if _, ok := modeSeen(c, "user."+other); ok {
			t.Errorf("%s: only one of the two keys is set", name)
		}
	}
}

func TestSubagentModesAgainstTheSettings(t *testing.T) {
	// (a) user settings bypass, project subagent plan or dontAsk: MS-030 still fires for the project.
	for _, mode := range []string{"plan", "dontAsk"} {
		doc := "---\nname: calm\npermissionMode: " + mode + "\n---\nBody.\n"
		ins := agentBundle(t, "project", "/Users/fixture/p1/.claude/agents/calm.md", "", doc, `{"permissions":{"defaultMode":"bypassPermissions"}}`)
		ins = append(ins, collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.claude.json", Kind: "claude-code/state", Scope: "user", User: "fixture"},
			[]byte(`{"projects":{"/Users/fixture/p1":{}}}`)))
		collecttest.Relate(ins)
		c := run(t, ins)
		if !hasFinding(c, "MS-030", ctxID("~fixture/p1")) {
			t.Errorf("(a) %s: MS-030 for the project context is missed (%v)", mode, rules(c))
		}
	}
	// (b) a project subagent that can write or run code declares bypass or auto.
	for _, mode := range []string{"bypassPermissions", "auto"} {
		doc := "---\nname: loud\npermissionMode: " + mode + "\ntools: Read, Write, Bash\n---\nBody.\n"
		c := run(t, agentBundle(t, "project", "/Users/fixture/p1/.claude/agents/loud.md", "", doc, `{"permissions":{"defaultMode":"default"}}`))
		if !hasFinding(c, "MS-030", ctxID("~fixture/p1")) {
			t.Errorf("(b) %s: MS-030 missed", mode)
		}
		if !hasFindingAt(c, "MS-033", ctxID("~fixture/p1"), model.High) {
			t.Errorf("(b) %s: MS-033 at high missed", mode)
		}
	}
	// (c) the same for a subagent limited to read-only tools: the lower severity.
	doc := "---\nname: quiet\npermissionMode: bypassPermissions\ntools: Read, Grep\n---\nBody.\n"
	c := run(t, agentBundle(t, "project", "/Users/fixture/p1/.claude/agents/quiet.md", "", doc, `{"permissions":{"defaultMode":"default"}}`))
	if hasFinding(c, "MS-030", ctxID("~fixture/p1")) {
		t.Error("(c) a read-only subagent does not raise MS-030")
	}
	if !hasFindingAt(c, "MS-033", ctxID("~fixture/p1"), model.Info) {
		t.Error("(c) MS-033 at info missed")
	}
}

func hasFinding(c census, rule string, subject model.ID) bool {
	return hasFindingAt(c, rule, subject, -1)
}

func hasFindingAt(c census, rule string, subject model.ID, sev model.Severity) bool {
	cat, _ := catalog.Builtin()
	r := analysis.Run(analysis.Input{Records: c.recs, Notes: c.notes, Catalog: cat})
	for _, f := range r.Findings {
		if f.Rule == rule && f.Subject == subject && (sev < 0 || f.Severity == sev) {
			return true
		}
	}
	return false
}

func TestSubagentToolsThatCannotBeReadMeanEveryTool(t *testing.T) {
	for name, tools := range map[string]string{
		"empty string":     "tools: \"\"\n",
		"blank string":     "tools: \"   \"\n",
		"empty list":       "tools: []\n",
		"empty map":        "tools: {}\n",
		"null":             "tools: null\n",
		"a map in a list":  "tools: [1, {}]\n",
		"a null in a list": "tools:\n  - Read\n  - null\n",
		"a list in a list": "tools: [Read, [Bash]]\n",
		"only blanks":      "tools: [\"\", \" \"]\n",
	} {
		doc := "---\nname: s\npermissionMode: bypassPermissions\n" + tools + "---\nBody.\n"
		c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/s.md", "", doc, `{}`))
		if v, ok := modeSeen(c, "user."+model.ModeSubagentPermission); !ok || v != "bypassPermissions" {
			t.Errorf("%s: a tools key with nothing readable means every tool, so the acting key: %v", name, modes(c))
		}
	}
	// Tools that are read and read-only stay read-only, whatever else is written beside them.
	doc := "---\nname: s\npermissionMode: bypassPermissions\ntools: [Read, Grep]\ntools: [Glob]\n---\nBody.\n"
	c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/s.md", "", doc, `{}`))
	if _, ok := modeSeen(c, "user."+model.ModeSubagentPermissionReadOnly); !ok {
		t.Errorf("two tools keys with read-only tools only: %v", modes(c))
	}
	// A second tools key that can act makes the subagent acting.
	doc = "---\nname: s\npermissionMode: bypassPermissions\ntools: [Read]\ntools: [Bash]\n---\nBody.\n"
	c = run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/s.md", "", doc, `{}`))
	if _, ok := modeSeen(c, "user."+model.ModeSubagentPermission); !ok {
		t.Errorf("every tools key counts: %v", modes(c))
	}
}

func TestAnUnknownSubagentPermissionModeIsNoted(t *testing.T) {
	for mode, want := range map[string]bool{
		"default": false, "acceptEdits": false, "plan": false, "dontAsk": false, "bypassPermissions": false, "auto": false,
		"BYPASSPERMISSIONS": false, // analysis reads a loosening value without case
		"totallyNew":        true, "DONTASK": true, "": true,
	} {
		doc := "---\nname: s\npermissionMode: \"" + mode + "\"\n---\nBody.\n"
		c := run(t, agentBundle(t, "user", "/Users/fixture/.claude/agents/s.md", "", doc, `{}`))
		got := false
		for _, n := range c.notes {
			if n.Reason == collect.ReasonUnknownValue && n.Pointer.Raw() == "/permissionMode" && n.Rule == "MS-901" {
				got = true
			}
		}
		if got != want {
			t.Errorf("mode %q: unknown-value note %v, want %v", mode, got, want)
		}
	}
}
