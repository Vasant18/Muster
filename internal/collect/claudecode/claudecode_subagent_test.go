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
	seen := map[string]bool{}
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes["user."+model.ModePermission]; ok {
			seen[v.Raw()] = true
		}
	}
	if !seen["bypassPermissions"] || !seen["default"] {
		t.Errorf("both the settings' mode and the subagent's are candidates: %v", seen)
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
	want := "project." + model.ModePermission + "@" + string(ctxID("~fixture/p1"))
	found := false
	for _, a := range of[*model.Agent](c) {
		if v, ok := a.Modes[want]; ok && v.Raw() == "bypassPermissions" {
			found = true
		}
	}
	if !found {
		t.Errorf("a project subagent's mode is a project-scope mode of that project's context (%s)", want)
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
