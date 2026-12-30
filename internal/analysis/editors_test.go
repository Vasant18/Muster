package analysis

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// The rules and modes of the seven editors are tested with records built
// here: no editor collector is needed.

func editor(b *bld, tool string, modes map[string]string) (*model.Agent, *model.Context) {
	a := b.agent(tool, model.CodingAgent, "alice", modes)
	c := b.ctx(a, "", "")
	known(a, c)
	return a, c
}

func editorProject(b *bld, a *model.Agent) *model.Context {
	c := b.ctx(a, "/home/alice/proj", "")
	known(a, c)
	return c
}

func (b *bld) agentOf(c *model.Context) *model.Agent {
	for _, r := range b.recs {
		if a, ok := r.(*model.Agent); ok && a.ID == c.Agent {
			return a
		}
	}
	return nil
}

func ranked(p *model.Permission, rank int) *model.Permission { p.Rank = rank; return p }

func findings(r Result, rule string) []model.Finding {
	var out []model.Finding
	for _, f := range r.Findings {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func severities(r Result, rule string) []string {
	var out []string
	for _, f := range findings(r, rule) {
		out = append(out, f.Severity.Name())
	}
	slices.Sort(out)
	return out
}

// builtin is the autonomy of the agent's own tool class in one context.
func builtin(r Result, a *model.Agent, c *model.Context, class model.Class) model.Autonomy {
	var got model.Autonomy
	for _, cp := range r.Capabilities {
		if cp.Context == c.ID && cp.Class == class && slices.Contains(cp.DerivedFrom, a.ID) {
			got = cp.Autonomy
		}
	}
	return got
}

func TestRankDecidesWhichLayerWins(t *testing.T) {
	for _, tc := range []struct {
		name string
		mk   func(b *bld, user, proj *model.Context)
		want model.Autonomy
	}{
		{"a higher layer denies what a lower allows", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 3)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Deny},
		{"a higher layer allows what a lower denies", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 3)
			ranked(b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec"), 1)
		}, model.Autonomous},
		{"without ranks a deny anywhere wins", func(b *bld, u, p *model.Context) {
			b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec")
			b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec")
		}, model.Deny},
		{"an unranked deny beats a ranked allow", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 3)
			b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec")
		}, model.Deny},
		{"inside one layer deny beats allow", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 2)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 2)
		}, model.Deny},
		{"inside one layer ask beats allow", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 2)
			ranked(b.perm(u, model.ScopeUser, model.DecisionAsk, "Exec"), 2)
		}, model.Ask},
		{"a layer that is not in the bundle leaves a lower allow standing", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Autonomous},
		{"a higher ask over a lower allow asks", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAsk, "Exec"), 3)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Ask},
		{"a rule for another tool does not count", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Write"), 3)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Autonomous},
		{"a rank that is not positive is no order", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), -1)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Deny},
		{"a deny with a specifier is not a deny of the tool", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec(rm -rf)"), 3)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, model.Autonomous},
	} {
		b := &bld{}
		a, u := editor(b, "windsurf", nil)
		p := editorProject(b, a)
		tc.mk(b, u, p)
		if got := builtin(b.run(), a, p, model.ExecuteCode); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRankOrderDoesNotDependOnRecordOrder(t *testing.T) {
	var outs []string
	for _, rev := range []bool{false, true} {
		b := &bld{}
		a, u := editor(b, "windsurf", nil)
		p := editorProject(b, a)
		add := []func(){
			func() { ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 3) },
			func() { ranked(b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec"), 1) },
			func() { ranked(b.perm(p, model.ScopeLocal, model.DecisionAsk, "Exec"), 2) },
		}
		if rev {
			slices.Reverse(add)
		}
		for _, f := range add {
			f()
		}
		outs = append(outs, string(builtin(b.run(), a, p, model.ExecuteCode)))
	}
	if outs[0] != outs[1] || outs[0] != string(model.Autonomous) {
		t.Errorf("record order changed the outcome: %v", outs)
	}
}

func TestEditorApproveEverythingModes(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		modes      map[string]string
		fires      bool
		exec       model.Autonomy
	}{
		{"windsurf dangerous", "windsurf", map[string]string{"user.permission_mode": "dangerous"}, true, model.Autonomous},
		{"windsurf dangerous, other case", "windsurf", map[string]string{"user.permission_mode": "Dangerous"}, true, model.Autonomous},
		{"windsurf normal", "windsurf", map[string]string{"user.permission_mode": "normal"}, false, model.Ask},
		{"windsurf smart", "windsurf", map[string]string{"user.permission_mode": "smart"}, false, model.Ask},
		{"windsurf accept-edits runs no command unasked", "windsurf", map[string]string{"user.permission_mode": "accept-edits"}, false, model.Ask},
		{"windsurf bypass of local tools", "windsurf", map[string]string{"user.local_tools_bypass": "true"}, true, model.Autonomous},
		{"windsurf bypass of local tools is off", "windsurf", map[string]string{"user.local_tools_bypass": "false"}, false, model.Ask},
		{"windsurf bypass set by managed settings", "windsurf", map[string]string{"managed.local_tools_bypass": "true"}, true, model.Autonomous},
		{"zed default allow", "zed", map[string]string{"user.tool_permission_default": "allow"}, true, model.Autonomous},
		{"zed default confirm", "zed", map[string]string{"user.tool_permission_default": "confirm"}, false, model.Ask},
		{"zed default deny", "zed", map[string]string{"user.tool_permission_default": "deny"}, false, model.Deny},
		{"zed default a value it does not know", "zed", map[string]string{"user.tool_permission_default": "yes please"}, true, model.Autonomous},
		{"zed default not written", "zed", nil, false, model.Ask},
		{"goose auto", "goose", map[string]string{"user.permission_mode": "auto"}, true, model.Autonomous},
		{"goose auto, as the default", "goose", map[string]string{"user.permission_mode": "auto", "user.permission_mode_source": "default"}, true, model.Autonomous},
		{"goose approve", "goose", map[string]string{"user.permission_mode": "approve"}, false, model.Ask},
		{"goose smart_approve", "goose", map[string]string{"user.permission_mode": "smart_approve"}, false, model.Ask},
		{"goose chat", "goose", map[string]string{"user.permission_mode": "chat"}, false, model.Ask},
	} {
		b := &bld{}
		a, c := editor(b, tc.tool, tc.modes)
		r := b.run()
		if got := len(findings(r, "MS-030")) > 0; got != tc.fires {
			t.Errorf("%s: MS-030 fired = %v", tc.name, got)
		}
		class := model.ExecuteCode
		if tc.tool == "goose" {
			class = model.ExecuteCode // the developer extension
		}
		if got := builtin(r, a, c, class); got != tc.exec {
			t.Errorf("%s: a command runs %q, want %q", tc.name, got, tc.exec)
		}
	}
}

func TestGooseWithoutAModeRunsUnasked(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "goose", nil)
	r := b.run()
	if got := builtin(r, a, c, model.ExecuteCode); got != model.Autonomous {
		t.Errorf("a command runs %q: the product's own default is auto", got)
	}
}

func TestWindsurfAcceptEditsLetsEditsRun(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "windsurf", map[string]string{"user.permission_mode": "accept-edits"})
	r := b.run()
	if got := builtin(r, a, c, model.WriteData); got != model.Autonomous {
		t.Errorf("an edit runs %q under accept-edits", got)
	}
	if got := builtin(r, a, c, model.ExecuteCode); got != model.Ask {
		t.Errorf("a command runs %q under accept-edits", got)
	}
}

func TestProjectFileCannotSetUserOnlyModes(t *testing.T) {
	for _, tc := range []struct {
		name string
		key  string
		val  string
		want []string
	}{
		{"dangerous is ignored there", "project.permission_mode", "dangerous", []string{"info"}},
		{"bypass of local tools is ignored there", "project.local_tools_bypass", "true", []string{"info"}},
		{"bypass of local tools set false", "project.local_tools_bypass", "false", nil},
		{"a local layer is a project file too", "local.permission_mode", "dangerous", []string{"info"}},
	} {
		b := &bld{}
		a, _ := editor(b, "windsurf", nil)
		p := editorProject(b, a)
		a.Modes[tc.key+"@"+string(p.ID)] = model.T(tc.val)
		r := b.run()
		if got := severities(r, "MS-033"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: MS-033 %v, want %v", tc.name, got, tc.want)
		}
		if len(findings(r, "MS-030")) > 0 {
			t.Errorf("%s: MS-030 fired for a value the product ignores", tc.name)
		}
		if got := builtin(r, a, p, model.ExecuteCode); got != model.Ask {
			t.Errorf("%s: a command runs %q", tc.name, got)
		}
	}
}

// Zed reads a project file's settings as applied.
func TestZedProjectDefaultAllowIsAppliedAndReported(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "zed", map[string]string{"user.tool_permission_default": "confirm"})
	p := editorProject(b, a)
	a.Modes["project.tool_permission_default@"+string(p.ID)] = model.T("allow")
	r := b.run()
	if got := builtin(r, a, p, model.ExecuteCode); got != model.Autonomous {
		t.Errorf("a command in the project runs %q", got)
	}
	if got := severities(r, "MS-033"); !slices.Equal(got, []string{"high"}) {
		t.Errorf("MS-033 %v", got)
	}
	if len(findings(r, "MS-030")) == 0 {
		t.Error("MS-030 did not fire")
	}
}

func TestServerWideAllowIsTrust(t *testing.T) {
	for _, tc := range []struct {
		tool, rule string
		d          model.Decision
		want       bool
	}{
		{"cline", "mcp__db__*", model.DecisionAllow, true},
		{"roo", "mcp__db__*", model.DecisionAllow, true},
		{"windsurf", "mcp__*", model.DecisionAllow, true},
		{"windsurf", "mcp__db", model.DecisionAllow, true},
		{"zed", "mcp:db:*", model.DecisionAllow, true},
		{"zed", "mcp:db", model.DecisionAllow, true},
		{"cline", "mcp__db__run_query", model.DecisionAllow, false},
		{"cline", "mcp__db__run_*", model.DecisionAllow, false},
		{"zed", "mcp:db:run_query", model.DecisionAllow, false},
		{"cline", "mcp__db__*", model.DecisionDeny, false},
		{"cline", "mcp__db__*", model.DecisionAsk, false},
		{"windsurf", "Exec", model.DecisionAllow, false},
		// the other tools keep their own findings
		{"claude-code", "mcp__db__*", model.DecisionAllow, false},
		{"claude-code", "mcp__db", model.DecisionAllow, false},
	} {
		b := &bld{}
		_, c := editor(b, tc.tool, nil)
		b.perm(c, model.ScopeUser, tc.d, tc.rule)
		if got := len(findings(b.run(), "MS-024")) > 0; got != tc.want {
			t.Errorf("%s %s %s: MS-024 fired = %v", tc.tool, tc.d, tc.rule, got)
		}
	}
}

func TestAllowAllRulesOfTheEditors(t *testing.T) {
	for _, tc := range []struct {
		tool, rule string
		want       bool
	}{
		{"windsurf", "Exec", true},
		{"windsurf", "Exec(*)", true},
		{"windsurf", "Exec(:*)", true},
		{"windsurf", "Exec(python)", true},
		{"windsurf", "Exec(curl https://example.test)", true},
		{"windsurf", "Fetch(*)", true},
		{"windsurf", "Fetch", true},
		{"windsurf", "mcp__*", true},
		{"windsurf", "Exec(git status)", false},
		{"windsurf", "Exec(npm test)", false},
		{"windsurf", "Fetch(https://docs.example.test/*)", false},
		{"windsurf", "Read(src/**)", false},
		{"windsurf", "Write(*)", false},
		{"roo", "Exec(*)", true},
		{"roo", "Exec(node)", true},
		{"roo", "Exec(npm test)", false},
		{"zed", "terminal", true},
		{"zed", "terminal(*)", true},
		{"zed", "terminal(bash)", true},
		{"zed", "terminal(cargo build)", false},
		{"zed", "edit_file", false},
		{"goose", "developer__shell", true},
		{"goose", "developer__shell(ls)", false},
	} {
		b := &bld{}
		_, c := editor(b, tc.tool, nil)
		b.perm(c, model.ScopeUser, model.DecisionAllow, tc.rule)
		if got := len(findings(b.run(), "MS-031")) > 0; got != tc.want {
			t.Errorf("%s %s: MS-031 fired = %v", tc.tool, tc.rule, got)
		}
	}
	// A deny or an ask of the same rule is no finding.
	for _, d := range []model.Decision{model.DecisionDeny, model.DecisionAsk} {
		b := &bld{}
		_, c := editor(b, "windsurf", nil)
		b.perm(c, model.ScopeUser, d, "Exec")
		if len(findings(b.run(), "MS-031")) > 0 {
			t.Errorf("%s of Exec raised MS-031", d)
		}
	}
}

func TestProjectLayerLoosening(t *testing.T) {
	// A project allow-all that no higher layer takes back is high; one that a
	// higher layer denies is only worth a note.
	for _, tc := range []struct {
		name string
		mk   func(b *bld, u, p *model.Context)
		want []string
	}{
		{"alone", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, []string{"high"}},
		{"outranked by a user deny", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 3)
		}, []string{"info"}},
		{"outranked by a user ask", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionAsk, "Exec"), 3)
		}, []string{"info"}},
		{"a user deny that ranks below it does not matter", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 3)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 1)
		}, []string{"high"}},
		{"a deny without ranks is not an order", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec")
		}, []string{"high"}},
		{"a deny for another tool", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Write"), 3)
		}, []string{"high"}},
		{"a deny that applies to another project only", func(b *bld, u, p *model.Context) {
			a := b.agentOf(u)
			other := b.ctx(a, "/home/alice/other", "")
			known(a, other)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(other, model.ScopeLocal, model.DecisionDeny, "Exec"), 3)
		}, []string{"high"}},
		{"a project allow without a rank is not outranked", func(b *bld, u, p *model.Context) {
			b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec")
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 3)
		}, []string{"high"}},
		{"a deny of some commands does not outrank an allow of all", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec(rm -rf)"), 3)
		}, []string{"high"}},
		{"a deny in the same layer wins", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec"), 1)
		}, []string{"info"}},
		{"a higher allow takes nothing back", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 3)
		}, []string{"high"}},
		{"a higher deny in the same project", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(p, model.ScopeLocal, model.DecisionDeny, "Exec"), 2)
		}, []string{"info"}},
		{"the highest deny counts", func(b *bld, u, p *model.Context) {
			ranked(b.perm(p, model.ScopeLocal, model.DecisionAllow, "Exec"), 2)
			ranked(b.perm(p, model.ScopeProject, model.DecisionDeny, "Exec"), 1)
			ranked(b.perm(u, model.ScopeUser, model.DecisionDeny, "Exec"), 3)
		}, []string{"info"}},
		{"a deny in one project does not speak for another", func(b *bld, u, p *model.Context) {
			a := b.agentOf(u)
			other := b.ctx(a, "/home/alice/other", "")
			known(a, other)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(p, model.ScopeLocal, model.DecisionDeny, "Exec"), 2)
			ranked(b.perm(other, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
		}, []string{"high", "info"}},
		{"a deny of another editor's user layer", func(b *bld, u, p *model.Context) {
			other := b.agent("cline", model.CodingAgent, "alice", nil)
			oc := b.ctx(other, "", "")
			known(other, oc)
			ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec"), 1)
			ranked(b.perm(oc, model.ScopeUser, model.DecisionDeny, "Exec"), 3)
		}, []string{"high"}},
		{"user layer allow is no project finding", func(b *bld, u, p *model.Context) {
			ranked(b.perm(u, model.ScopeUser, model.DecisionAllow, "Exec"), 3)
		}, nil},
	} {
		b := &bld{}
		a, u := editor(b, "windsurf", nil)
		_ = a
		p := editorProject(b, a)
		tc.mk(b, u, p)
		if got := severities(b.run(), "MS-033"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: MS-033 %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestServerAddedByAProjectFile(t *testing.T) {
	for _, tc := range []struct {
		name string
		tool string
		mk   func(b *bld, u, p *model.Context)
		want []string
	}{
		{"a project adds a server", "zed", func(b *bld, u, p *model.Context) {
			b.stdio(p, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
		}, []string{"high"}},
		{"a remote server too", "roo", func(b *bld, u, p *model.Context) {
			b.remote(p, "db", "https", "mcp.example.test", model.AuthHeader)
		}, []string{"high"}},
		{"the user has it already", "zed", func(b *bld, u, p *model.Context) {
			s := b.stdio(u, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
			p.Servers, p.ActiveServers = []model.ID{s.ID}, []model.ID{s.ID}
		}, nil},
		{"a server the project file turned off", "zed", func(b *bld, u, p *model.Context) {
			s := b.stdio(p, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
			p.ActiveServers = slices.DeleteFunc(p.ActiveServers, func(id model.ID) bool { return id == s.ID })
		}, nil},
		{"a user server alone", "zed", func(b *bld, u, p *model.Context) {
			b.stdio(u, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
		}, nil},
		{"another tool's project servers are not this finding", "claude-code", func(b *bld, u, p *model.Context) {
			b.stdio(p, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
		}, nil},
	} {
		b := &bld{}
		a, u := editor(b, tc.tool, nil)
		p := editorProject(b, a)
		tc.mk(b, u, p)
		if got := severities(b.run(), "MS-033"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: MS-033 %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPreApprovedTools(t *testing.T) {
	fs := "@modelcontextprotocol/server-filesystem@1.0.0"
	type setup func(b *bld, c *model.Context)
	db := func(b *bld, c *model.Context) {
		b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	}
	files := func(b *bld, c *model.Context) { b.stdio(c, "files", "npx", []string{"-y", fs}, fs, model.PinExact) }
	for _, tc := range []struct {
		name  string
		tool  string
		setup setup
		rules []string
		deny  []string
		want  []string
	}{
		{"cline autoApprove of an unknown tool", "cline", db, []string{"mcp__db__run_query"}, nil, []string{"medium"}},
		{"roo alwaysAllow *", "roo", db, []string{"mcp__db__*"}, nil, []string{"medium"}},
		{"zed allow of one tool", "zed", db, []string{"mcp:db:run_query"}, nil, []string{"medium"}},
		{"windsurf allow of one tool", "windsurf", db, []string{"mcp__db__run_query"}, nil, []string{"medium"}},
		{"jetbrains IDE tools, server not described in files", "jetbrains-ai", nil, []string{"mcp__idea__execute_terminal_command"}, nil, []string{"medium"}},
		{"a catalogued tool that writes", "cline", files, []string{"mcp__files__write_file"}, nil, []string{"medium"}},
		{"everything of a server that writes is high", "roo", files, []string{"mcp__files__*"}, nil, []string{"high"}},
		{"everything of a remote server is high", "roo", func(b *bld, c *model.Context) { b.remote(c, "db", "https", "mcp.example.test", model.AuthHeader) }, []string{"mcp__db__*"}, nil, []string{"high"}},
		{"a read-only tool and an unlisted one", "cline", files, []string{"mcp__files__read_file", "mcp__files__nope"}, nil, []string{"medium"}},
		{"catalogued read-only tools only", "cline", files, []string{"mcp__files__read_file", "mcp__files__list_directory", "mcp__files__list_allowed_directories"}, nil, nil},
		{"no tools at all", "cline", db, nil, nil, nil},
		{"a deny entry", "cline", db, nil, []string{"mcp__db__run_query"}, nil},
		{"an ask entry is no approval", "cline", db, nil, nil, nil},
		{"another tool's permissions are not this rule", "claude-code", db, []string{"mcp__db__run_query"}, nil, nil},
		{"a rule that is not a server tool", "cline", db, []string{"Exec(git status)"}, nil, nil},
	} {
		b := &bld{}
		_, c := editor(b, tc.tool, nil)
		if tc.setup != nil {
			tc.setup(b, c)
		}
		for _, r := range tc.rules {
			b.perm(c, model.ScopeUser, model.DecisionAllow, r)
		}
		for _, r := range tc.deny {
			b.perm(c, model.ScopeUser, model.DecisionDeny, r)
		}
		if tc.name == "an ask entry is no approval" {
			b.perm(c, model.ScopeUser, model.DecisionAsk, "mcp__db__run_query")
		}
		if got := severities(b.run(), "MS-025"); !slices.Equal(got, tc.want) {
			t.Errorf("%s: MS-025 %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPreApprovedToolsOfADisabledServer(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "cline", nil)
	s := b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	c.ActiveServers = nil // collected, and the file turns it off
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__db__run_query")
	if got := severities(b.run(), "MS-025"); got != nil {
		t.Errorf("a disabled server: MS-025 %v", got)
	}
	// With the server on, the same record fires.
	c.ActiveServers = []model.ID{s.ID}
	if got := severities(b.run(), "MS-025"); !slices.Equal(got, []string{"medium"}) {
		t.Errorf("an enabled server: MS-025 %v", got)
	}
	_ = a
}

func TestPreApprovedToolsAreCountedAndOnlyFiveAreNamed(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	for i := range 12 {
		b.perm(c, model.ScopeUser, model.DecisionAllow, fmt.Sprintf("mcp__db__tool_%02d", i))
	}
	fs := findings(b.run(), "MS-025")
	if len(fs) != 1 {
		t.Fatalf("%d findings, want one per server and layer", len(fs))
	}
	e := fs[0].Explanation.Raw()
	if !strings.Contains(e, "12 tools") || !strings.Contains(e, "tool_00") || !strings.Contains(e, "tool_04") || strings.Contains(e, "tool_05") || !strings.Contains(e, "7 more") {
		t.Errorf("explanation %q", e)
	}
	if len(fs[0].Evidence) == 0 {
		t.Error("no evidence")
	}
}

func TestPreApprovedToolsOverTheLimitAreEverything(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "roo", nil)
	b.remote(c, "db", "https", "mcp.example.test", model.AuthHeader)
	for i := range 1001 {
		b.perm(c, model.ScopeUser, model.DecisionAllow, fmt.Sprintf("mcp__db__tool_%04d", i))
	}
	if got := severities(b.run(), "MS-025"); !slices.Equal(got, []string{"high"}) {
		t.Errorf("1,001 tools of a remote server: MS-025 %v", got)
	}
	b = &bld{}
	_, c = editor(b, "roo", nil)
	b.remote(c, "db", "https", "mcp.example.test", model.AuthHeader)
	for i := range 1000 {
		b.perm(c, model.ScopeUser, model.DecisionAllow, fmt.Sprintf("mcp__db__tool_%04d", i))
	}
	if got := severities(b.run(), "MS-025"); !slices.Equal(got, []string{"medium"}) {
		t.Errorf("1,000 tools: MS-025 %v", got)
	}
}

func TestPreApprovedToolsAreFindingsPerLayer(t *testing.T) {
	b := &bld{}
	a, u := editor(b, "zed", nil)
	p := editorProject(b, a)
	b.stdio(u, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	b.perm(u, model.ScopeUser, model.DecisionAllow, "mcp:db:a")
	b.perm(p, model.ScopeProject, model.DecisionAllow, "mcp:db:b")
	if got := severities(b.run(), "MS-025"); !slices.Equal(got, []string{"medium", "medium"}) {
		t.Errorf("MS-025 %v", got)
	}
}

func TestExtensionGalleryRedirected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tool  string
		key   string
		val   string
		allow []string
		want  bool
	}{
		{"a user setting to another host", "vscode", "user.extension_gallery", "extensions.serviceUrl gallery.example.test", nil, true},
		{"a project setting", "vscode", "project.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", nil, true},
		{"a project local setting", "windsurf", "local.extension_gallery", "devin.marketplaceExtensionGalleryServiceURL gallery.example.test", nil, true},
		{"windsurf's own default", "windsurf", "user.extension_gallery", "devin.marketplaceExtensionGalleryServiceURL open-vsx.org", nil, false},
		{"the product's default", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl marketplace.visualstudio.com", nil, false},
		{"the default of another product", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl open-vsx.org", nil, true},
		{"a host on the allow list", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", []string{"gallery.example.test"}, false},
		{"a host under an allowed host is not the listed one", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", []string{"example.test"}, true},
		{"an allow-list entry with a scheme and a path", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", []string{"https://gallery.example.test/extensions"}, false},
		{"a look-alike of an allowed host", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test.evil.example", []string{"gallery.example.test"}, true},
		{"a managed value", "vscode", "managed.extension_gallery", "ExtensionGalleryServiceUrl gallery.example.test", nil, false},
		{"a host that could not be read", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl ?", nil, true},
		{"no host", "vscode", "user.extension_gallery", "extensions.gallery.serviceUrl", nil, true},
		{"cursor", "cursor", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", nil, true},
		{"a tool without a gallery list", "zed", "user.extension_gallery", "extensions.gallery.serviceUrl gallery.example.test", nil, false},
	} {
		b := &bld{}
		a, _ := editor(b, tc.tool, nil)
		a.Modes[tc.key] = model.T(tc.val)
		in := b.input()
		in.SkillSourcesAllowed = tc.allow
		r := Run(in)
		if got := len(findings(r, "MS-064")) > 0; got != tc.want {
			t.Errorf("%s: MS-064 fired = %v", tc.name, got)
		}
		for _, f := range findings(r, "MS-064") {
			if f.Severity != model.Medium {
				t.Errorf("%s: severity %s", tc.name, f.Severity.Name())
			}
		}
	}
}

func TestExtensionGalleryFindingNamesSettingAndHostOnly(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "vscode", nil)
	a.Modes["user.extension_gallery"] = model.T("extensions.gallery.serviceUrl gallery.example.test\nextensions.gallery.itemUrl marketplace.visualstudio.com")
	fs := findings(b.run(), "MS-064")
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	e := fs[0].Explanation.Raw()
	if !strings.Contains(e, "extensions.gallery.serviceUrl") || !strings.Contains(e, "gallery.example.test") || strings.Contains(e, "itemUrl") || !strings.Contains(e, "user") {
		t.Errorf("explanation %q", e)
	}
}

func TestExtensionGalleryInTwoLayersIsTwoFindings(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "vscode", nil)
	a.Modes["user.extension_gallery"] = model.T("extensions.gallery.serviceUrl gallery.example.test")
	a.Modes["project.extension_gallery"] = model.T("extensions.gallery.serviceUrl gallery.example.test")
	if got := severities(b.run(), "MS-064"); len(got) != 2 {
		t.Errorf("MS-064 %v", got)
	}
}

func TestEditorModesAreOrderedForDrift(t *testing.T) {
	for _, tc := range []struct {
		name, a, b string
		looser     bool
	}{
		{model.ModePermission, "dangerous", "normal", true},
		{model.ModePermission, "accept-edits", "normal", true},
		{model.ModePermission, "smart", "accept-edits", true},
		{model.ModePermission, "normal", "dangerous", false},
		{model.ModeToolPermissionDefault, "allow", "confirm", true},
		{model.ModeToolPermissionDefault, "confirm", "deny", true},
		{model.ModeToolPermissionDefault, "deny", "allow", false},
	} {
		if got := looserMode(tc.name, tc.a, tc.b); got != tc.looser {
			t.Errorf("looserMode(%s, %s, %s) = %v", tc.name, tc.a, tc.b, got)
		}
	}
}

func TestEditorListModesMergeEveryReading(t *testing.T) {
	for _, name := range []string{model.ModeExtensionGallery, model.ModeReadConfigFrom, model.ModeModelEndpoints, model.ModeDataDestinations,
		model.ModeEditorSandboxOpening, model.ModeExtensions, model.ModeACPCommand} {
		m := LooserModes(map[string]model.Text{"user." + name: model.T("a 1")}, map[string]model.Text{"user." + name: model.T("b 2")})
		if got := m["user."+name].Raw(); got != "a 1\nb 2" {
			t.Errorf("%s merged to %q", name, got)
		}
	}
}

// Ranks are carried through a snapshot of records unchanged.
func TestPermissionRankSurvivesTheFixtureFormat(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "windsurf", nil)
	ranked(b.perm(c, model.ScopeUser, model.DecisionAllow, "Exec"), 3)
	in, err := b.fixture().input()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range in.Records {
		if p, ok := r.(*model.Permission); ok && p.Rank != 3 {
			t.Errorf("rank %d", p.Rank)
		}
	}
}

// FuzzEditorRules reads arbitrary text as a permission rule and as a gallery
// line: no panic, and a rule the matcher reads as a server tool names a server.
func FuzzEditorRules(f *testing.F) {
	for _, s := range []string{"mcp:db:run", "mcp:db:*", "mcp:", "mcp::", "mcp:a:b:c", "mcp__*", "Exec(*)", "terminal(x)", "mcp:db:(", "mcp:\x00:x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r := parseRule(s)
		_ = r.whole()
		_ = r.matches([]string{"mcp__db__run", "mcp__db"}, true)
		_ = broadAllow(s)
		_ = galleryHost(s)
		if strings.HasPrefix(r.tool, "mcp__") && strings.Contains(s, ":") && strings.HasPrefix(s, "mcp:") && r.tool == "mcp__" {
			t.Fatalf("%q names no server", s)
		}
	})
}

func TestGooseModeItDoesNotKnowStartsInAuto(t *testing.T) {
	for _, v := range []string{"yolo", "Approve", ""} {
		b := &bld{}
		a, c := editor(b, "goose", map[string]string{"user.permission_mode": v})
		r := b.run()
		if got := builtin(r, a, c, model.ExecuteCode); got != model.Autonomous || len(findings(r, "MS-030")) != 1 {
			t.Errorf("mode %q: a command runs %q, MS-030 %d", v, got, len(findings(r, "MS-030")))
		}
	}
	b := &bld{}
	_, _ = editor(b, "goose", nil)
	if e := findings(b.run(), "MS-030")[0].Explanation.Raw(); !strings.Contains(e, "Goose") || strings.Contains(e, "Claude") {
		t.Errorf("explanation %q", e)
	}
}

func TestServerNamesWithTwoUnderscores(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	b.stdio(c, "my__db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__my__db__run_query")
	fs := findings(b.run(), "MS-025")
	if len(fs) != 1 || !strings.Contains(fs[0].Explanation.Raw(), "server my__db") || !strings.Contains(fs[0].Explanation.Raw(), "run_query") {
		t.Errorf("findings %+v", fs)
	}
}

func TestARankedAskHoldsInAutoMode(t *testing.T) {
	// Goose starts in auto, which would run the command; a higher layer's ask holds.
	b := &bld{}
	a, c := editor(b, "goose", nil)
	ranked(b.perm(c, model.ScopeUser, model.DecisionAsk, "developer"), 3)
	ranked(b.perm(c, model.ScopeManaged, model.DecisionAllow, "developer"), 1)
	if got := builtin(b.run(), a, c, model.ExecuteCode); got != model.Ask {
		t.Errorf("a command runs %q", got)
	}
}

// serverClass is what a server's tools of a class do in a context.
func serverClass(r Result, c *model.Context, class model.Class, s *model.McpServer) model.Autonomy {
	var got model.Autonomy
	for _, cp := range r.Capabilities {
		if cp.Context == c.ID && cp.Class == class && slices.Contains(cp.DerivedFrom, s.ID) {
			got = cp.Autonomy
		}
	}
	return got
}

func TestZedEditsInsideTheProjectButAsksForServerTools(t *testing.T) {
	fs := "@modelcontextprotocol/server-filesystem@1.0.0"
	for _, tc := range []struct {
		name  string
		modes map[string]string
		own   model.Autonomy
	}{
		{"the product's default", nil, model.Autonomous},
		{"an explicit confirm", map[string]string{"user.tool_permission_default": "confirm"}, model.Ask},
	} {
		b := &bld{}
		a, c := editor(b, "zed", tc.modes)
		s := b.stdio(c, "files", "npx", []string{"-y", fs}, fs, model.PinExact)
		r := b.run()
		if got := builtin(r, a, c, model.WriteData); got != tc.own {
			t.Errorf("%s: an edit runs %q, want %q", tc.name, got, tc.own)
		}
		if got := serverClass(r, c, model.WriteData, s); got != model.Ask {
			t.Errorf("%s: a server's write runs %q", tc.name, got)
		}
	}
}

func TestProjectToolDefaultThatTightensIsNoFinding(t *testing.T) {
	for _, v := range []string{"confirm", "deny"} {
		b := &bld{}
		a, _ := editor(b, "zed", nil)
		p := editorProject(b, a)
		a.Modes["project.tool_permission_default@"+string(p.ID)] = model.T(v)
		if got := severities(b.run(), "MS-033"); got != nil {
			t.Errorf("%s: MS-033 %v", v, got)
		}
	}
}

func TestBypassOfLocalToolsIsNoFindingWhenNothingCanWriteOrRun(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "windsurf", map[string]string{"user.local_tools_bypass": "true"})
	for _, tool := range []string{"Exec", "Write", "Computer", "Fetch", "BrowserTab", "Read"} {
		b.perm(c, model.ScopeUser, model.DecisionDeny, tool)
	}
	if len(findings(b.run(), "MS-030")) > 0 {
		t.Error("MS-030 fired with every tool denied")
	}
}

func TestPreApprovedToolsOfAServerThatOnlyReads(t *testing.T) {
	pkg := "@modelcontextprotocol/server-sequential-thinking@1.0.0"
	b := &bld{}
	_, c := editor(b, "cline", nil)
	b.stdio(c, "think", "npx", []string{"-y", pkg}, pkg, model.PinExact)
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__think__anything")
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__think__*")
	if got := severities(b.run(), "MS-025"); got != nil {
		t.Errorf("MS-025 %v", got)
	}
}

func TestPreApprovedToolsNameFiveAndCountTheRest(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	for i := range 6 {
		b.perm(c, model.ScopeUser, model.DecisionAllow, fmt.Sprintf("mcp__db__tool_%02d", i))
	}
	e := findings(b.run(), "MS-025")[0].Explanation.Raw()
	if !strings.Contains(e, "6 tools") || strings.Contains(e, "tool_05") || !strings.Contains(e, "and 1 more") {
		t.Errorf("explanation %q", e)
	}
}

func TestPreApprovedToolsCiteAFewPermissionsNotAll(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	srv := b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	for i := range 40 {
		p := b.perm(c, model.ScopeUser, model.DecisionAllow, fmt.Sprintf("mcp__db__tool_%02d", i))
		p.Evidence = []model.Evidence{ev("/home/alice/.cline/mcp.json", i+1, "/autoApprove/"+fmt.Sprint(i))}
	}
	f := findings(b.run(), "MS-025")[0]
	if n := len(f.Evidence); n > 5+len(srv.Evidence) || n < 5 {
		t.Errorf("%d pieces of evidence", n)
	}
}

func TestSevenGalleryLinesNameFiveAndCountTheRest(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "vscode", nil)
	var lines []string
	for i := range 7 {
		lines = append(lines, fmt.Sprintf("setting%d gallery.example.test", i))
	}
	a.Modes["user.extension_gallery"] = model.T(strings.Join(lines, "\n"))
	e := findings(b.run(), "MS-064")[0].Explanation.Raw()
	if !strings.Contains(e, "setting4") || strings.Contains(e, "setting5") || !strings.Contains(e, "and 2 more") {
		t.Errorf("explanation %q", e)
	}
}

func TestLongNamesInExplanationsAreCutAndSaySo(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "cline", nil)
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__db__a"+strings.Repeat("\u00e9", 500))
	e := findings(b.run(), "MS-025")[0].Explanation.Raw()
	if !strings.Contains(e, "(cut)") || len(e) > 400 || !utf8.ValidString(e) {
		t.Errorf("explanation of %d bytes: %q", len(e), e)
	}
	b = &bld{}
	a, _ = editor(b, "vscode", nil)
	a.Modes["user.extension_gallery"] = model.T("extensions.gallery.serviceUrl " + strings.Repeat("h", 400))
	e = findings(b.run(), "MS-064")[0].Explanation.Raw()
	if !strings.Contains(e, "(cut)") || len(e) > 400 {
		t.Errorf("explanation of %d bytes", len(e))
	}
}

func TestManyServersAndApprovalsAreNotQuadratic(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "cline", nil)
	for i := range 2000 {
		name := fmt.Sprintf("s%d", i)
		b.stdio(c, name, "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
		b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__"+name+"__run_query")
	}
	p := editorProject(b, a)
	for range 3000 {
		ranked(b.perm(p, model.ScopeProject, model.DecisionAllow, "Exec(*)"), 1)
		ranked(b.perm(c, model.ScopeUser, model.DecisionDeny, "Write"), 2)
	}
	// Deeply nested separators must not cost the square of the name.
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__"+strings.Repeat("__", 200_000)+"tool")
	in := b.input()
	start := time.Now()
	r := Run(in)
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("analysis took %v", d)
	}
	if n := len(findings(r, "MS-025")); n < 2000 {
		t.Errorf("%d MS-025 findings", n)
	}
}

func TestServerNamesWithTwoUnderscoresAndCapitals(t *testing.T) {
	for _, rule := range []string{"mcp__My__DB__run_query", "mcp__my__db__run_query"} {
		b := &bld{}
		_, c := editor(b, "cline", nil)
		b.stdio(c, "My__DB", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
		b.perm(c, model.ScopeUser, model.DecisionAllow, rule)
		fs := findings(b.run(), "MS-025")
		if len(fs) != 1 || !strings.Contains(fs[0].Explanation.Raw(), ": run_query") {
			t.Errorf("%s: findings %+v", rule, fs)
		}
	}
}

func TestPreApprovedToolsCiteAFewServersNotAll(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	for i := range 9 {
		s := b.stdio(c, "db", "npx", []string{"-y", fmt.Sprintf("db-mcp@1.0.%d", i)}, "db-mcp", model.PinExact)
		s.Evidence = []model.Evidence{{Source: s.ID, Line: i + 1}}
	}
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__db__run_query")
	fs := findings(b.run(), "MS-025")
	if len(fs) != 1 || len(fs[0].Evidence) > 6 {
		t.Errorf("findings %+v", fs)
	}
}

func TestAProjectServerWithALongNameIsCut(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "zed", nil)
	b.stdio(editorProject(b, a), strings.Repeat("n", 500), "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
	e := findings(b.run(), "MS-033")[0].Explanation.Raw()
	if !strings.Contains(e, "(cut)") || len(e) > 250 {
		t.Errorf("explanation of %d bytes", len(e))
	}
}

func TestPreApprovedReadsServersThatAreOnlyListedAsActive(t *testing.T) {
	b := &bld{}
	_, c := editor(b, "cline", nil)
	b.remote(c, "far", "https", "mcp.example.net", model.AuthNone)
	c.Servers = nil
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__far__*")
	if got := severities(b.run(), "MS-025"); !slices.Equal(got, []string{"high"}) {
		t.Errorf("MS-025 = %v", got)
	}
}

func TestAServerInManyContextsIsCitedOnce(t *testing.T) {
	b := &bld{}
	a, c := editor(b, "cline", nil)
	first := b.stdio(c, "srv", "one", nil, "", model.PinNotApplicable)
	// Contexts are read in ID order, so the second server goes in the last one.
	var many []*model.Context
	for i := range 7 {
		many = append(many, b.ctx(a, fmt.Sprintf("/home/alice/p%d", i), ""))
	}
	slices.SortFunc(many, func(x, y *model.Context) int { return cmp.Compare(x.ID, y.ID) })
	last := many[len(many)-1]
	for _, p := range many[:len(many)-1] {
		p.Servers = append(p.Servers, first.ID)
	}
	other := b.stdio(last, "srv", "two", nil, "", model.PinNotApplicable)
	other.Evidence = []model.Evidence{ev("/home/alice/zz/.mcp.json", 3, "/mcpServers/srv")}
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__srv__write")
	got := findings(b.run(), "MS-025")
	if len(got) != 1 || !slices.ContainsFunc(got[0].Evidence, func(e model.Evidence) bool { return e.Path.Raw() == "/home/alice/zz/.mcp.json" }) {
		t.Errorf("the second server of that name is not cited: %+v", got)
	}
}

func TestPreApprovedRuleShapes(t *testing.T) {
	long := strings.Repeat("n", 200)
	for _, tc := range []struct {
		name   string
		server string
		rules  []string
		want   []string
	}{
		{"a one letter tool of a server with __ in its name", "a__b", []string{"mcp__a__b__c"}, []string{"1 tool of server a__b run without asking: c"}},
		{"no tool", "srv", []string{"mcp__srv__"}, nil},
		{"no server", "srv", []string{"mcp____tool"}, nil},
		{"capitals name the same server and tool", "srv", []string{"mcp__Srv__a", "mcp__srv__a", "mcp__srv__b"}, []string{"2 tools of server srv run without asking: a, b"}},
		{"a long server name is cut", long, []string{"mcp__" + long + "__write"}, []string{"of server " + long[:80] + " (cut) run"}},
	} {
		b := &bld{}
		_, c := editor(b, "cline", nil)
		b.stdio(c, tc.server, "srv", nil, "", model.PinNotApplicable)
		for _, r := range tc.rules {
			b.perm(c, model.ScopeUser, model.DecisionAllow, r)
		}
		got := findings(b.run(), "MS-025")
		if len(got) != len(tc.want) {
			t.Errorf("%s: %d findings, want %d", tc.name, len(got), len(tc.want))
			continue
		}
		for i, w := range tc.want {
			if !strings.Contains(got[i].Explanation.Raw(), w) {
				t.Errorf("%s: %q lacks %q", tc.name, got[i].Explanation.Raw(), w)
			}
		}
	}
}

func TestPreApprovedToolsOfTwoProjectsStaySeparate(t *testing.T) {
	b := &bld{}
	a, _ := editor(b, "cline", nil)
	for _, dir := range []string{"/home/alice/one", "/home/alice/two"} {
		p := b.ctx(a, dir, "")
		b.perm(p, model.ScopeProject, model.DecisionAllow, "mcp__srv__write")
	}
	if got := findings(b.run(), "MS-025"); len(got) != 2 {
		t.Errorf("%d findings, want one per project", len(got))
	}
}

func TestClip(t *testing.T) {
	for in, want := range map[string]string{"abc": "abc", "abcd": "abc (cut)", "abé": "ab (cut)"} {
		if got := clip(in, 3); got != want {
			t.Errorf("clip(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnUnknownServerStateLeavesEveryServerOn(t *testing.T) {
	b := &bld{}
	a := b.agent("cline", model.CodingAgent, "alice", nil)
	c := b.ctx(a, "", "")
	p := b.ctx(a, "/home/alice/proj", "")
	b.stdio(c, "srv", "srv", nil, "", model.PinNotApplicable)
	b.stdio(p, "added", "added", nil, "", model.PinNotApplicable)
	c.ActiveServers, p.ActiveServers = nil, nil
	b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__srv__write")
	r := b.run()
	if n := len(findings(r, "MS-025")); n != 1 {
		t.Errorf("MS-025: %d findings", n)
	}
	if n := len(findings(r, "MS-033")); n != 1 {
		t.Errorf("MS-033: %d findings", n)
	}
}
