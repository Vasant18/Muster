package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

type reads struct {
	project, mode          string
	allow, deny, userAllow []string
	edit                   func(*bld, *model.Agent, *model.Context)
}

func (x reads) leg(t *testing.T) model.LegState {
	t.Helper()
	b := &bld{}
	modes := map[string]string{}
	switch x.mode {
	case "":
		modes["user.permission_mode"] = "default"
	case "unset":
	default:
		modes["user.permission_mode"] = x.mode
	}
	a, user := plain(b, modes)
	if x.project == "" {
		x.project = "~alice/proj"
	}
	c := b.ctx(a, x.project, "")
	known(a, c)
	for _, r := range x.allow {
		b.perm(c, model.ScopeProject, model.DecisionAllow, r)
	}
	for _, r := range x.userAllow {
		b.perm(user, model.ScopeUser, model.DecisionAllow, r)
	}
	for _, r := range x.deny {
		b.perm(c, model.ScopeProject, model.DecisionDeny, r)
	}
	if x.edit != nil {
		x.edit(b, a, c)
	}
	for _, got := range b.run().Contexts {
		if got.ID == c.ID {
			return got.Legs.P.State
		}
	}
	t.Fatal("no context")
	return ""
}

var docs = []string{"Read(./docs/**)"}

func TestReadsNarrowedToTheProject(t *testing.T) {
	for name, x := range map[string]reads{
		"refuses the unlisted":  {mode: "dontAsk", allow: docs, deny: []string{"Bash"}},
		"denies Read":           {allow: docs, deny: []string{"Read", "Bash"}},
		"denies the whole disk": {allow: docs, deny: []string{"Read(//**)", "Bash"}},
		"plan mode":             {mode: "plan", allow: docs, deny: []string{"Read", "Bash"}},
		"inside the project":    {mode: "dontAsk", allow: []string{"Read(docs/**)", "Grep(./src/*)", "Edit(./out/**)", "Bash(ls:*)"}, deny: []string{"Bash"}},
		"skill reads inside": {mode: "dontAsk", allow: docs, deny: []string{"Bash"}, edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.skill(a, "s", "github.com/anthropics/skills/s", false, sha("1")).DeclaredTools = model.Texts("Read(./notes/**)", "WebFetch")
		}},
		"extra directory inside": {mode: "dontAsk", allow: docs, deny: []string{"Bash"}, edit: func(b *bld, a *model.Agent, c *model.Context) {
			a.Modes["user.additionalDirectories"] = model.T("./lib")
		}},
	} {
		if got := x.leg(t); got != model.LegNo {
			t.Errorf("%s: private data leg %q", name, got)
		}
	}
	if got := (reads{allow: docs, deny: []string{"Read"}}).leg(t); got != model.LegPossible {
		t.Errorf("a shell can still read anything: %q", got)
	}
}

func TestReadsNotProvedNarrow(t *testing.T) {
	bash := []string{"Bash"}
	with := func(x reads) reads {
		if x.mode == "" {
			x.mode = "dontAsk"
		}
		if x.allow == nil {
			x.allow = docs
		}
		x.deny = append(x.deny, "Bash")
		return x
	}
	mode := func(k, v string) func(*bld, *model.Agent, *model.Context) {
		return func(b *bld, a *model.Agent, c *model.Context) { a.Modes[k] = model.T(v) }
	}
	for name, x := range map[string]reads{
		"nothing refuses the rest":   {allow: docs, deny: bash},
		"nothing is allowed by rule": {deny: []string{"Read", "Bash"}},
		"a mode in other letters":    with(reads{mode: "dontask"}),
		"denies part of Read":        {allow: docs, deny: []string{"Read(~/**)", "Bash"}},
		"denies another tool":        {allow: docs, deny: []string{"Grep", "Bash"}},
		"auto mode":                  {mode: "auto", allow: docs, deny: []string{"Read", "Bash"}},
		"no mode set":                {mode: "unset", allow: docs, deny: []string{"Read", "Bash"}},
		"bypass":                     {mode: "bypassPermissions", allow: docs, deny: []string{"Read(//**)", "Bash"}},
		"a mode not known":           {mode: "yes-please", allow: docs, deny: []string{"Read", "Bash"}},
		"a looser subagent":          with(reads{edit: mode("user.subagent_permission_mode", "auto")}),
		"all of Read allowed":        with(reads{userAllow: []string{"Read"}}),
		"everything under the project is not a narrowing rule": with(reads{allow: []string{"Read(**)"}}),
		"home allowed":            with(reads{userAllow: []string{"Read(~/**)"}}),
		"absolute allowed":        with(reads{userAllow: []string{"Read(//etc/**)"}}),
		"settings folder allowed": with(reads{userAllow: []string{"Read(/x/**)"}}),
		"parent allowed":          with(reads{userAllow: []string{"Read(../**)"}}),
		"negated allow":           with(reads{userAllow: []string{"Read(!./x)"}}),
		"Glob outside":            with(reads{userAllow: []string{"Glob(~/**)"}}),
		"all of LS":               with(reads{userAllow: []string{"LS"}}),
		"a star":                  with(reads{userAllow: []string{"*"}}),
		"write outside":           with(reads{userAllow: []string{"Edit(~/x/**)"}}),
		"lower case tool":         with(reads{userAllow: []string{"read(~/**)"}}),
		"extra directory":         with(reads{edit: mode("user.additionalDirectories", "./lib\n~/notes")}),
		"a hook that can approve": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.hook(c, model.ScopeProject, model.HandlerCommand, "PreToolUse", "./ok.sh")
		}}),
		"a permission request hook": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.hook(c, model.ScopeProject, model.HandlerHTTP, "PermissionRequest", "x")
		}}),
		"a skill that reads home": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.skill(a, "s", "github.com/anthropics/skills/s", false, sha("1")).DeclaredTools = model.Texts("Read(~/**)")
		}}),
		"a secret": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.cred(a.ID, model.PlaceEnvLiteral, "API_KEY", "", false)
		}}),
		"the project is a home":       with(reads{project: "~alice"}),
		"the project is another home": with(reads{project: "/home/bob"}),
		"the project is the disk":     with(reads{project: "/"}),
		"settings not read": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "link", Path: model.T("~alice/.claude/settings.json")})
		}}),
		"settings not parsed": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-900", Reason: "syntax", Path: model.T("~alice/proj/.claude/settings.local.json")})
		}}),
		"managed settings of the wrong shape": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-901", Reason: "unexpected-shape",
				Path: model.T("/etc/claude-code/managed-settings.json"), Pointer: model.T("/permissions/allow")})
		}}),
		"a brace list": with(reads{userAllow: []string{"Read({./a,/etc}/**)"}}),
		"a count limit": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "collection-note", Message: model.T("too-many matches of x: only the first 3 under /y were read")})
		}}),
		"a full bundle": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "collection-note", Message: model.T("the bundle holds at most 5 files; the rest were not read")})
		}}),
		"a linked settings file": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "collection-note", Message: model.T("link: ~alice/.claude/settings.json")})
		}}),
		"a settings file that was refused": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.add(&model.Source{Common: common(model.SourceID(tenant, sha("s")), model.KindSource, ev("/home/alice/.claude/settings.json", 0, "/")),
				Path: model.T("/home/alice/.claude/settings.json"), Parse: model.ParseRefused})
		}}),
		"files left out": with(reads{edit: func(b *bld, a *model.Agent, c *model.Context) {
			b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "limits", Path: model.T("manifest")})
		}}),
	} {
		if got := x.leg(t); got != model.LegYes {
			t.Errorf("%s: private data leg %q", name, got)
		}
	}
}

func TestAnotherHostsUnreadSettingsDoNotCount(t *testing.T) {
	other := model.SourceID(tenant, sha("other"))
	x := reads{mode: "dontAsk", allow: docs, deny: []string{"Bash"}, edit: func(b *bld, a *model.Agent, c *model.Context) {
		b.hostSources = map[model.ID]map[model.ID]bool{a.Host: {}, model.HostID(tenant, "host-2"): {other: true}}
		b.notes = append(b.notes, model.Note{Rule: "MS-902", Reason: "link", Source: other, Path: model.T("~bob/.claude/settings.json")})
	}}
	if got := x.leg(t); got != model.LegNo {
		t.Errorf("private data leg %q", got)
	}
}

func TestIsCheckout(t *testing.T) {
	for p, want := range map[string]bool{"~alice/proj": true, "~/src/x": true, "/srv/app": true, "/home/a/proj": true, "c:/work/app": true,
		"~alice": false, "~": false, "~/": false, "/": false, "": false, "/home/bob": false, "/Users/bob": false, "c:/Users/bob": false,
		"/root": false, "/etc": false, "c:/": false, `C:\Users\bob`: false} {
		if isCheckout(p) != want {
			t.Errorf("%q: %v", p, !want)
		}
	}
}

func TestOnlyClaudeCodeReadRulesNarrow(t *testing.T) {
	b := &bld{}
	a := b.agent("gemini", model.CodingAgent, "alice", map[string]string{"user.permission_mode": "default"})
	c := b.ctx(a, "~alice/proj", "")
	known(a, c)
	b.perm(c, model.ScopeProject, model.DecisionAllow, "Read(./docs/**)")
	b.perm(c, model.ScopeProject, model.DecisionDeny, "Read")
	b.perm(c, model.ScopeProject, model.DecisionDeny, "run_shell_command")
	for _, got := range b.run().Contexts {
		if got.ID == c.ID && got.Legs.P.State != model.LegYes {
			t.Errorf("private data leg %q", got.Legs.P.State)
		}
	}
}
