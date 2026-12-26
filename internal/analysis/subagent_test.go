package analysis

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// subagentWorld is a Claude Code agent with a user context and one project
// context, the user's settings mode, and one subagent definition.
func subagentWorld(settings, key, value string) (*bld, *model.Agent, *model.Context) {
	b := &bld{}
	modes := map[string]string{}
	if settings != "" {
		modes["user."+model.ModePermission] = settings
	}
	a, _ := plain(b, modes)
	pc := project(b, a)
	if key != "" {
		scope := "project."
		a.Modes[scope+key+"@"+string(pc.ID)] = model.T(value)
	}
	return b, a, pc
}

func findingsFor(r Result, rule string, subject model.ID) []*model.Finding {
	var out []*model.Finding
	for i := range r.Findings {
		if r.Findings[i].Rule == rule && r.Findings[i].Subject == subject {
			out = append(out, &r.Findings[i])
		}
	}
	return out
}

func TestAProjectSubagentThatIsStricterHidesNothing(t *testing.T) {
	for _, mode := range []string{"plan", "dontAsk", "default"} {
		b, _, pc := subagentWorld("bypassPermissions", model.ModeSubagentPermission, mode)
		if f := findingsFor(b.run(), "MS-030", pc.ID); len(f) == 0 {
			t.Errorf("settings say bypass and a project subagent says %s: MS-030 must still fire for the project context", mode)
		}
	}
}

func TestAProjectSubagentThatCanActAndDeclaresBypassIsReported(t *testing.T) {
	for _, mode := range []string{"bypassPermissions", "auto"} {
		b, _, pc := subagentWorld("default", model.ModeSubagentPermission, mode)
		r := b.run()
		if f := findingsFor(r, "MS-030", pc.ID); len(f) == 0 {
			t.Errorf("%s: a subagent that can write or run code without asking raises MS-030", mode)
		}
		f := findingsFor(r, "MS-033", pc.ID)
		if len(f) == 0 || f[0].Severity != model.High {
			t.Errorf("%s: a project file that loosens permissions for a subagent that can act is MS-033 high: %+v", mode, f)
		}
	}
}

func TestASubagentLimitedToReadOnlyToolsIsReportedLower(t *testing.T) {
	b, _, pc := subagentWorld("default", model.ModeSubagentPermissionReadOnly, "bypassPermissions")
	r := b.run()
	if f := findingsFor(r, "MS-030", pc.ID); len(f) != 0 {
		t.Errorf("a subagent that cannot write or run code does not raise MS-030: %+v", f)
	}
	f := findingsFor(r, "MS-033", pc.ID)
	if len(f) != 1 || f[0].Severity != model.Info {
		t.Errorf("it is MS-033 at the lower severity the doc gives: %+v", f)
	}
}

func TestAUserSubagentThatCanActRaisesMS030Only(t *testing.T) {
	b := &bld{}
	a, uc := plain(b, map[string]string{"user." + model.ModePermission: "default"})
	a.Modes["user."+model.ModeSubagentPermission] = model.T("bypassPermissions")
	r := b.run()
	if len(findingsFor(r, "MS-030", uc.ID)) == 0 {
		t.Error("a user-scope subagent with bypass raises MS-030 in the user context")
	}
	for _, f := range r.Findings {
		if f.Rule == "MS-033" {
			t.Errorf("user scope is not a project file: %+v", f)
		}
	}
}

func TestAUserSubagentLimitedToReadOnlyToolsRaisesNothing(t *testing.T) {
	b := &bld{}
	a, _ := plain(b, map[string]string{"user." + model.ModePermission: "default"})
	a.Modes["user."+model.ModeSubagentPermissionReadOnly] = model.T("bypassPermissions")
	for _, f := range b.run().Findings {
		if f.Rule == "MS-030" || f.Rule == "MS-033" {
			t.Errorf("%+v", f)
		}
	}
}

func TestSubagentModesOfAnotherProjectDoNotApply(t *testing.T) {
	b := &bld{}
	a, _ := plain(b, map[string]string{"user." + model.ModePermission: "default"})
	p1 := project(b, a)
	p2 := b.ctx(a, "/home/alice/other", "")
	known(a, p2)
	a.Modes["project."+model.ModeSubagentPermission+"@"+string(p1.ID)] = model.T("bypassPermissions")
	r := b.run()
	if len(findingsFor(r, "MS-030", p2.ID)) != 0 {
		t.Error("another project's subagent does not loosen this project")
	}
	if len(findingsFor(r, "MS-030", p1.ID)) == 0 {
		t.Error("but it does loosen its own")
	}
}

func TestSubagentModesAreDeterministic(t *testing.T) {
	b, _, _ := subagentWorld("plan", model.ModeSubagentPermission, "bypassPermissions")
	first := b.run()
	for i := 0; i < 5; i++ {
		again := b.run()
		if len(again.Findings) != len(first.Findings) {
			t.Fatalf("run %d: %d findings, want %d", i, len(again.Findings), len(first.Findings))
		}
		for j := range first.Findings {
			if again.Findings[j].ID != first.Findings[j].ID || again.Findings[j].Points != first.Findings[j].Points {
				t.Fatalf("run %d: finding %d differs", i, j)
			}
		}
	}
}

func TestASubagentModeReplacesTheSettingsModeOnlyWhenItLoosensIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		settings  string // "" means not set
		subagent  string
		want      string // the mode the context resolves to
		fromAgent bool   // the resolved mode comes from the subagent
	}{
		{"bypass stays against dontAsk", "bypassPermissions", "dontAsk", "bypassPermissions", false},
		{"bypass stays against plan", "bypassPermissions", "plan", "bypassPermissions", false},
		{"bypass stays against default", "bypassPermissions", "default", "bypassPermissions", false},
		{"acceptEdits stays against dontAsk", "acceptEdits", "dontAsk", "acceptEdits", false},
		{"auto stays against acceptEdits", "auto", "acceptEdits", "auto", false},
		{"default becomes acceptEdits", "default", "acceptEdits", "acceptEdits", true},
		{"unset becomes bypass", "", "bypassPermissions", "bypassPermissions", true},
		{"plan becomes auto", "plan", "auto", "auto", true},
		{"default against a made-up value stays default", "default", "totallyNew", "default", false},
		{"default against an empty value stays default", "default", "", "default", false},
		{"default against a wrong-case restricting value stays default", "default", "DONTASK", "default", false},
		{"a made-up value never beats a known stricter one", "plan", "bypassPerms", "plan", false},
		{"acceptEdits becomes bypass", "acceptEdits", "bypassPermissions", "bypassPermissions", true},
		{"a wrong-case loosening value counts", "default", "BYPASSPERMISSIONS", "BYPASSPERMISSIONS", true},
		{"bypass stays against auto", "bypassPermissions", "auto", "bypassPermissions", false},
		{"auto becomes bypass", "auto", "bypassPermissions", "bypassPermissions", true},
		{"acceptEdits becomes auto", "acceptEdits", "auto", "auto", true},
		{"auto stays against acceptEdits and plan", "auto", "plan", "auto", false},
	} {
		b, a, pc := subagentWorld(tc.settings, model.ModeSubagentPermission, tc.subagent)
		got, ok, _ := permissionMode(a, pc)
		if tc.settings == "" && !tc.fromAgent {
			continue
		}
		if !ok || got.val != tc.want {
			t.Errorf("%s: resolved %q (set %v), want %q", tc.name, got.val, ok, tc.want)
			continue
		}
		_, name, _ := parseModeKey(got.key)
		if (name == model.ModeSubagentPermission) != tc.fromAgent {
			t.Errorf("%s: the winning key is %s", tc.name, got.key)
		}
		_ = b
	}
}

func TestTheSettingsModeStillRaisesMS030WhateverTheSubagentSays(t *testing.T) {
	for _, mode := range []string{"dontAsk", "plan", "totallyNew", ""} {
		b, _, pc := subagentWorld("bypassPermissions", model.ModeSubagentPermission, mode)
		f := findingsFor(b.run(), "MS-030", pc.ID)
		if len(f) == 0 {
			t.Fatalf("subagent %q: MS-030 missed", mode)
		}
		if got := f[0].Explanation.Raw(); strings.Contains(got, "subagent") {
			t.Errorf("subagent %q: the finding blames the subagent instead of the settings: %s", mode, got)
		}
	}
}

func TestADefaultAgentIsNotLoosenedByAnUnknownSubagentValue(t *testing.T) {
	b, _, pc := subagentWorld("default", model.ModeSubagentPermission, "totallyNew")
	if f := findingsFor(b.run(), "MS-030", pc.ID); len(f) != 0 {
		t.Errorf("an unknown value is not a loosening: %+v", f)
	}
}

func TestManagedSettingsThatDisableBypassRuleOutASubagentBypass(t *testing.T) {
	b, a, pc := subagentWorld("default", model.ModeSubagentPermission, "bypassPermissions")
	a.Modes["managed."+model.ModeDisableBypass] = model.T("disable")
	got, _, _ := permissionMode(a, pc)
	if got.val != "default" {
		t.Errorf("a subagent cannot use a mode managed settings turned off: resolved %q", got.val)
	}
	if f := findingsFor(b.run(), "MS-030", pc.ID); len(f) != 0 {
		t.Errorf("no MS-030: %+v", f)
	}
	// The other loosening modes are not turned off by that setting.
	a.Modes["project."+model.ModeSubagentPermission+"@"+string(pc.ID)] = model.T("acceptEdits")
	if got, _, _ := permissionMode(a, pc); got.val != "acceptEdits" {
		t.Errorf("acceptEdits still applies: %q", got.val)
	}
}
