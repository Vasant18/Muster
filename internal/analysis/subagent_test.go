package analysis

import (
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
