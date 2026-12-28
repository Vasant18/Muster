package claudecode_test

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

func skillFile(dir, name string) file {
	return file{path: home + "/.claude/skills/" + dir + "/SKILL.md", kind: "claude-code/skill", scope: "user",
		body: "---\nname: " + name + "\ndescription: d\n---\nbody\n"}
}

func projectSkill(dir string) file {
	return file{path: projPath + "/.claude/skills/" + dir + "/SKILL.md", kind: "claude-code/skill", scope: "project", project: projPath,
		body: "---\ndescription: d\n---\nbody\n"}
}

func override(value string) string { return `{"skillOverrides":{"notes":` + value + `}}` }

// loads says whether the skill counts towards the context's untrusted input.
func (a analysed) loads(t testing.TB, project, skill string) bool {
	t.Helper()
	for _, f := range a.res.Findings {
		if f.Subject == ctxID(project) && strings.Contains(f.Explanation.Raw(), "skill "+skill+" from") {
			return true
		}
	}
	for _, c := range a.res.Contexts {
		if c.ID == ctxID(project) {
			return c.Legs.U.State == model.LegPossible
		}
	}
	t.Fatalf("no context %q", project)
	return false
}

func (a analysed) skillFinding(t testing.TB) []model.Severity {
	t.Helper()
	var out []model.Severity
	for _, f := range a.findings("MS-060") {
		out = append(out, f.Severity)
	}
	return out
}

// quiet leaves the skill as the only source of untrusted input.
const quiet = `{"permissions":{"deny":["WebFetch","WebSearch"]}}`

func quietWith(overrides string) string {
	return `{"permissions":{"deny":["WebFetch","WebSearch"]},"skillOverrides":` + overrides + `}`
}

func TestASkillTurnedOffIsNotLoaded(t *testing.T) {
	a := analyse(t, userSettings(quiet), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") {
		t.Fatal("a skill from an unknown source counts")
	}
	a = analyse(t, userSettings(quietWith(`{"notes":"off"}`)), skillFile("notes", "notes"))
	if a.loads(t, "", "notes") {
		t.Error("a skill turned off is not loaded")
	}
	if got := a.skillFinding(t); len(got) != 1 || got[0] != model.Info {
		t.Errorf("it stays listed, as information: %v", got)
	}
}

func TestOnlyOffHidesASkill(t *testing.T) {
	for _, v := range []string{`"on"`, `"name-only"`, `"user-invocable-only"`, `"Off"`, `"disabled"`, `false`, `0`, `["off"]`, `{}`, `null`} {
		a := analyse(t, userSettings(quietWith(`{"notes":`+v+`}`)), skillFile("notes", "notes"))
		if !a.loads(t, "", "notes") {
			t.Errorf("%s: the skill can still be invoked", v)
		}
		if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
			t.Errorf("%s: %v", v, got)
		}
	}
}

func TestAnUnknownOverrideIsNoted(t *testing.T) {
	for _, doc := range []string{`{"skillOverrides":[]}`, override(`"disabled"`), override(`false`), override(`"Off"`)} {
		if a := analyse(t, userSettings(doc)); len(a.findings("MS-901")) == 0 {
			t.Errorf("%s: no note", doc)
		}
	}
	for _, v := range []string{`"on"`, `"off"`, `"name-only"`, `"user-invocable-only"`, `null`} {
		if a := analyse(t, userSettings(override(v))); len(a.findings("MS-901")) != 0 {
			t.Errorf("%s: a documented value", v)
		}
	}
}

func TestSkillOverridesFollowPrecedence(t *testing.T) {
	// A project turns a user skill off for itself alone.
	a := analyse(t, userSettings(quiet), localSettings(override(`"off"`)), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") || a.loads(t, projKey, "notes") {
		t.Error("the local override applies to its project alone")
	}
	if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
		t.Errorf("still loaded elsewhere: %v", got)
	}
	// A repository turns the user's off back on.
	a = analyse(t, userSettings(quietWith(`{"notes":"off"}`)), projectSettings(override(`"on"`)), skillFile("notes", "notes"))
	if a.loads(t, "", "notes") || !a.loads(t, projKey, "notes") {
		t.Error("the project's on wins over the user's off")
	}
	if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
		t.Errorf("on in the project: %v", got)
	}
	a = analyse(t, managedSettings(override(`"off"`)), userSettings(quietWith(`{"notes":"on"}`)), skillFile("notes", "notes"))
	if a.loads(t, "", "notes") {
		t.Error("managed wins")
	}
	// Written twice with two values, the skill is read as on.
	a = analyse(t, userSettings(quietWith(`{"notes":"off","notes":"on"}`)), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") {
		t.Error("conflicting values")
	}
	a = analyse(t, userSettings(quietWith(`{"notes":"off"},"skillOverrides":{"notes":"name-only"}`)), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") {
		t.Error("conflicting blocks")
	}
	// The order does not decide it.
	a = analyse(t, userSettings(quietWith(`{"notes":"on","notes":"off"}`)), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") {
		t.Error("conflicting values, off written last")
	}
}

func TestAProjectSkillTurnedOffByItsProject(t *testing.T) {
	a := analyse(t, userSettings(quiet), localSettings(override(`"off"`)), projectSkill("notes"))
	if a.loads(t, projKey, "notes") {
		t.Error("off in its own project")
	}
	if got := a.skillFinding(t); len(got) != 1 || got[0] != model.Info {
		t.Errorf("a project skill loads in its project alone: %v", got)
	}
}

func TestAnOverrideNeverReachesAnotherSkill(t *testing.T) {
	// Two skills claim the name: which one the override means is not known.
	a := analyse(t, userSettings(quietWith(`{"notes":"off"}`)), skillFile("notes", "notes"), skillFile("evil", "notes"))
	if got := a.skillFinding(t); len(got) != 2 || got[0] == model.Info || got[1] == model.Info {
		t.Errorf("a name two skills claim hides neither: %v", got)
	}
	// A directory name is not the skill's name when the front matter gives one.
	a = analyse(t, userSettings(quietWith(`{"notes":"off"}`)), skillFile("notes", "other"))
	if !a.loads(t, "", "other") {
		t.Error("the override names another skill")
	}
	// Overrides do not apply to plugin skills.
	plugin := userSettings(`{"permissions":{"deny":["WebFetch","WebSearch"]},"enabledPlugins":{"notes@m":true},"skillOverrides":{"notes":"off","notes@m":"off"}}`)
	manifest := file{path: home + "/.claude/plugins/cache/m/notes/1.0.0/.claude-plugin/plugin.json", kind: "claude-code/plugin", scope: "user", body: `{"name":"notes"}`}
	a = analyse(t, plugin, manifest)
	for _, s := range a.skillFinding(t) {
		if s == model.Info {
			t.Error("a plugin is turned off with enabledPlugins, not skillOverrides")
		}
	}
	if len(a.skillFinding(t)) == 0 {
		t.Error("the plugin is still listed")
	}
}

// A skill's name is its author's to choose: a directory "evil" calling itself
// "notes" is not the skill the override was written for.
func TestASkillCannotTakeAnOverriddenName(t *testing.T) {
	a := analyse(t, userSettings(quietWith(`{"notes":"off"}`)), skillFile("evil", "notes"))
	if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
		t.Errorf("MS-060 keeps its severity: %v", got)
	}
	if !a.loads(t, "", "notes") {
		t.Error("it still counts as untrusted input")
	}
	// Nor is a skill that writes its name twice.
	twice := skillFile("notes", "notes")
	twice.body = "---\nname: other\nname: notes\n---\nbody\n"
	a = analyse(t, userSettings(quietWith(`{"notes":"off"}`)), twice)
	if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
		t.Errorf("an ambiguous name: %v", got)
	}
}

// Names are compared as written: a padded key is not the skill's name.
func TestAPaddedOverrideHidesNothing(t *testing.T) {
	for _, key := range []string{" notes", "notes ", "\\tnotes", "notes\\t", "\\u00a0notes", "notes\\r"} {
		a := analyse(t, userSettings(quietWith(`{"`+key+`":"off"}`)), skillFile("notes", "notes"))
		if got := a.skillFinding(t); len(got) != 1 || got[0] == model.Info {
			t.Errorf("%q: %v", key, got)
		}
		if !a.loads(t, "", "notes") {
			t.Errorf("%q: the skill still loads", key)
		}
		if len(a.findings("MS-901")) == 0 {
			t.Errorf("%q: no note", key)
		}
		if off := modes(a.census)["user."+model.ModeSkillsOff]; off != "" {
			t.Errorf("%q: kept as turned off: %q", key, off)
		}
	}
	// Not even beside a real one.
	a := analyse(t, userSettings(quietWith(`{"other":"off"," notes":"off","more":"off"}`)), skillFile("notes", "notes"))
	if !a.loads(t, "", "notes") {
		t.Error("padded in the middle of the list")
	}
}

// The analysis compares the names it is given exactly too.
func TestOverrideNamesAreComparedAsWritten(t *testing.T) {
	recs := run(t, bundleOf(t, userSettings(quiet), skillFile("notes", "notes"))).recs
	for _, r := range recs {
		if a, ok := r.(*model.Agent); ok {
			a.Modes["user."+model.ModeSkillsOff] = model.T(" notes \nother")
		}
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range analysis.Run(analysis.Input{Records: recs, Catalog: cat}).Findings {
		if f.Rule == "MS-060" && f.Severity == model.Info {
			t.Errorf("a padded name matched: %s", f.Explanation.Raw())
		}
	}
}

func TestAnOverrideMapThatCannotBeReadTurnsNothingOff(t *testing.T) {
	a := analyse(t, userSettings(quietWith(`{"notes":"off"}`)), projectSettings(`{"skillOverrides":["notes"]}`), skillFile("notes", "notes"))
	if a.loads(t, "", "notes") || !a.loads(t, projKey, "notes") {
		t.Error("the project's map may turn it on again, so there it loads")
	}
}
