package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestAcceptedByRuleAndSubjectIsBounded(t *testing.T) {
	prev, cur := &bld{}, &bld{}
	plain(prev, map[string]string{"user." + model.ModePermission: "default"})
	_, uc := plain(cur, map[string]string{"user." + model.ModePermission: "acceptEdits"})
	cur.prev = prev
	state := func(rule string, acc Accepted) model.FindingState {
		in := cur.input()
		in.Previous, in.Accepted = prev.recs, []Accepted{acc}
		for _, f := range Run(in).Findings {
			if f.Rule == rule && f.Subject == acc.Subject {
				return f.State
			}
		}
		t.Fatalf("no %s", rule)
		return ""
	}
	// A looser setting is named by its finding, never by rule and subject.
	if got := state("MS-110", Accepted{Rule: "MS-110", Subject: uc.ID}); got != model.StateOpen {
		t.Errorf("MS-110 by rule and subject: %s", got)
	}
	b := &bld{}
	a, _ := plain(b, nil)
	b.cred(a.ID, model.PlaceEnvLiteral, "OPENAI_API_KEY", "", false)
	cur = b
	found := findingsFor(b.run(), "MS-010", b.recs[len(b.recs)-1].RecordID())
	if len(found) != 1 {
		t.Fatal("no MS-010")
	}
	low, high := model.Low, model.High
	for bound, want := range map[*model.Severity]model.FindingState{&low: model.StateOpen, &high: model.StateAccepted, nil: model.StateAccepted} {
		in := b.input()
		in.Accepted = []Accepted{{Rule: "MS-010", Subject: found[0].Subject, Severity: bound}}
		for _, f := range Run(in).Findings {
			if f.ID == found[0].ID && f.State != want {
				t.Errorf("bound %v: %s", bound, f.State)
			}
		}
	}
}

func TestOnlyASkillInASkillsFolderIsOverridable(t *testing.T) {
	skill := func(dir, path string) *model.Skill {
		return &model.Skill{Common: common("skl_0123456789ab", model.KindSkill, ev(path, 1, "")), Dir: model.T(dir)}
	}
	if !overridable(skill("/h/.claude/skills/x", "/h/.claude/skills/x/SKILL.md")) {
		t.Error("a skill in a skills folder")
	}
	for _, s := range []*model.Skill{
		skill("/h/.claude/plugins/cache/m/p/1/skills/x", "/h/.claude/plugins/cache/m/p/1/skills/x/SKILL.md"),
		skill("/h/.claude/skills/x", "/h/.claude/plugins/x/.claude-plugin/plugin.json"),
	} {
		if overridable(s) {
			t.Errorf("%s is not", s.Dir.Raw())
		}
	}
}
