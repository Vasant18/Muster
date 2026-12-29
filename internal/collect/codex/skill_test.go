package codex_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/codex"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

func skillSpec(siblings ...string) collecttest.Spec {
	return collecttest.Spec{Path: "/Users/fixture/.codex/skills/deploy/SKILL.md", Kind: codex.KindSkill, Scope: "user",
		User: "fixture", Siblings: siblings}
}

func skillOf(t *testing.T, res collect.Result) *model.Skill {
	t.Helper()
	got := collecttest.Kinds[*model.Skill](res.Records)
	if len(got) != 1 {
		t.Fatalf("%d skills", len(got))
	}
	return got[0]
}

func skillFrom(t *testing.T, body string, siblings ...string) collect.Result {
	t.Helper()
	return collectOne(t, collecttest.Input(t, skillSpec(siblings...), []byte(body)))
}

func TestSkill(t *testing.T) {
	ins := collecttest.Fixture(t, fixture, nil)
	in := collecttest.Of(t, fixture, ins, "skill-SKILL.md")
	if !(codex.Collector{}).Claims(in.File) {
		t.Fatal("skills not claimed")
	}
	res := collectOne(t, in)
	s := skillOf(t, res)
	a := agent(t, res)
	if a.Tool != "codex" || s.Agent != a.ID || a.ID != model.AgentID(in.Tenant, in.Host, "codex", "fixture", "user") {
		t.Errorf("agent %s %s", a.Tool, s.Agent)
	}
	if s.Name.Raw() != "deploy-check" || s.Dir.Raw() != "/Users/fixture/.codex/skills/deploy-check" || s.Digest != in.File.SHA256 || !s.HasScripts {
		t.Errorf("skill %q %q %v", s.Name.Raw(), s.Dir.Raw(), s.HasScripts)
	}
	var tools []string
	for _, x := range s.DeclaredTools {
		tools = append(tools, x.Raw())
	}
	if !slices.Equal(tools, []string{"Bash(git status)", "Read"}) {
		t.Errorf("tools %q", tools)
	}
	src := collecttest.Kinds[*model.Source](res.Records)
	if len(src) != 1 || src[0].Parse != model.ParseOK || src[0].Collector != "codex" || src[0].Format != "front-matter" {
		t.Errorf("source %+v", len(src))
	}
	if len(res.Notes) != 0 {
		t.Errorf("%d notes", len(res.Notes))
	}
}

func TestSkillWithoutNameOrScripts(t *testing.T) {
	for _, body := range []string{"just text\n", "---\ndescription: d\n---\n", "---\nname: \"  \"\n---\n"} {
		s := skillOf(t, skillFrom(t, body, "SKILL.md", "notes.MD"))
		if s.Name.Raw() != "deploy" || s.HasScripts {
			t.Errorf("%q: %q %v", body, s.Name.Raw(), s.HasScripts)
		}
	}
}

func TestSkillValuesOfTheWrongKindAreSaid(t *testing.T) {
	res := skillFrom(t, "---\nallowed-tools: {Bash: true}\n---\n")
	skillOf(t, res)
	if !shapeAt(res, "/allowed-tools") {
		t.Error("no note for allowed-tools")
	}
	res = skillFrom(t, "---\nversion: [1]\n---\n")
	if !shapeAt(res, "/version") || skillOf(t, res).Version.Raw() != "" {
		t.Error("no note for a version that is not read")
	}
	res = skillFrom(t, "---\n- allowed-tools\n---\n")
	skillOf(t, res)
	if !shapeAt(res, "") {
		t.Error("no note for front matter that is not a map")
	}
}

func TestSkillRepeatedNameIsAmbiguous(t *testing.T) {
	if !skillOf(t, skillFrom(t, "---\nname: a\nname: b\n---\n")).Ambiguous {
		t.Error("not marked ambiguous")
	}
}

func TestSkillHiddenTextAndRefusal(t *testing.T) {
	res := skillFrom(t, "---\nname: a\n---\n\nrun​ this\n")
	got := notes(res, instructions.ReasonZeroWidth)
	if len(got) != 1 || got[0].Rule != "MS-062" || got[0].Line != 5 {
		t.Errorf("notes %d", len(got))
	}
	res = skillFrom(t, "---\nname: [\n---\nrun​ this\n", "run.sh")
	if s := skillOf(t, res); !s.HasScripts || s.Name.Raw() != "deploy" {
		t.Error("an unreadable skill is still listed")
	}
	if src := collecttest.Kinds[*model.Source](res.Records); src[0].Parse != model.ParseRefused {
		t.Errorf("parse %s", src[0].Parse)
	}
	if !slices.ContainsFunc(res.Notes, func(n model.Note) bool { return n.Rule == "MS-900" && !n.Path.IsZero() }) {
		t.Error("no refusal note")
	}
	if len(notes(res, instructions.ReasonZeroWidth)) != 1 {
		t.Error("the text was not scanned")
	}
	long := "---\nname: a\n---\n" + strings.Repeat("a\n", instructions.MaxBytes)
	if len(notes(skillFrom(t, long), instructions.ReasonTruncated)) != 1 {
		t.Error("a cut skill says so")
	}
	if len(notes(skillFrom(t, long), parse.NoteCut)) != 1 {
		t.Error("the parser's note of the cut is lost")
	}
}

func TestSkillSecretInFrontMatter(t *testing.T) {
	fp := strings.Repeat("e", 12)
	placeholder := "MUSTER-REDACTED-l32-" + fp
	res := skillFrom(t, "---\nname: a\ntoken: "+placeholder+"\n---\n")
	cr := collecttest.Kinds[*model.Credential](res.Records)
	if len(cr) != 1 || cr[0].Fingerprint != fp {
		t.Errorf("%d credentials", len(cr))
	}
}
