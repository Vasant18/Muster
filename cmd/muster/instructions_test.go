package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
)

func TestAReportNamesAnInstructionFileWhoseToolTheBundleDoesNotShow(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	b := oneFileBundle(t, ta, t0.Add(-time.Hour), bundle.File{Path: model.T("~bob/p/CLAUDE.md"),
		Kind: "claude-code/instructions", Scope: "project", User: model.T("bob"), Mode: "0600"}, "run\u200b this\n")
	for _, args := range [][]string{{"import", b}, {"census"}, {"report"}} {
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
	dirs, err := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "reports", "*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("reports %v: %v", dirs, err)
	}
	dir := dirs[0]
	for _, name := range []string{"report.md", "report.html", "census.json"} {
		out := string(read(t, filepath.Join(dir, name)))
		if !strings.Contains(out, "MS-062") || !strings.Contains(out, "CLAUDE.md") {
			t.Errorf("%s does not have the finding", name)
		}
	}
	if md := string(read(t, filepath.Join(dir, "report.md"))); !strings.Contains(md, "Subject: file ") {
		t.Error("the finding's subject is not the file")
	}
}

// The server rules judge a server declared in a Copilot agent file, and its
// secrets are redacted on the way in.
func TestServersOfACopilotAgentFileAreJudged(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	secret := "ghp_" + strings.Repeat("Ab3", 12)
	b := oneFileBundle(t, ta, t0.Add(-time.Hour), bundle.File{Path: model.T("~bob/p/.github/agents/a.md"),
		Kind: "copilot/instructions", Scope: "project", User: model.T("bob"), Project: model.T("~bob/p"), Mode: "0600"},
		"---\nmcp-servers:\n  loose:\n    type: local\n    command: npx\n    args: [\"-y\", \"some-server\"]\n    env:\n      TOKEN: "+secret+"\n---\nbody\n")
	for _, args := range [][]string{{"import", b}, {"census"}, {"report"}} {
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
	census := reportFiles(t, ta)["census.json"]
	for _, want := range []string{`"rule": "MS-020"`, `"rule": "MS-010"`, `"loose"`, "GitHub Copilot"} {
		if !strings.Contains(census, want) {
			t.Errorf("census.json has no %s", want)
		}
	}
	for name, out := range reportFiles(t, ta) {
		if strings.Contains(out, secret) {
			t.Errorf("%s holds the secret", name)
		}
	}
	if strings.Contains(census, "not read") {
		t.Error("the census still says the servers are not read")
	}
}

// The names a bundle carries reach the skill's record, and nothing else.
func TestAnImportedSkillWithAScriptIsSaidToHaveOne(t *testing.T) {
	for name, file := range map[string]bundle.File{
		"a script":      {Siblings: model.Texts("run‮.sh")},
		"names missing": {SiblingsCut: true},
	} {
		ta := newTestApp(t)
		ta.initAcme(t)
		file.Path, file.Kind, file.Scope = model.T("~bob/.claude/skills/x/SKILL.md"), "claude-code/skill", "user"
		file.User, file.Mode = model.T("bob"), "0600"
		b := oneFileBundle(t, ta, t0.Add(-time.Hour), file, "---\nname: x\n---\n")
		for _, args := range [][]string{{"import", b}, {"census"}, {"report"}} {
			if c := ta.do(args...); c != exitOK {
				t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
			}
		}
		snap, _ := latestSnapshot(t, ta)
		found := false
		for _, r := range snap.Records {
			if s, ok := r.(*model.Skill); ok {
				found = s.HasScripts
			}
		}
		if !found {
			t.Errorf("%s: the skill has no scripts", name)
		}
		for out, text := range reportFiles(t, ta) {
			if strings.Contains(text, "‮") || strings.Contains(text, "run") && strings.Contains(text, ".sh") {
				t.Errorf("%s: %s holds a file name", name, out)
			}
		}
	}
}
