package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
)

// A home full of long names must not make a bundle that import refuses.
func TestSkillFolderNamesShareOneBudgetForTheRun(t *testing.T) {
	old := maxSiblingBytes
	maxSiblingBytes = 40
	defer func() { maxSiblingBytes = old }()
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	for _, skill := range []string{"one", "two"} {
		for _, f := range []string{"SKILL.md", "aaaaaaaaaa.sh", "bbbbbbbbbb.sh", "cccccccccc.sh"} {
			write(t, filepath.Join(home, ".claude", "skills", skill, f), "x\n")
		}
	}
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--tenant", "acme", "--home", home, "--out", out); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for _, f := range b.Manifest.Files {
		if !strings.HasSuffix(f.Path.Raw(), "/SKILL.md") {
			continue
		}
		if !f.SiblingsCut {
			t.Errorf("%s: names are missing and it is not said", f.Path.Raw())
		}
		for _, n := range f.Siblings {
			got[f.Path.Raw()] = append(got[f.Path.Raw()], n.Raw())
		}
	}
	// Each name costs its quoted form and a comma: 16 bytes.
	want := []string{"aaaaaaaaaa.sh", "bbbbbbbbbb.sh"}
	if len(got) != 1 || !slices.Equal(got["~alice/.claude/skills/one/SKILL.md"], want) {
		t.Errorf("names %v", got)
	}
}
