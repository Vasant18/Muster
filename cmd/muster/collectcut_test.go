package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/collect/instructions"
)

// skippedFor lists the paths the bundle names as skipped for a reason.
func skippedFor(b *bundle.Bundle, reason string) []string {
	var out []string
	for _, s := range b.Manifest.Skipped {
		if s.Reason.Raw() == reason {
			out = append(out, s.Path.Raw())
		}
	}
	return out
}

func TestFilesThatDeclareSomethingDoNotShareTheRuleLimit(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	p := filepath.Join(ta.dir, "p")
	const n = instructions.MaxPerProject + 1
	writeRules(t, filepath.Join(p, ".github", "instructions"), "i%03d.instructions.md", n)
	writeRules(t, filepath.Join(p, ".continue", "rules"), "r%03d.md", n)
	write(t, filepath.Join(p, ".github", "agents", "helper.md"), "---\nmcp-servers: {x: {command: x}}\n---\n")
	write(t, filepath.Join(p, ".continue", "rules", "tools.yaml"), "mcpServers:\n  - name: y\n    command: y\n")

	b := collectAs(t, ta, "--home", home, "--projects", p)
	sp := filepath.ToSlash(p)
	for dir, want := range map[string]string{"/.github/agents": "helper.md", "/.continue/rules": "tools.yaml"} {
		if got := under(b, sp+dir); !slices.Contains(got, want) {
			t.Errorf("%s is not in the bundle", want)
		}
	}
	// Each file left out is named, not only counted.
	want := []string{sp + "/.github/instructions/i200.instructions.md", sp + "/.continue/rules/r200.md"}
	got := skippedFor(b, "rule-file-limit")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("named: %v", got)
	}
	for _, path := range want {
		if !strings.Contains(b.Notes.Raw(), "skipped "+path+": rule-file-limit\n") {
			t.Errorf("notes.txt does not name %s", path)
		}
	}
}

func TestOnlySoManyFilesLeftOutAreNamed(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	p := filepath.Join(ta.dir, "p")
	writeRules(t, filepath.Join(p, ".cursor", "rules"), "r%03d.mdc", instructions.MaxPerProject+3)
	defer func(n int) { maxNamedCuts = n }(maxNamedCuts)
	maxNamedCuts = 2
	b := collectAs(t, ta, "--home", filepath.Join(ta.dir, "home", "alice"), "--projects", p)
	if got := skippedFor(b, "rule-file-limit"); len(got) != 2 {
		t.Errorf("named: %v", got)
	}
	for _, want := range []string{
		ruleCut("cursor", filepath.ToSlash(p), 3),
		"note too-many rule or instruction files were left out to name: only the first 2 are named\n",
	} {
		if !strings.Contains(b.Notes.Raw(), want) {
			t.Errorf("no %q\n%s", want, b.Notes.Raw())
		}
	}
}

func TestALineBreakInANameDoesNotForgeANote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file of such a name")
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	src := filepath.Join(ta.dir, "src")
	// A project name, a flag and a file name that each carry a line of their own.
	const forged = "note forged"
	listed, flagged, p := filepath.Join(src, "a\n"+forged), filepath.Join(src, "b\r"+forged), filepath.Join(src, "p")
	for _, dir := range []string{listed, flagged} {
		write(t, filepath.Join(dir, "CLAUDE.md"), "x\n")
	}
	write(t, filepath.Join(home, ".claude.json"), fmt.Sprintf(`{"projects": {%q: {}}}`, listed))
	os.MkdirAll(filepath.Join(p, ".cursor", "rules"), 0o700)
	for _, name := range []string{"a\n" + forged, "b\r" + forged} {
		if err := os.Symlink("nowhere", filepath.Join(p, ".cursor", "rules", name)); err != nil {
			t.Fatal(err)
		}
	}
	// A home whose own name has one, in a note about a folder that is a link.
	odd := filepath.Join(ta.dir, "home", "c\n"+forged)
	os.MkdirAll(filepath.Join(odd, ".claude"), 0o700)
	if err := os.Symlink("nowhere", filepath.Join(odd, ".claude", "skills")); err != nil {
		t.Fatal(err)
	}
	b := collectAs(t, ta, "--home", home, "--home", odd, "--projects", flagged, "--projects", p)
	notes := b.Notes.Raw()
	if strings.Contains(notes, "\r") {
		t.Errorf("a carriage return is in notes.txt: %q", notes)
	}
	for i, line := range strings.Split(strings.TrimSuffix(notes, "\n"), "\n") {
		if i > 0 && !strings.HasPrefix(line, "skipped ") && !strings.HasPrefix(line, "note ") || line == forged {
			t.Errorf("line %d was forged: %q", i+1, line)
		}
	}
	for _, want := range []string{
		"note bad-path: a project name with a line break in ~alice/.claude.json\n",
		"note bad-path: a project name with a line break in --projects\n",
		"~c?" + forged + "/.claude/skills\n",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q\n%s", want, notes)
		}
	}
	for _, f := range b.Manifest.Files {
		if strings.Contains(f.Path.Raw(), "CLAUDE.md") {
			t.Errorf("a project with a line break was read: %q", f.Path.Raw())
		}
	}
}
