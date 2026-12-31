package main

import (
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
)

// collectAs runs collect over the arguments and reads the bundle it wrote.
func collectAs(t *testing.T, ta *testApp, args ...string) *bundle.Bundle {
	t.Helper()
	out := t.TempDir()
	if c := ta.do(append([]string{"collect", "--tenant", "acme", "--out", out}, args...)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// under counts the bundle's files below a folder, and says which there are.
func under(b *bundle.Bundle, dir string) []string {
	var out []string
	for _, f := range b.Manifest.Files {
		if rest, ok := strings.CutPrefix(f.Path.Raw(), dir+"/"); ok {
			out = append(out, rest)
		}
	}
	return out
}

func writeRules(t *testing.T, dir, format string, n int) {
	t.Helper()
	// Made last name first, so that the order made is not the order read.
	for i := n - 1; i >= 0; i-- {
		write(t, filepath.Join(dir, fmt.Sprintf(format, i)), fmt.Sprintf("rule %d\n", i))
	}
}

func ruleCut(tool, where string, left int) string {
	return fmt.Sprintf("note too-many rule or instruction files of %s under %s: only the first %d were read; left out: %d\n",
		tool, where, instructions.MaxPerProject, left)
}

func TestCollectReadsAtMostTheRuleFilesLimitPerToolAndPlace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test reads Linux system paths")
	}
	const limit = instructions.MaxPerProject
	for _, over := range []int{0, 3} {
		t.Run(fmt.Sprint(over), func(t *testing.T) {
			ta := newTestApp(t)
			ta.initAcme(t)
			ta.fixedRoot, ta.goos, ta.euid = t.TempDir(), "linux", 0
			home := filepath.Join(ta.dir, "home", "alice")
			p, q := filepath.Join(ta.dir, "p"), filepath.Join(ta.dir, "q")

			// One tool, one project: the files of three patterns, a nested folder among them.
			writeRules(t, filepath.Join(p, ".cursor", "rules"), "r%03d.mdc", limit-2)
			writeRules(t, filepath.Join(p, "sub", ".cursor", "rules"), "s%03d.mdc", 2+over)
			// Another tool there, and the same tool elsewhere, have their own count.
			write(t, filepath.Join(p, ".clinerules", "a.md"), "x\n")
			write(t, filepath.Join(q, ".cursor", "rules", "q.mdc"), "x\n")
			// Continue's rule files are of two kinds and count together.
			writeRules(t, filepath.Join(q, ".continue", "rules"), "a%03d.yaml", limit)
			writeRules(t, filepath.Join(q, ".continue", "rules"), "b%03d.md", over)
			// The user's own and the system's are counted apart from any project.
			writeRules(t, filepath.Join(home, ".devin", "rules"), "u%03d.md", limit+over)
			writeRules(t, filepath.Join(ta.fixedRoot, "etc", "windsurf", "rules"), "m%03d.md", limit+over)

			b := collectAs(t, ta, "--home", home, "--projects", p, "--projects", q)
			sp, sq := filepath.ToSlash(p), filepath.ToSlash(q)
			cursor := under(b, sp+"/.cursor/rules")
			nested := under(b, sp+"/sub/.cursor/rules")
			if len(cursor) != limit-2 || !slices.Equal(nested, []string{"s000.mdc", "s001.mdc"}) {
				t.Errorf("%d cursor rules and nested %v", len(cursor), nested)
			}
			if n := len(under(b, sp+"/.clinerules")); n != 1 {
				t.Errorf("%d cline rules", n)
			}
			if n := len(under(b, sq+"/.cursor/rules")); n != 1 {
				t.Errorf("%d rules of the other project", n)
			}
			if n := len(under(b, sq+"/.continue/rules")); n != limit {
				t.Errorf("%d continue rules", n)
			}
			for _, dir := range []string{"~alice/.devin/rules", "/etc/windsurf/rules"} {
				got := under(b, dir)
				if len(got) != limit || !slices.IsSorted(got) || !strings.HasSuffix(got[limit-1], "199.md") {
					t.Errorf("%s: %d files, last %v", dir, len(got), got[max(0, len(got)-1):])
				}
			}
			notes := b.Notes.Raw()
			for _, want := range []string{
				ruleCut("cursor", sp, over),
				ruleCut("continue", sq, over),
				ruleCut("windsurf", "~alice", over),
				ruleCut("windsurf", "/", over),
			} {
				if got := strings.Contains(notes, want); got != (over > 0) {
					t.Errorf("note %q written=%v\n%s", want, got, notes)
				}
			}
			if over == 0 && strings.Contains(notes, "too-many rule") {
				t.Error(notes)
			}
		})
	}
}

// Every kind the instruction collector reads is counted.
func TestEveryInstructionKindIsCounted(t *testing.T) {
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range al.Entries {
		claimed := (instructions.Collector{}).Claims(collect.File{Kind: e.Kind})
		if tool := instructions.CountedTool(e.Kind, "/p/x"); claimed != (tool != "") {
			t.Errorf("%s: read as instructions %v, counted as %q", e.Kind, claimed, tool)
		}
	}
	if got := instructions.CountedTool("continue/block", `C:\p\.continue\rules\x.yaml`); got != "continue" {
		t.Errorf("a continue rule block counts as %q", got)
	}
	if got := instructions.CountedTool("continue/block", "/p/.continue/models/x.yaml"); got != "" {
		t.Errorf("a continue model block counts as %q", got)
	}
}

func TestAProjectCutHidesNothingOfTheUserOrTheSystem(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test reads Linux system paths")
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	ta.fixedRoot, ta.goos, ta.euid = t.TempDir(), "linux", 0
	home, bob := filepath.Join(ta.dir, "home", "alice"), filepath.Join(ta.dir, "home", "bob")
	var listed []string
	for i := range maxProjectsPerUser + 2 {
		p := filepath.Join(ta.dir, "src", fmt.Sprintf("p%03d", i))
		write(t, filepath.Join(p, "CLAUDE.md"), "x\n")
		listed = append(listed, fmt.Sprintf(`%q: {}`, filepath.ToSlash(p)))
	}
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(listed, ", ")+"}}\n")
	write(t, filepath.Join(home, ".claude", "settings.json"), `{"permissions": {"allow": ["Bash"]}}`+"\n")
	write(t, filepath.Join(bob, ".claude", "CLAUDE.md"), "x\n")
	write(t, filepath.Join(ta.fixedRoot, "etc", "claude-code", "managed-settings.json"), "{}\n")

	// Room for the user and system files and a few of the projects'.
	defer func(n int) { maxBundleFiles = n }(maxBundleFiles)
	maxBundleFiles = 10
	b := collectAs(t, ta, "--home", home, "--home", bob)
	var got []string
	for _, f := range b.Manifest.Files {
		got = append(got, f.Path.Raw())
	}
	for _, want := range []string{"~alice/.claude/settings.json", "~bob/.claude/CLAUDE.md", "/etc/claude-code/managed-settings.json"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not in the bundle: %v", want, got)
		}
	}
	if want := "note too-many projects in ~alice/.claude.json: only the first 200 were read; left out: 2\n"; !strings.Contains(b.Notes.Raw(), want) {
		t.Errorf("no %q\n%s", want, b.Notes.Raw())
	}
}

func TestCollectReadsAtMostTheProjectLimitOfTheProjectFlags(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	write(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	args := []string{"--home", home}
	for i := range maxProjectsPerUser + 2 {
		p := filepath.Join(ta.dir, "src", fmt.Sprintf("p%03d", i))
		write(t, filepath.Join(p, "CLAUDE.md"), "x\n")
		args = append(args, "--projects", p)
		if i == 0 {
			args = append(args, "--projects", p+"/") // the same project again is not another one
		}
	}
	b := collectAs(t, ta, args...)
	src := filepath.ToSlash(filepath.Join(ta.dir, "src"))
	got := under(b, src)
	if len(got) != maxProjectsPerUser || !slices.Contains(got, "p199/CLAUDE.md") || slices.Contains(got, "p200/CLAUDE.md") {
		t.Errorf("%d projects read", len(got))
	}
	if len(under(b, "~alice")) != 1 {
		t.Errorf("the user's own file is gone")
	}
	if want := "note too-many projects in --projects: only the first 200 were read; left out: 2\n"; !strings.Contains(b.Notes.Raw(), want) {
		t.Errorf("no %q\n%s", want, b.Notes.Raw())
	}
}
