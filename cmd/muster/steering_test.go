package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
)

func TestRepoReportsHiddenTextByFile(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	dir := filepath.Join(ta.dir, "widgets")
	paths := []string{"CLAUDE.md", "AGENTS.md", ".claude/rules/style.md", ".claude/skills/pdf/SKILL.md", ".cursor/rules/a.mdc",
		".cursorrules", ".github/copilot-instructions.md", "skills/notes/SKILL.md"}
	for _, p := range paths {
		write(t, filepath.Join(dir, filepath.FromSlash(p)), "---\nname: x\n---\nDo "+p+" now.​\n")
	}
	write(t, filepath.Join(dir, "GEMINI.md"), "ok\xff\x00\x01\n")
	write(t, filepath.Join(dir, "big", "CLAUDE.md"), "hidden​\n"+strings.Repeat("x", 300<<10))
	write(t, filepath.Join(dir, "long", "CLAUDE.md"), "short\n"+strings.Repeat("y", 300<<10))
	if err := os.Symlink("/etc/hosts", filepath.Join(dir, "CLAUDE.local.md")); err != nil {
		t.Fatal(err)
	}

	if c := ta.do("repo", dir); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	out := ta.out.String()
	for _, p := range append(paths, "big/CLAUDE.md") {
		if !hasFinding(out, "MS-062", p) {
			t.Errorf("no hidden text reported for %s:\n%s", p, out)
		}
	}
	for _, p := range []string{"GEMINI.md", "CLAUDE.local.md", "long/CLAUDE.md"} {
		if !hasFinding(out, "MS-902", p) {
			t.Errorf("%s is not reported as unread:\n%s", p, out)
		}
	}
	if !hasFinding(out, "MS-062", "long/CLAUDE.md") {
		t.Errorf("the long line of a long file is not reported:\n%s", out)
	}
	if strings.Contains(out, "now.") {
		t.Error("the output quotes a file")
	}

	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	md := strings.ReplaceAll(reportFiles(t, ta)["report.md"], `\`, "")
	for _, p := range append(paths, "CLAUDE.local.md", "GEMINI.md") {
		if !strings.Contains(md, p) {
			t.Errorf("the report does not name %s", p)
		}
	}
}

func hasFinding(out, rule, path string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) > 2 && f[1] == rule && (f[2] == path || strings.HasPrefix(f[2], path+":")) {
			return true
		}
	}
	return false
}

func TestAChangedInstructionFileIsDriftForItsOwnRepository(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	dirs := map[string]string{}
	for _, name := range []string{"widgets", "gadgets", "gizmos"} {
		dirs[name] = filepath.Join(ta.dir, name)
		text := "Template.\n"
		if name == "gizmos" {
			text = "Another.\n"
		}
		write(t, filepath.Join(dirs[name], "CLAUDE.md"), text)
	}
	drifts := func() int {
		t.Helper()
		for _, name := range []string{"widgets", "gadgets", "gizmos"} {
			if c := ta.do("repo", dirs[name]); c != exitOK {
				t.Fatalf("repo: exit %d: %s", c, ta.err.String())
			}
		}
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("census: exit %d: %s", c, ta.err.String())
		}
		ta.clock = clock.Fixed{T: ta.clock.Now().Add(24 * time.Hour)}
		return strings.Count(reportFiles(t, ta)["census.json"], `"rule": "MS-061"`)
	}
	if n := drifts(); n != 0 {
		t.Fatalf("first census: %d", n)
	}
	if n := drifts(); n != 0 {
		t.Fatalf("nothing changed, three files share a name: %d", n)
	}
	write(t, filepath.Join(dirs["gadgets"], "CLAUDE.md"), "Another.\n")
	if n := drifts(); n != 1 {
		t.Errorf("one repository took the text another already held: %d", n)
	}
}
