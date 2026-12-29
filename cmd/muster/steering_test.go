package main

import (
	"os"
	"path/filepath"
	"slices"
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

func subjects(out, rule, path string) []string {
	var got []string
	for _, m := range findingLine.FindAllStringSubmatch(out, -1) {
		if m[1] == rule && strings.Contains(m[0], " "+path+" ") {
			got = append(got, m[2])
		}
	}
	return got
}

func TestUnreadFilesOfTwoRepositoriesAreTwoFindings(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	seen := map[string]map[string]string{}
	for _, name := range []string{"widgets", "gadgets"} {
		dir := filepath.Join(ta.dir, name)
		write(t, filepath.Join(dir, "GEMINI.md"), "ok\xff\x00\x01\n")
		if err := os.Symlink("/etc/hosts", filepath.Join(dir, "CLAUDE.md")); err != nil {
			t.Fatal(err)
		}
		ta.out.Reset()
		if c := ta.do("repo", dir); c != exitOK {
			t.Fatalf("repo: exit %d: %s", c, ta.err.String())
		}
		for _, p := range []string{"GEMINI.md", "CLAUDE.md"} {
			got := subjects(ta.out.String(), "MS-902", p)
			if len(got) != 1 {
				t.Fatalf("%s %s: %d findings:\n%s", name, p, len(got), ta.out.String())
			}
			if seen[p] == nil {
				seen[p] = map[string]string{}
			}
			seen[p][got[0]] = name
		}
	}
	for p, m := range seen {
		if len(m) != 2 {
			t.Errorf("%s: both repositories have the same subject, so accepting one hides the other", p)
		}
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	census := reportFiles(t, ta)["census.json"]
	for p, m := range seen {
		for subject := range m {
			if !strings.Contains(census, subject) {
				t.Errorf("%s: the census does not know the finding by the subject repo printed (%s)", p, subject)
			}
		}
	}
}

func TestAFolderThatWasNotReadIsSaidWhateverItsName(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every folder")
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	dir := filepath.Join(ta.dir, "widgets")
	write(t, filepath.Join(dir, "docs", "CLAUDE.md"), "hidden\u200b\n")
	write(t, filepath.Join(dir, "notes.py"), "x = 1\n")
	deep := dir
	for range repoMaxDepth + 2 {
		deep = filepath.Join(deep, "d")
	}
	write(t, filepath.Join(deep, "CLAUDE.md"), "x\n")
	for _, p := range []string{filepath.Join(dir, "docs"), filepath.Join(dir, "notes.py")} {
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o700) })
	}
	if c := ta.do("repo", dir); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	out := ta.out.String()
	for _, p := range []string{"docs", "notes.py"} {
		if !hasFinding(out, "MS-902", p) {
			t.Errorf("%s is not reported as unread:\n%s", p, out)
		}
	}
	if !strings.Contains(out, "too-deep") {
		t.Errorf("the folders past the depth limit are not reported:\n%s", out)
	}
}

// driftAfter takes a census of the repositories, applies the change, takes
// another and counts the MS-061 findings it opened.
func driftAfter(t *testing.T, before, change map[string]string) int {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	var names []string
	for path := range before {
		if name, _, _ := strings.Cut(path, "/"); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	take := func(files map[string]string) int {
		t.Helper()
		for path, text := range files {
			write(t, filepath.Join(ta.dir, filepath.FromSlash(path)), text)
		}
		for _, name := range names {
			if c := ta.do("repo", filepath.Join(ta.dir, name)); c != exitOK {
				t.Fatalf("repo: exit %d: %s", c, ta.err.String())
			}
		}
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("census: exit %d: %s", c, ta.err.String())
		}
		ta.clock = clock.Fixed{T: ta.clock.Now().Add(24 * time.Hour)}
		return strings.Count(reportFiles(t, ta)["census.json"], `"rule": "MS-061"`)
	}
	if n := take(before); n != 0 {
		t.Fatalf("first census: %d", n)
	}
	return take(change)
}

func TestInstructionDriftFollowsThePathNotTheContent(t *testing.T) {
	for name, x := range map[string]struct{ before, change map[string]string }{
		"a text the repository held at another path": {
			map[string]string{"widgets/AGENTS.md": "B\n", "widgets/CLAUDE.md": "A\n"},
			map[string]string{"widgets/CLAUDE.md": "B\n"}},
		"a text held at a path that sorts later": {
			map[string]string{"widgets/CLAUDE.md": "A\n", "widgets/sub/AGENTS.md": "B\n"},
			map[string]string{"widgets/CLAUDE.md": "B\n"}},
		"an identical copy added at a path that sorts later": {
			map[string]string{"widgets/CLAUDE.md": "A\n"},
			map[string]string{"widgets/CLAUDE.md": "B\n", "widgets/sub/AGENTS.md": "B\n"}},
		"an identical copy added at a path that sorts first": {
			map[string]string{"widgets/CLAUDE.md": "A\n"},
			map[string]string{"widgets/CLAUDE.md": "B\n", "widgets/AGENTS.md": "B\n"}},
		"a text another repository already had": {
			map[string]string{"gadgets/CLAUDE.md": "B\n", "widgets/CLAUDE.md": "A\n"},
			map[string]string{"widgets/CLAUDE.md": "B\n"}},
	} {
		if n := driftAfter(t, x.before, x.change); n != 1 {
			t.Errorf("%s: %d findings, want 1", name, n)
		}
	}
}
