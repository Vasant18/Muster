package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/testkit/tokens"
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
		"note too-many rule or instruction files were left out to name: only 2 of them are named\n",
	} {
		if !strings.Contains(b.Notes.Raw(), want) {
			t.Errorf("no %q\n%s", want, b.Notes.Raw())
		}
	}
}

// Past a number of files left out, a full place is not searched any further.
// Its note says so, and everything else is still read.
func TestTheSearchForFilesLeftOutStops(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	a, z := filepath.Join(ta.dir, "a"), filepath.Join(ta.dir, "z")
	for _, p := range []string{a, z} {
		writeRules(t, filepath.Join(p, ".cursor", "rules"), "r%03d.mdc", instructions.MaxPerProject+20)
		writeRules(t, filepath.Join(p, "app", ".cursor", "rules"), "r%03d.mdc", 20)
		writeRules(t, filepath.Join(p, ".windsurf", "rules"), "w%03d.md", 3)
		write(t, filepath.Join(p, ".mcp.json"), "{}\n")
	}
	defer func(n int) { maxCutRules = n }(maxCutRules)
	maxCutRules = 5
	b := collectAs(t, ta, "--home", home, "--projects", a, "--projects", z)
	if got := skippedFor(b, "rule-file-limit"); len(got) != 6 {
		t.Errorf("%d looked at: %v", len(got), got)
	}
	for p, left := range map[string]int{a: 5, z: 1} {
		sp := filepath.ToSlash(p)
		want := strings.Replace(ruleCut("cursor", sp, left), "left out: ", "left out: at least ", 1)
		if !strings.Contains(b.Notes.Raw(), want) {
			t.Errorf("no %q\n%s", want, b.Notes.Raw())
		}
		if got := len(under(b, sp+"/.windsurf/rules")); got != 3 {
			t.Errorf("%d windsurf rules of %s", got, p)
		}
		if !slices.Contains(under(b, sp), ".mcp.json") {
			t.Errorf(".mcp.json of %s was not read", p)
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

// longProjects makes projects with very long and very alike paths, each with
// rule files past the limit.
func longProjects(t *testing.T, root string, projects, files int) []string {
	t.Helper()
	deep := filepath.Join(root, strings.Repeat("a", 200), strings.Repeat("a", 200), strings.Repeat("a", 200))
	var args []string
	for i := range projects {
		p := filepath.Join(deep, fmt.Sprintf("p%02d", i))
		writeRules(t, filepath.Join(p, ".cursor", "rules"), strings.Repeat("a", 100)+"%03d.mdc", files)
		args = append(args, "--projects", p)
	}
	return args
}

func TestThousandsOfLongPathsStillCollectAndImport(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	write(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	const projects, files = 12, 500
	args := longProjects(t, filepath.Join(ta.dir, "src"), projects, files)
	out := filepath.Join(ta.dir, "bundles")
	if c := ta.do(append([]string{"collect", "--tenant", "acme", "--out", out, "--home", home}, args...)...); c != exitOK {
		t.Fatalf("collect: exit %d: %s", c, ta.err.String()[max(0, ta.err.Len()-300):])
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	named, quoted := skippedFor(b, "rule-file-limit"), 0
	for _, p := range named {
		quoted += len(p) + 3
	}
	if len(named) == 0 || quoted > maxNamedCutBytes || quoted < maxNamedCutBytes-2000 {
		t.Errorf("%d files named in %d bytes", len(named), quoted)
	}
	want := fmt.Sprintf("note too-many rule or instruction files were left out to name: only %d of them are named\n", len(named))
	if !strings.Contains(b.Notes.Raw(), want) {
		t.Errorf("no %q", want)
	}
	ta.err.Reset()
	if c := ta.do("import", "--tenant", "acme", onlyBundle(t, out)); c != exitOK {
		t.Fatalf("import: exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census", "--tenant", "acme"); c != exitOK && c != exitFindings {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
}

func TestNotesTooLongForABundleAreCutAndSaySo(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	p := filepath.Join(ta.dir, "p")
	writeRules(t, filepath.Join(p, ".cursor", "rules"), "r%03d.mdc", instructions.MaxPerProject+100)
	defer func(n int) { maxNotesBytes = n }(maxNotesBytes)
	maxNotesBytes = 2000
	b := collectAs(t, ta, "--home", filepath.Join(ta.dir, "home", "alice"), "--projects", p)
	notes := b.Notes.Raw()
	if len(notes) > maxNotesBytes || !strings.HasSuffix(notes, " are not listed\n") {
		t.Errorf("%d bytes: %s", len(notes), notes[max(0, len(notes)-300):])
	}
	// The counts stay: it is the list of skipped files that is cut.
	for _, want := range []string{ruleCut("cursor", filepath.ToSlash(p), 100), "\nnote too-many lines for notes.txt: "} {
		if !strings.Contains(notes, want) {
			t.Errorf("no %q\n%s", want, notes)
		}
	}
}

// A name too long to repeat is counted, and the others are still named.
func TestAVeryLongPathLeftOutIsOnlyCounted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file of such a name")
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	p := filepath.Join(ta.dir, "p")
	writeRules(t, filepath.Join(p, ".cursor", "rules"), "r%03d.mdc", instructions.MaxPerProject)
	// Each of these bytes takes six in the manifest.
	long := strings.Repeat("\x01", 200) + ".mdc"
	write(t, filepath.Join(p, ".cursor", "rules", "s"+long), "x\n")
	write(t, filepath.Join(p, ".cursor", "rules", "t.mdc"), "x\n")
	b := collectAs(t, ta, "--home", filepath.Join(ta.dir, "home", "alice"), "--projects", p)
	got := skippedFor(b, "rule-file-limit")
	if len(got) != 1 || !strings.HasSuffix(got[0], "/t.mdc") {
		t.Errorf("named: %q", got)
	}
	for _, want := range []string{
		ruleCut("cursor", filepath.ToSlash(p), 2),
		"note too-many rule or instruction files were left out to name: only 1 of them are named\n",
	} {
		if !strings.Contains(b.Notes.Raw(), want) {
			t.Errorf("no %q\n%s", want, b.Notes.Raw())
		}
	}
}

// Import writes its own copy when it redacts something, and the census has to
// be able to read that one.
func TestImportKeepsABundleOfAlikePathsReadable(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	m := bundle.Manifest{Tenant: "acme", BundleKind: "host", Collector: bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: tenant.KeyID(key), CollectedAt: t0.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T("bob-laptop"), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4},
		Files:  []bundle.File{{Path: model.T("~bob/.cursor/mcp.json"), Kind: "cursor/mcp", Scope: "user", Mode: "0600"}}}
	secret := `{"mcpServers": {"x": {"command": "x", "env": {"GITLAB_TOKEN": "` + tokens.Shapes["gitlab"].Good(1) + `"}}}}`
	for i := range 700 {
		m.Skipped = append(m.Skipped, bundle.Skipped{Path: model.T("/src/" + strings.Repeat("a/", 1500) + strconv.Itoa(i)), Reason: model.T("too-large")})
	}
	var buf bytes.Buffer
	sum, err := bundle.WriteReadable(&buf, m, []byte("script\n"), [][]byte{[]byte(secret)})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name := bundle.Name("acme", "bob-laptop", t0)
	if err := bundle.Save(dir, name, buf.Bytes(), sum); err != nil {
		t.Fatal(err)
	}
	if c := ta.do("import", "--tenant", "acme", filepath.Join(dir, name)); c != exitOK {
		t.Fatalf("import: exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census", "--tenant", "acme"); c != exitOK && c != exitFindings {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
}

// Control characters in a name take six bytes each in the manifest, all alike,
// and a link has no digest of its own to tell it from the next.
func TestACollectionOfAlikePathsStillImports(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file of such a name")
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	odd := strings.Repeat("\x01", 250)
	p := filepath.Join(ta.dir, odd, odd, "p")
	if err := os.MkdirAll(filepath.Join(p, ".cursor", "rules"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 300 {
		if err := os.Symlink("nowhere", filepath.Join(p, ".cursor", "rules", fmt.Sprintf("l%03d.mdc", i))); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(ta.dir, "bundles")
	if c := ta.do("collect", "--tenant", "acme", "--out", out, "--home", filepath.Join(ta.dir, "home", "alice"), "--projects", p); c != exitOK {
		t.Fatalf("collect: exit %d", c)
	}
	if c := ta.do("import", "--tenant", "acme", onlyBundle(t, out)); c != exitOK {
		t.Fatalf("import: exit %d: %s", c, ta.err.String()[max(0, ta.err.Len()-300):])
	}
}
