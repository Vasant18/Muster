package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
)

var findingLine = regexp.MustCompile(`(?m)^\S+ +(MS-\d{3}) .*\n +subject (\S+)`)

// repoWorld is a repository of the small-office world and a tenant for it.
func repoWorld(t *testing.T) (ta *testApp, dir, authors string) {
	t.Helper()
	w, err := worlds.Build("small-office", evalSeed)
	if err != nil {
		t.Fatal(err)
	}
	disk := t.TempDir()
	if err := sim.Write(w, diskFS(disk)); err != nil {
		t.Fatal(err)
	}
	fixTimes(t, disk, t0)
	tn := w.Tenants[0]
	r := tn.Weeks[0].Repos[0]
	base := filepath.Join(disk, "tenants", tn.Slug, "week-"+sim.WeekName(0))
	ta = newTestApp(t)
	ta.goos, ta.goarch = "darwin", "arm64"
	if c := ta.do("tenant", "init", tn.Slug, "--name", "Example "+tn.Slug); c != exitOK {
		t.Fatalf("tenant init: %s", ta.err.String())
	}
	write(t, filepath.Join(ta.env["MUSTER_HOME"], "tenants", tn.Slug, "keys", "collection.key"), strings.Repeat("k", 32))
	ta.out.Reset()
	ta.err.Reset()
	return ta, filepath.Join(base, "repos", r.Name), filepath.Join(base, "authors", r.Name+".txt")
}

func repoBundles(t *testing.T, ta *testApp) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "*", "repos", "*.muster.tgz"))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func maskHome(ta *testApp) []byte {
	return []byte(strings.ReplaceAll(ta.out.String(), ta.env["MUSTER_HOME"], "$MUSTER_HOME"))
}

func TestRepoCommand(t *testing.T) {
	ta, dir, authors := repoWorld(t)
	if c := ta.do("repo", dir, "--authors", authors); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	golden(t, "repo.txt", maskHome(ta))

	found := repoBundles(t, ta)
	if len(found) != 1 {
		t.Fatalf("bundles: %v", found)
	}
	b, checked, err := bundle.ReadFile(found[0], bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	m := b.Manifest
	if !checked || m.BundleKind != "repo" || m.Repo == nil || m.Repo.Name.Raw() != filepath.Base(dir) || len(m.Files) == 0 {
		t.Fatalf("checked %v, manifest %+v", checked, m)
	}
	if len(m.Repo.Authors) == 0 {
		t.Error("no authors in the manifest")
	}
	for _, f := range m.Files {
		if strings.HasPrefix(f.Path.Raw(), "/") || f.Scope != "repo" {
			t.Errorf("file %q scope %q", f.Path.Raw(), f.Scope)
		}
	}
	ta.out.Reset()
	if c := ta.do("verify", found[0]); c != exitOK || !strings.Contains(ta.out.String(), "repo ") {
		t.Errorf("verify: exit %d: %s", c, ta.out.String())
	}
}

// The files are redacted before they are scanned; that must not change what is found.
func TestRepoMatchesScanOfTheWorld(t *testing.T) {
	ta, dir, authors := repoWorld(t)
	if c := ta.do("repo", dir, "--authors", authors); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	var got []string
	for _, m := range findingLine.FindAllStringSubmatch(ta.out.String(), -1) {
		got = append(got, m[1]+" "+m[2])
	}
	w := value(worlds.Build("small-office", evalSeed))
	tn := w.Tenants[0]
	cat := value(catalog.Builtin())
	scan, _ := scanRepo(t, tn.Slug, dir, tn.Weeks[0].Repos[0], cat, nil, ta.clock.Now())
	var want []string
	for _, f := range scan.Findings {
		want = append(want, f.Rule+" "+string(f.Subject))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("command found %v, scan of the world %v", got, want)
	}
}

func TestRepoRedactsAndSkips(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	dir := filepath.Join(ta.dir, "checkout")
	token := "ghp_" + strings.Repeat("X7q", 12)
	write(t, filepath.Join(dir, ".github", "workflows", "ci.yml"),
		"on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      GH_TOKEN: "+token+"\n    steps:\n      - run: claude -p hi\n")
	write(t, filepath.Join(dir, ".git", "config"), "[remote \"origin\"]\n")
	write(t, filepath.Join(dir, "node_modules", "x", "package.json"), "{}")
	write(t, filepath.Join(dir, "big.py"), "import openai\n"+strings.Repeat("#\n", 200<<10))
	outside := filepath.Join(ta.dir, "outside.yml")
	write(t, outside, "on: push\n")
	if err := os.Symlink(outside, filepath.Join(dir, ".github", "workflows", "link.yml")); err != nil {
		t.Fatal(err)
	}
	if c := ta.do("repo", dir); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if strings.Contains(ta.out.String()+ta.err.String(), token) {
		t.Error("the token was printed")
	}
	found := repoBundles(t, ta)
	if len(found) != 1 {
		t.Fatalf("bundles: %v", found)
	}
	b, _, err := bundle.ReadFile(found[0], bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for i, f := range b.Manifest.Files {
		paths = append(paths, f.Path.Raw())
		if bytes.Contains(b.Files[i], []byte(token)) {
			t.Errorf("%s holds the token", f.Path.Raw())
		}
		if f.Path.Raw() == "big.py" && (!f.Truncated || len(b.Files[i]) > 256<<10) {
			t.Errorf("big.py: %d bytes, truncated %v", len(b.Files[i]), f.Truncated)
		}
	}
	if want := []string{".github/workflows/ci.yml", "big.py"}; !slices.Equal(paths, want) {
		t.Errorf("files %v, want %v", paths, want)
	}
	if len(b.Manifest.Links) != 1 {
		t.Errorf("links %v", b.Manifest.Links)
	}
}

func TestRepoExitCodes(t *testing.T) {
	ta, dir, authors := repoWorld(t)
	if c := ta.do("repo", "--fail-on", "info", dir); c != exitFindings {
		t.Fatalf("--fail-on info: exit %d: %s", c, ta.err.String())
	}
	file := filepath.Join(ta.dir, "file")
	write(t, file, "x")
	link := filepath.Join(ta.dir, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"repo"}, exitUsage},
		{[]string{"repo", dir, dir}, exitUsage},
		{[]string{"repo", "--nope", dir}, exitUsage},
		{[]string{"repo", "--fail-on", "severe", dir}, exitUsage},
		{[]string{"repo", filepath.Join(ta.dir, "absent")}, exitRefused},
		{[]string{"repo", file}, exitRefused},
		{[]string{"repo", link}, exitRefused},
		{[]string{"repo", "--authors", filepath.Join(ta.dir, "absent"), dir}, exitRefused},
		{[]string{"repo", "--tenant", "nobody", "--authors", authors, dir}, exitRefused},
	} {
		if got := ta.do(c.args...); got != c.want {
			t.Errorf("%v: exit %d, want %d: %s", c.args, got, c.want, ta.err.String())
		}
	}
	if c := newTestApp(t).do("repo", dir); c != exitUsage {
		t.Errorf("no tenant: exit %d", c)
	}
}

func TestRepoAcceptedRisk(t *testing.T) {
	ta, dir, authors := repoWorld(t)
	if c := ta.do("repo", dir, "--authors", authors); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	lines := findingLine.FindAllStringSubmatch(ta.out.String(), -1)
	if len(lines) == 0 {
		t.Fatalf("no findings:\n%s", ta.out.String())
	}
	for _, m := range lines {
		c := ta.do("accept", m[1], m[2], "--reason", "reviewed", "--by", "alice@example.com", "--days", "30")
		if c != exitOK {
			t.Fatalf("accept %v: exit %d: %s", m[1:], c, ta.err.String())
		}
	}
	ta.out.Reset()
	if c := ta.do("repo", dir, "--authors", authors, "--fail-on", "info"); c != exitOK {
		t.Errorf("after accepting all: exit %d:\n%s", c, ta.out.String())
	}
	if !strings.Contains(ta.out.String(), "(accepted)") {
		t.Errorf("nothing marked accepted:\n%s", ta.out.String())
	}
}
