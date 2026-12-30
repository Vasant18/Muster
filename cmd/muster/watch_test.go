package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/watch"
)

const plan = `{"permissions":{"defaultMode":"plan"}}`

// watchWorld is the tenant acme with an output folder for its watch files.
type watchWorld struct {
	ta  *testApp
	out string
}

func newWatchWorld(t *testing.T) *watchWorld {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	// A fixed key keeps the IDs, and so the golden files, the same on every run.
	write(t, filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "keys", "collection.key"), strings.Repeat("k", 32))
	return &watchWorld{ta: ta, out: filepath.Join(ta.dir, "watch-out")}
}

// run is one scheduled run at the given time. Its output replaces the last
// run's.
func (w *watchWorld) run(at time.Time, args ...string) int {
	w.ta.clock = clock.Fixed{T: at}
	w.ta.out.Reset()
	w.ta.err.Reset()
	return w.ta.do(append([]string{"watch", "--tenant", "acme", "--out", w.out}, args...)...)
}

func (w *watchWorld) mustRun(t *testing.T, at time.Time, args ...string) {
	t.Helper()
	if c := w.run(at, args...); c != exitOK {
		t.Fatalf("watch at %s: exit %d: %s", at.Format(time.RFC3339), c, w.ta.err.String())
	}
}

// written lists the files in the output folder by name.
func (w *watchWorld) written(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(w.out)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func (w *watchWorld) file(t *testing.T, pattern string) (name string, data []byte) {
	t.Helper()
	var found []string
	for _, n := range w.written(t) {
		if ok, _ := filepath.Match(pattern, n); ok {
			found = append(found, n)
		}
	}
	if len(found) != 1 {
		t.Fatalf("files matching %s: %v (all: %v)", pattern, found, w.written(t))
	}
	return found[0], read(t, filepath.Join(w.out, found[0]))
}

func (w *watchWorld) home() string { return w.ta.env["MUSTER_HOME"] }

// snapshotCount is the number of snapshots the tenant holds.
func (w *watchWorld) snapshotCount(t *testing.T, slug string) int {
	t.Helper()
	found, _ := filepath.Glob(filepath.Join(w.home(), "tenants", slug, "snapshots", "*.json.gz"))
	return len(found)
}

// listing lists every path under root with its mode and size, except the watch
// folder, whose lock file a refused run may create.
func listing(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if filepath.Base(p) == "watch" && d.IsDir() {
			return fs.SkipDir
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		line := rel + " " + fi.Mode().String()
		if fi.Mode().IsRegular() {
			line += " " + strconv.FormatInt(fi.Size(), 10)
		}
		out = append(out, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fileSpec is one file of a test bundle.
type fileSpec struct{ path, kind, content string }

// bundleFor is a bundle of one machine of the given tenant, collected at the
// given time with the given Claude Code settings.
func bundleFor(t *testing.T, ta *testApp, slug, host string, at time.Time, settings string) string {
	t.Helper()
	return bundleWith(t, ta, slug, host, at, fileSpec{"~bob/.claude/settings.json", "claude-code/settings", settings})
}

func bundleWith(t *testing.T, ta *testApp, slug, host string, at time.Time, specs ...fileSpec) string {
	t.Helper()
	h, _ := ta.home()
	tn, err := h.Open(slug)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	m := bundle.Manifest{Tenant: slug, BundleKind: "host",
		Collector:       bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: tenant.KeyID(key), CollectedAt: at.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T(host), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4}}
	var contents [][]byte
	for _, f := range specs {
		m.Files = append(m.Files, bundle.File{Path: model.T(f.path), Kind: f.kind, Scope: "user", User: model.T("bob"), Mode: "0600"})
		contents = append(contents, []byte(f.content))
	}
	var buf bytes.Buffer
	sum, err := bundle.Write(&buf, m, []byte("script\n"), contents)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(ta.dir, "sent-"+slug)
	os.MkdirAll(dir, 0o700)
	name := bundle.Name(slug, host, at)
	if err := bundle.Save(dir, name, buf.Bytes(), sum); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestWatchFirstRunWritesABaseline(t *testing.T) {
	w := newWatchWorld(t)
	b := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, "--expect-every", "25h", b)
	name, md := w.file(t, "acme-baseline-20270108T091244Z-*.md")
	if got := w.written(t); len(got) != 1 {
		t.Errorf("files: %v", got)
	}
	for _, want := range []string{"Result: first run", "baseline", "# Baseline census", "Agents: 1"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	if strings.Contains(string(md), "# Changes since the last census") {
		t.Error("a first run writes an empty diff")
	}
	golden(t, "watch-baseline.md", md)
	if out := w.ta.out.String(); !strings.Contains(out, filepath.Join(w.out, name)) || !strings.Contains(out, "snapshot ") {
		t.Errorf("stdout:\n%s", out)
	}
	if !strings.Contains(w.ta.err.String(), "first run") {
		t.Errorf("stderr: %s", w.ta.err.String())
	}
	fi, err := os.Lstat(filepath.Join(w.out, name))
	if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if n := w.snapshotCount(t, "acme"); n != 1 {
		t.Errorf("%d snapshots", n)
	}
}

func TestWatchWritesTheDiffOnce(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	w.mustRun(t, t0.Add(24*time.Hour), "--expect-every", "25h", "--format", "md,json",
		laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass))
	if got := w.written(t); len(got) != 3 {
		t.Fatalf("files: %v", got)
	}
	_, md := w.file(t, "acme-diff-20270109T091244Z-*.md")
	for _, want := range []string{"Result: on time", "# Changes since the last census", "24h0m0s earlier", "bypassPermissions"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	if strings.Contains(string(md), "MISSED") {
		t.Errorf("an on-time run is called missed:\n%s", md)
	}
	golden(t, "watch-diff.md", md)
	_, js := w.file(t, "acme-diff-20270109T091244Z-*.json")
	golden(t, "watch-diff.json", js)

	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/watch.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(js); err != nil {
		t.Errorf("schema: %v\n%s", err, js)
	}
	// The changes are the ones `muster diff` finds.
	var doc struct {
		Schema string
		Run    string
		Diff   map[string]any
	}
	if err := json.Unmarshal(js, &doc); err != nil || doc.Schema != watch.Schema || doc.Run != "diff" {
		t.Fatalf("%v %+v", err, doc)
	}
	w.ta.out.Reset()
	if c := w.ta.do("diff", "--json", "--tenant", "acme"); c != exitOK {
		t.Fatal(c)
	}
	var plain map[string]any
	if err := json.Unmarshal(w.ta.out.Bytes(), &plain); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"added", "removed", "changed", "findings_new", "findings_closed"} {
		a, _ := json.Marshal(doc.Diff[k])
		b, _ := json.Marshal(plain[k])
		if string(a) != string(b) {
			t.Errorf("%s differs from muster diff:\n%s\n%s", k, a, b)
		}
	}
}

func TestWatchSameCensusWritesNothingNew(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	at := t0.Add(24 * time.Hour)
	b := laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass)
	w.mustRun(t, at, "--expect-every", "25h", "--format", "md,json", b)
	before := listing(t, w.out)
	snaps := w.snapshotCount(t, "acme")
	for range 3 {
		w.mustRun(t, at, "--expect-every", "25h", "--format", "md,json", b)
		if !strings.Contains(w.ta.out.String(), "nothing new") {
			t.Errorf("a re-run does not say so:\n%s", w.ta.out.String())
		}
		if strings.Contains(w.ta.out.String(), "wrote ") {
			t.Errorf("a re-run wrote:\n%s", w.ta.out.String())
		}
		if got := listing(t, w.out); !slices.Equal(got, before) {
			t.Errorf("the folder changed:\n%v\n%v", before, got)
		}
		if n := w.snapshotCount(t, "acme"); n != snaps {
			t.Errorf("%d snapshots, was %d", n, snaps)
		}
	}
	// The first census again, too.
	w2 := newWatchWorld(t)
	b0 := laptopBundle(t, w2.ta, t0.Add(-time.Hour), plan)
	w2.mustRun(t, t0, b0)
	w2.mustRun(t, t0, b0)
	if got := w2.written(t); len(got) != 1 {
		t.Errorf("the baseline again wrote %v", got)
	}
}

func TestWatchWithNothingChangedStillWritesTheRun(t *testing.T) {
	w := newWatchWorld(t)
	b := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, b)
	w.mustRun(t, t0.Add(time.Hour), "--expect-every", "2h", b)
	_, md := w.file(t, "acme-diff-20270108T101244Z-*.md")
	if !strings.Contains(string(md), "Result: on time") || !strings.Contains(string(md), "# Changes since the last census") {
		t.Errorf("%s", md)
	}
}

func TestWatchMissedRunIsNotedAndExitsFive(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	c := w.run(t0.Add(72*time.Hour), "--expect-every", "25h", "--format", "md,json", laptopBundle(t, w.ta, t0.Add(71*time.Hour), bypass))
	if c != exitMissed {
		t.Fatalf("exit %d: %s", c, w.ta.err.String())
	}
	if !strings.Contains(w.ta.err.String(), "missed run") || !strings.Contains(w.ta.err.String(), "72h0m0s") {
		t.Errorf("stderr: %s", w.ta.err.String())
	}
	_, md := w.file(t, "acme-diff-20270111T091244Z-*.md")
	for _, want := range []string{"Result: MISSED RUN", "72h0m0s", "Nothing was filled in", "# Changes since the last census", "bypassPermissions"} {
		if !strings.Contains(string(md), want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	golden(t, "watch-missed.md", md)
	_, js := w.file(t, "acme-diff-20270111T091244Z-*.json")
	var doc struct {
		Missed          bool  `json:"missed"`
		GapSeconds      int64 `json:"gap_seconds"`
		ExpectedSeconds int64 `json:"expected_every_seconds"`
	}
	if err := json.Unmarshal(js, &doc); err != nil || !doc.Missed || doc.GapSeconds != 72*3600 || doc.ExpectedSeconds != 25*3600 {
		t.Errorf("%v %+v\n%s", err, doc, js)
	}
	// The snapshot is taken and the diff covers the whole gap: nothing is hidden.
	if n := w.snapshotCount(t, "acme"); n != 2 {
		t.Errorf("%d snapshots", n)
	}
	// A run after the missed one, on time, is on time again.
	if c := w.run(t0.Add(96*time.Hour), "--expect-every", "25h", laptopBundle(t, w.ta, t0.Add(95*time.Hour), plan)); c != exitOK {
		t.Errorf("the run after a missed one: exit %d: %s", c, w.ta.err.String())
	}
}

func TestWatchGapOfExactlyTheExpectedIntervalIsNotMissed(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	second := t0.Add(25 * time.Hour)
	w.mustRun(t, second, "--expect-every", "25h")
	third := second.Add(25*time.Hour + time.Second)
	if c := w.run(third, "--expect-every", "25h"); c != exitMissed {
		t.Errorf("a second over: exit %d", c)
	}
	// Without --expect-every a long gap is said to be unchecked, not missed.
	fourth := third.Add(30 * time.Hour)
	w.mustRun(t, fourth)
	_, md := w.file(t, "acme-diff-"+fourth.Format("20060102T150405Z")+"-*.md")
	if !strings.Contains(string(md), "Result: not checked") {
		t.Errorf("%s", md)
	}
}

func TestWatchExitCodePriority(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	// A refused bundle (3) is worse than a missed run (5): both are said.
	c := w.run(t0.Add(72*time.Hour), "--expect-every", "25h", filepath.Join(w.ta.dir, "no-such.muster.tgz"))
	if c != exitRefused {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	_, md := w.file(t, "acme-diff-20270111T091244Z-*.md")
	if !strings.Contains(string(md), "MISSED RUN") || !strings.Contains(w.ta.err.String(), "missed run") {
		t.Errorf("the missed run is not said:\n%s\n%s", md, w.ta.err.String())
	}
}

func TestWatchRefusesBadFlags(t *testing.T) {
	w := newWatchWorld(t)
	b := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	before := listing(t, w.home())
	for name, args := range map[string][]string{
		"no folder":                     {"watch", "--tenant", "acme", b},
		"an empty folder":               {"watch", "--tenant", "acme", "--out", "", b},
		"zero interval":                 {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "0", b},
		"short interval":                {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "30s", b},
		"long interval":                 {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "8785h", b},
		"negative interval":             {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "-1h", b},
		"words as interval":             {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "daily", b},
		"unknown format":                {"watch", "--tenant", "acme", "--out", w.out, "--format", "html", b},
		"empty format":                  {"watch", "--tenant", "acme", "--out", w.out, "--format", "", b},
		"unknown flag":                  {"watch", "--tenant", "acme", "--out", w.out, "--every", "1h", b},
		"a repeated interval":           {"watch", "--tenant", "acme", "--out", w.out, "--expect-every", "1h", "--expect-every", "0", b},
		"a loop":                        {"watch", "--tenant", "acme", "--out", w.out, "--loop", b},
		"an inbox that is not a folder": {"watch", "--tenant", "acme", "--out", w.out, "--inbox", filepath.Join(w.ta.dir, "nope")},
	} {
		w.ta.err.Reset()
		c := w.ta.do(args...)
		want := exitUsage
		if strings.Contains(name, "inbox") {
			want = exitRefused
		}
		if c != want {
			t.Errorf("%s: exit %d, want %d: %s", name, c, want, w.ta.err.String())
		}
	}
	if got := listing(t, w.home()); !slices.Equal(got, before) {
		t.Errorf("a refused command changed the home:\n%v\n%v", before, got)
	}
	if _, err := os.Lstat(w.out); err == nil {
		t.Error("a refused command made the output folder")
	}
}

func TestWatchRefusesALastCensusFromTheFuture(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0.Add(48*time.Hour), laptopBundle(t, w.ta, t0.Add(47*time.Hour), plan))
	files := w.written(t)
	before := listing(t, w.home())
	// The clock went back: nothing is collected, imported, stored or written.
	c := w.run(t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), bypass))
	if c != exitRefused || !strings.Contains(w.ta.err.String(), "future") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if got := w.written(t); !slices.Equal(got, files) {
		t.Errorf("files: %v", got)
	}
	if got := listing(t, w.home()); !slices.Equal(got, before) {
		t.Errorf("the home changed:\n%v\n%v", before, got)
	}
	// A second behind is as bad as a day: the new census would sort before the old one.
	if c := w.run(t0.Add(48*time.Hour - time.Second)); c != exitRefused {
		t.Errorf("a second behind: exit %d", c)
	}
}

func TestWatchHostileFolders(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links and modes are checked on macOS and Linux")
	}
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	home := w.home()
	ta := w.ta
	real := filepath.Join(ta.dir, "real")
	os.Mkdir(real, 0o700)
	link := filepath.Join(ta.dir, "link")
	os.Symlink(real, link)
	file := filepath.Join(ta.dir, "file")
	os.WriteFile(file, nil, 0o600)
	loose := filepath.Join(ta.dir, "loose")
	os.Mkdir(loose, 0o755)
	os.Chmod(loose, 0o755)
	ta.do("tenant", "init", "beta", "--name", "Beta Example")
	bundles := laptopBundle(t, ta, t0.Add(23*time.Hour), bypass)
	for name, dir := range map[string]string{
		"a link":                                link,
		"a file":                                file,
		"a folder others can use":               loose,
		"a missing parent":                      filepath.Join(ta.dir, "none", "out"),
		"another tenant's data":                 filepath.Join(home, "tenants", "beta", "reports"),
		"a new folder in another tenant's data": filepath.Join(home, "tenants", "beta", "snapshots", "x"),
		"its own keys":                          filepath.Join(home, "tenants", "acme", "keys"),
		"its own snapshots":                     filepath.Join(home, "tenants", "acme", "snapshots"),
		"the tenants folder":                    filepath.Join(home, "tenants"),
	} {
		before := listing(t, home)
		ta.clock = clock.Fixed{T: t0.Add(24 * time.Hour)}
		ta.err.Reset()
		if c := ta.do("watch", "--tenant", "acme", "--out", dir, bundles); c != exitRefused {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
		if got := listing(t, home); !slices.Equal(got, before) {
			t.Errorf("%s: the home changed:\n%v\n%v", name, before, got)
		}
	}
	if entries, _ := os.ReadDir(real); len(entries) != 0 {
		t.Errorf("a file went through a link: %v", entries)
	}
	// The tenant's own reports folder is fine.
	reports := filepath.Join(home, "tenants", "acme", "reports", "watch")
	ta.clock = clock.Fixed{T: t0.Add(24 * time.Hour)}
	if c := ta.do("watch", "--tenant", "acme", "--out", reports, bundles); c != exitOK {
		t.Errorf("own reports folder: exit %d: %s", c, ta.err.String())
	}
}

func TestWatchRefusesAFileThatIsNotOurs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are checked on macOS and Linux")
	}
	w := newWatchWorld(t)
	b0 := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, b0)
	name, _ := w.file(t, "acme-baseline-*.md")
	path := filepath.Join(w.out, name)
	good := read(t, path)

	// The same census again, with the file changed: refused, and kept as it is.
	os.WriteFile(path, []byte("tampered"), 0o600)
	if c := w.run(t0, b0); c != exitRefused || !strings.Contains(w.ta.err.String(), "exists-with-other-content") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if got := read(t, path); string(got) != "tampered" {
		t.Errorf("the file was replaced: %q", got)
	}

	// A link where the file goes is not followed.
	target := filepath.Join(w.ta.dir, "target.txt")
	os.WriteFile(target, []byte("keep"), 0o600)
	os.Remove(path)
	os.Symlink(target, path)
	if c := w.run(t0, b0); c != exitRefused {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if got := read(t, target); string(got) != "keep" {
		t.Errorf("a link was followed: %q", got)
	}
	os.Remove(path)
	os.WriteFile(path, good, 0o600)
	if c := w.run(t0, b0); c != exitOK || !strings.Contains(w.ta.out.String(), "nothing new") {
		t.Errorf("exit %d: %s%s", c, w.ta.out.String(), w.ta.err.String())
	}
}

func TestWatchCreatesAPrivateFolder(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Lstat(w.out)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("%v %v", fi, err)
	}
	// Whatever the scheduler's umask was, the files are private.
	for _, n := range w.written(t) {
		if fi, _ := os.Lstat(filepath.Join(w.out, n)); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", n, fi.Mode())
		}
	}
	if fi, err := os.Lstat(filepath.Join(w.home(), "tenants", "acme", "watch", "lock")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file: %v %v", fi, err)
	}
}

func TestWatchOverlappingRunsRefuseEachOther(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the lock is built for Windows and not run there")
	}
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	b := laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass)

	h, _ := w.ta.home()
	tn, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	root, err := tn.Sub("watch")
	if err != nil {
		t.Fatal(err)
	}
	lock, err := watch.Acquire(root)
	if err != nil {
		t.Fatal(err)
	}
	files, before := w.written(t), listing(t, w.home())
	c := w.run(t0.Add(24*time.Hour), "--expect-every", "25h", b)
	if c != exitBusy || !strings.Contains(w.ta.err.String(), "lock") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if got := w.written(t); !slices.Equal(got, files) {
		t.Errorf("a refused run wrote %v", got)
	}
	if got := listing(t, w.home()); !slices.Equal(got, before) {
		t.Errorf("a refused run changed the home:\n%v\n%v", before, got)
	}
	// Another tenant is not held back.
	w.ta.do("tenant", "init", "beta", "--name", "Beta")
	w.ta.clock = clock.Fixed{T: t0}
	if c := w.ta.do("watch", "--tenant", "beta", "--out", filepath.Join(w.ta.dir, "beta-out"),
		bundleFor(t, w.ta, "beta", "beta-laptop", t0.Add(-time.Hour), plan)); c != exitOK {
		t.Errorf("another tenant: exit %d: %s", c, w.ta.err.String())
	}
	lock.Release()
	root.Close()
	tn.Close()
	h.Close()
	if c := w.run(t0.Add(24*time.Hour), "--expect-every", "25h", b); c != exitOK {
		t.Errorf("after the lock was released: exit %d: %s", c, w.ta.err.String())
	}
}

func TestWatchReleasesTheLockWhenItFails(t *testing.T) {
	w := newWatchWorld(t)
	if c := w.run(t0, filepath.Join(w.ta.dir, "no-bundle.muster.tgz")); c != exitRefused {
		t.Fatalf("exit %d", c)
	}
	if c := w.run(t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)); c != exitOK {
		t.Errorf("a run after a failed one: exit %d: %s", c, w.ta.err.String())
	}
}

func TestWatchRunsAtTheSameTimeEndInOneResult(t *testing.T) {
	w := newWatchWorld(t)
	b0 := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, b0)
	b1 := laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass)
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		other := newTestApp(t)
		other.env["MUSTER_HOME"] = w.home()
		other.clock = clock.Fixed{T: t0.Add(24 * time.Hour)}
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = other.do("watch", "--tenant", "acme", "--out", w.out, b1)
		}()
	}
	wg.Wait()
	ok := 0
	for _, c := range codes {
		switch c {
		case exitOK:
			ok++
		case exitBusy:
		default:
			t.Errorf("exit codes %v", codes)
		}
	}
	if ok == 0 {
		t.Errorf("no run finished: %v", codes)
	}
	if got := w.written(t); len(got) != 2 {
		t.Errorf("files after overlapping runs: %v", got)
	}
	if n := w.snapshotCount(t, "acme"); n != 2 {
		t.Errorf("%d snapshots", n)
	}
}

func TestWatchOneTenantOnly(t *testing.T) {
	w := newWatchWorld(t)
	ta := w.ta
	ta.do("tenant", "init", "beta", "--name", "Beta Secret Name")
	otherHost := "beta-secret-host"
	if c := ta.do("import", "--tenant", "beta", bundleFor(t, ta, "beta", otherHost, t0.Add(-time.Hour), bypass)); c != exitOK {
		t.Fatal(c, ta.err.String())
	}
	ta.clock = clock.Fixed{T: t0}
	if c := ta.do("census", "--tenant", "beta"); c != exitOK {
		t.Fatal(c, ta.err.String())
	}
	own := laptopBundle(t, ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, own)
	w.mustRun(t, t0.Add(24*time.Hour), "--format", "md,json", laptopBundle(t, ta, t0.Add(23*time.Hour), bypass))
	for _, n := range w.written(t) {
		data := string(read(t, filepath.Join(w.out, n)))
		for _, leak := range []string{"Beta Secret Name", otherHost, "beta"} {
			if strings.Contains(strings.ToLower(data), strings.ToLower(leak)) {
				t.Errorf("%s names another tenant (%s)", n, leak)
			}
		}
		if !strings.Contains(n, "acme-") {
			t.Errorf("%s does not carry the tenant", n)
		}
	}
	for _, s := range []string{ta.out.String(), ta.err.String()} {
		if strings.Contains(s, "Beta Secret Name") || strings.Contains(s, otherHost) {
			t.Errorf("output names another tenant:\n%s", s)
		}
	}
	// A bundle made for another tenant is refused, and nothing of it is imported.
	c := w.run(t0.Add(48*time.Hour), bundleFor(t, ta, "beta", otherHost, t0.Add(47*time.Hour), bypass))
	if c != exitRefused {
		t.Errorf("a bundle of another tenant: exit %d: %s", c, ta.err.String())
	}
	if found, _ := filepath.Glob(filepath.Join(w.home(), "tenants", "acme", "bundles", "*", "*beta*")); len(found) != 0 {
		t.Errorf("imported %v", found)
	}
	// With two tenants the run must be told which.
	ta.err.Reset()
	if c := ta.do("watch", "--out", w.out, own); c != exitUsage {
		t.Errorf("no tenant named: exit %d", c)
	}
}

func TestWatchTakesBundlesFromAnInbox(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links are checked on macOS and Linux")
	}
	w := newWatchWorld(t)
	inbox := filepath.Join(w.ta.dir, "inbox")
	os.Mkdir(inbox, 0o700)
	one := laptopBundle(t, w.ta, t0.Add(-2*time.Hour), plan)
	two := laptopBundle(t, w.ta, t0.Add(-time.Hour), bypass)
	for _, b := range []string{one, two} {
		os.Rename(b, filepath.Join(inbox, filepath.Base(b)))
		os.Rename(b+".sha256", filepath.Join(inbox, filepath.Base(b)+".sha256"))
	}
	os.WriteFile(filepath.Join(inbox, "notes.txt"), []byte("hello"), 0o600)
	os.Mkdir(filepath.Join(inbox, "sub"), 0o700)
	os.Symlink(filepath.Join(inbox, filepath.Base(two)), filepath.Join(inbox, bundle.Name("acme", "linked", t0.Add(-3*time.Hour))))
	w.mustRun(t, t0, "--inbox", inbox)
	if !strings.Contains(w.ta.err.String(), "not a regular file") {
		t.Errorf("the link is not said:\n%s", w.ta.err.String())
	}
	snap, _ := latestSnapshot(t, w.ta)
	if got := agentModes(snap); len(got) != 1 || got[0] != "bypassPermissions" {
		t.Errorf("modes %v: the newest bundle was not read", got)
	}
	// The same inbox on the next run imports nothing new and does not fail.
	if c := w.run(t0.Add(time.Hour), "--inbox", inbox); c != exitOK || !strings.Contains(w.ta.err.String(), "already imported") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	// A link as the inbox is refused.
	link := filepath.Join(w.ta.dir, "inbox-link")
	os.Symlink(inbox, link)
	if c := w.run(t0.Add(2*time.Hour), "--inbox", link); c != exitRefused {
		t.Errorf("a linked inbox: exit %d", c)
	}
}

func TestWatchInboxLimitReportsItsCount(t *testing.T) {
	w := newWatchWorld(t)
	inbox := filepath.Join(w.ta.dir, "inbox")
	os.Mkdir(inbox, 0o700)
	var names []string
	for i := range 4 {
		b := laptopBundle(t, w.ta, t0.Add(-time.Duration(i+1)*time.Hour), plan)
		os.Rename(b, filepath.Join(inbox, filepath.Base(b)))
		os.Rename(b+".sha256", filepath.Join(inbox, filepath.Base(b)+".sha256"))
		names = append(names, filepath.Base(b))
	}
	old := inboxMax
	inboxMax = 3
	defer func() { inboxMax = old }()
	w.mustRun(t, t0, "--inbox", inbox)
	if !strings.Contains(w.ta.err.String(), "1 bundle(s) left for the next run") {
		t.Errorf("stderr:\n%s", w.ta.err.String())
	}
	_, md := w.file(t, "acme-baseline-*.md")
	if !strings.Contains(string(md), "1 bundle(s) left for the next run") {
		t.Errorf("the file does not say it:\n%s", md)
	}
	slices.Sort(names)
	stored, _ := filepath.Glob(filepath.Join(w.home(), "tenants", "acme", "bundles", "*", "*.muster.tgz"))
	if len(stored) != 3 {
		t.Errorf("imported %d", len(stored))
	}
}

func TestWatchCollectsThisMachine(t *testing.T) {
	w := newWatchWorld(t)
	var p planted
	fixtureHome(t, w.ta.dir, &p)
	w.mustRun(t, t0, "--collect")
	snap, data := latestSnapshot(t, w.ta)
	tools := map[string]bool{}
	for _, r := range snap.Records {
		if a, ok := r.(*model.Agent); ok {
			tools[a.Tool] = true
		}
	}
	if !tools["claude-code"] {
		t.Errorf("agents %v", tools)
	}
	noSecrets(t, w.home(), &p)
	for _, s := range p.probes() {
		if bytes.Contains(data, []byte(s)) {
			t.Error("a planted secret is in the snapshot")
		}
	}
	// A second run collects again: one more bundle, a diff against the first.
	w.mustRun(t, t0.Add(time.Hour), "--collect", "--expect-every", "2h")
	if _, md := w.file(t, "acme-diff-*.md"); !strings.Contains(string(md), "Result: on time") {
		t.Errorf("%s", md)
	}
}

func TestWatchOutputNeverHoldsRawControlCharacters(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	escapes := strings.NewReplacer("\x1b", `\u001b`, "\u202e", `\u202e`, "\u2800", `\u2800`, "\u200b", `\u200b`, "\r", `\r`)
	name := escapes.Replace("evil\x1b[2J\u202e\u2800\u200bx\r")
	servers := `{"mcpServers":{"` + name + `":{"command":"npx","args":["-y","pkg"]}}}`
	w.mustRun(t, t0.Add(24*time.Hour), "--format", "md,json", bundleWith(t, w.ta, "acme", "bob-laptop", t0.Add(23*time.Hour),
		fileSpec{"~bob/.claude/settings.json", "claude-code/settings", bypass},
		fileSpec{"~bob/.claude.json", "claude-code/mcp", servers}))
	for _, n := range w.written(t) {
		data := string(read(t, filepath.Join(w.out, n)))
		if strings.HasSuffix(n, ".md") && strings.Contains(n, "-diff-") && !strings.Contains(data, `\u{202e}`) {
			t.Errorf("%s: the hostile name is not shown, escaped:\n%s", n, data)
		}
		for _, bad := range []string{"\x1b", "\u202e", "\u2800", "\u200b", "\r"} {
			if strings.Contains(data, bad) {
				t.Errorf("%s holds %q", n, bad)
			}
		}
	}
	if s := w.ta.out.String() + w.ta.err.String(); strings.ContainsAny(s, "\x1b\u202e\u2800\u200b\r") {
		t.Errorf("the terminal output holds a control character: %q", s)
	}
}

func TestWatchWritesOnlyWhatItSays(t *testing.T) {
	w := newWatchWorld(t)
	before := listing(t, filepath.Join(w.home(), "tenants", "acme"))
	b0 := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	w.mustRun(t, t0, b0)
	w.mustRun(t, t0.Add(24*time.Hour), "--format", "md,json", laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass))
	after := listing(t, filepath.Join(w.home(), "tenants", "acme"))
	pattern := regexp.MustCompile(`^(bundles|snapshots|network)(/|$)`)
	for _, line := range after {
		if slices.Contains(before, line) {
			continue
		}
		p, _, _ := strings.Cut(line, " ")
		if !pattern.MatchString(p) {
			t.Errorf("a new path: %s", line)
		}
	}
	if _, err := os.Stat(filepath.Join(w.home(), "tenants", "acme", "watch", "lock")); err != nil {
		t.Errorf("no lock file: %v", err)
	}
	for _, n := range w.written(t) {
		if strings.HasPrefix(n, ".") {
			t.Errorf("a temporary file is left: %s", n)
		}
	}
}

func TestWatchHelpNamesTheCommand(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run([]string{"nope"}, &out, &errb); c != exitUsage || !strings.Contains(errb.String(), "muster watch --out DIR") {
		t.Errorf("%d %s", c, errb.String())
	}
}

func TestWatchStoresNoCensusWhenItCannotWriteTheFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes are checked on macOS and Linux")
	}
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	b := laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass)
	os.Chmod(w.out, 0o500)
	if c := w.run(t0.Add(24*time.Hour), "--expect-every", "25h", b); c != exitRefused {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	os.Chmod(w.out, 0o700)
	if n := w.snapshotCount(t, "acme"); n != 1 {
		t.Errorf("%d snapshots: the census was stored without its file", n)
	}
	// The next run covers the same changes again, from the census before.
	w.mustRun(t, t0.Add(24*time.Hour), "--expect-every", "25h", b)
	_, md := w.file(t, "acme-diff-20270109T091244Z-*.md")
	if !strings.Contains(string(md), "bypassPermissions") || w.snapshotCount(t, "acme") != 2 {
		t.Errorf("%d snapshots\n%s", w.snapshotCount(t, "acme"), md)
	}
}

func TestWatchFileSizeLimitReportsItsCount(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	old := watchFileMax
	watchFileMax = 200
	defer func() { watchFileMax = old }()
	c := w.run(t0.Add(24*time.Hour), laptopBundle(t, w.ta, t0.Add(23*time.Hour), bypass))
	if c != exitRefused || !strings.Contains(w.ta.err.String(), "over the limit of 200") || !regexp.MustCompile(`would be [0-9]+ bytes`).MatchString(w.ta.err.String()) {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if len(w.written(t)) != 1 || w.snapshotCount(t, "acme") != 1 {
		t.Errorf("files %v, %d snapshots", w.written(t), w.snapshotCount(t, "acme"))
	}
}

func TestWatchSaysAMissedRunEvenWhenTheCensusFails(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	stored, _ := filepath.Glob(filepath.Join(w.home(), "tenants", "acme", "bundles", "hst_*", "*.muster.tgz*"))
	for _, f := range stored {
		os.Remove(f)
	}
	files := w.written(t)
	c := w.run(t0.Add(72*time.Hour), "--expect-every", "25h")
	if c != exitRefused || !strings.Contains(w.ta.err.String(), "missed run") || !strings.Contains(w.ta.err.String(), "72h0m0s") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if got := w.written(t); !slices.Equal(got, files) || w.snapshotCount(t, "acme") != 1 {
		t.Errorf("files %v, %d snapshots", got, w.snapshotCount(t, "acme"))
	}
}
