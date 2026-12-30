package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// inboxOf makes an inbox with one bundle for each host, all collected at the
// given time, and returns the folder.
func inboxOf(t *testing.T, w *watchWorld, at time.Time, hosts ...string) string {
	t.Helper()
	dir := filepath.Join(w.ta.dir, "inbox")
	os.MkdirAll(dir, 0o700)
	for _, h := range hosts {
		toInbox(t, dir, bundleFor(t, w.ta, "acme", h, at, plan))
	}
	return dir
}

func toInbox(t *testing.T, dir, b string) {
	t.Helper()
	for _, ext := range []string{"", ".sha256"} {
		if err := os.Rename(b+ext, filepath.Join(dir, filepath.Base(b)+ext)); err != nil {
			t.Fatal(err)
		}
	}
}

func setLimit(t *testing.T, p *int, n int) {
	t.Helper()
	old := *p
	*p = n
	t.Cleanup(func() { *p = old })
}

func (w *watchWorld) importedNames(t *testing.T) []string {
	t.Helper()
	found, _ := filepath.Glob(filepath.Join(w.home(), "tenants", "acme", "bundles", "*", "*.muster.tgz"))
	for i, f := range found {
		found[i] = filepath.Base(f)
	}
	return found
}

func TestWatchReadsNewBundlesWhenTheInboxHoldsManyImportedOnes(t *testing.T) {
	w := newWatchWorld(t)
	setLimit(t, &inboxMax, 3)
	dir := inboxOf(t, w, t0.Add(-time.Hour), "a1", "a2", "a3")
	w.mustRun(t, t0, "--inbox", dir)
	// The names of the new ones sort after every bundle that is already imported.
	inboxOf(t, w, t0.Add(23*time.Hour), "z1", "z2")
	w.mustRun(t, t0.Add(24*time.Hour), "--inbox", dir)
	if got := w.importedNames(t); len(got) != 5 {
		t.Errorf("imported %v", got)
	}
	if strings.Contains(w.ta.err.String(), "left for the next run") {
		t.Errorf("a bundle that is already imported is called left out:\n%s", w.ta.err.String())
	}
}

func TestWatchEmptiesALongInboxOverSeveralRuns(t *testing.T) {
	w := newWatchWorld(t)
	setLimit(t, &inboxMax, 2)
	dir := inboxOf(t, w, t0.Add(-time.Hour), "a1", "a2", "a3", "a4", "a5")
	for i, want := range []int{exitRefused, exitRefused, exitOK} {
		if c := w.run(t0.Add(time.Duration(i)*time.Hour), "--inbox", dir); c != want {
			t.Errorf("run %d: exit %d, want %d: %s", i+1, c, want, w.ta.err.String())
		}
	}
	if got := w.importedNames(t); len(got) != 5 {
		t.Errorf("imported %v", got)
	}
}

func TestWatchInboxGivesEveryMachineATurn(t *testing.T) {
	w := newWatchWorld(t)
	setLimit(t, &inboxMax, 3)
	dir := filepath.Join(w.ta.dir, "inbox")
	for i := range 6 {
		inboxOf(t, w, t0.Add(-time.Duration(i+1)*time.Hour), "aaa-loud")
	}
	inboxOf(t, w, t0.Add(-9*time.Hour), "quiet")
	if c := w.run(t0, "--inbox", dir); c != exitRefused {
		t.Errorf("exit %d with bundles left out", c)
	}
	got := w.importedNames(t)
	newest := bundle.Name("acme", "aaa-loud", t0.Add(-time.Hour))
	if len(got) != 3 || !slices.Contains(got, bundle.Name("acme", "quiet", t0.Add(-9*time.Hour))) || !slices.Contains(got, newest) {
		t.Errorf("imported %v", got)
	}
}

func TestWatchRefusedBundlesDoNotKeepTheirPlaces(t *testing.T) {
	w := newWatchWorld(t)
	setLimit(t, &inboxMax, 4)
	dir := inboxOf(t, w, t0.Add(-time.Hour), "m-real")
	// Names on both sides of it, so that no fixed order reaches it.
	for i := range 6 {
		for _, side := range []string{"a", "z"} {
			os.WriteFile(filepath.Join(dir, bundle.Name("acme", fmt.Sprintf("%s%02d", side, i), t0)), []byte("not a bundle"), 0o600)
		}
	}
	for i := range 40 {
		if w.run(t0.Add(time.Duration(i)*time.Hour), "--inbox", dir) == exitOK {
			t.Fatal("a run that refused bundles exits 0")
		}
		if len(w.importedNames(t)) == 1 {
			return
		}
	}
	t.Error("the real bundle was never read")
}

func TestWatchCutInboxListingIsNotASuccess(t *testing.T) {
	w := newWatchWorld(t)
	setLimit(t, &inboxScan, 2)
	dir := inboxOf(t, w, t0.Add(-time.Hour), "a1", "a2")
	if c := w.run(t0, "--inbox", dir); c != exitRefused || !strings.Contains(w.ta.err.String(), "cut at 2 entries") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
}

// brimfulBundle is valid, and its manifest is as large as one may be. It holds
// a secret, so an import has to write a longer manifest.
func brimfulBundle(t *testing.T, ta *testApp, at time.Time) string {
	t.Helper()
	secret := tokens.Shapes["github-classic"].Good(21)
	content := []byte(`{"env":{"SOME_TOKEN":"` + secret + `"}}`)
	r := rand.New(rand.NewPCG(1, 2))
	pad := make([]byte, 16<<20)
	for i := range pad {
		pad[i] = "0123456789abcdef"[r.IntN(16)]
	}
	build := func(n int) ([]byte, string) {
		m := bundle.Manifest{Tenant: "acme", BundleKind: "host",
			Collector:   bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
			CollectedAt: at.Format(time.RFC3339), Host: bundle.Host{Hostname: model.T("full"), OS: "linux"},
			Limits:  bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4},
			Files:   []bundle.File{{Path: model.T("~bob/.claude/settings.json"), Kind: "claude-code/settings", Scope: "user", User: model.T("bob"), Mode: "0600"}},
			Skipped: []bundle.Skipped{{Path: model.T(string(pad[:n])), Reason: model.T("x")}}}
		var buf bytes.Buffer
		sum, err := bundle.Write(&buf, m, []byte("script\n"), [][]byte{content})
		if err != nil {
			t.Fatal(err)
		}
		return buf.Bytes(), sum
	}
	small, _ := build(10)
	gz, err := gzip.NewReader(bytes.NewReader(small))
	if err != nil {
		t.Fatal(err)
	}
	h, err := tar.NewReader(gz).Next()
	if err != nil {
		t.Fatal(err)
	}
	tgz, sum := build(int(bundle.DefaultLimits().MaxManifest-h.Size) + 10)
	dir, name := t.TempDir(), bundle.Name("acme", "full", at)
	if err := bundle.Save(dir, name, tgz, sum); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestWatchTakesTheCensusWhenOneBundleCannotBeStored(t *testing.T) {
	w := newWatchWorld(t)
	bad := brimfulBundle(t, w.ta, t0.Add(-time.Hour))
	good := laptopBundle(t, w.ta, t0.Add(-time.Hour), plan)
	if c := w.run(t0, bad, good); c != exitRefused {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if !strings.Contains(w.ta.err.String(), filepath.Base(bad)+": refused: ") {
		t.Errorf("the bundle is not named as refused:\n%s", w.ta.err.String())
	}
	if len(w.written(t)) != 1 || w.snapshotCount(t, "acme") != 1 {
		t.Errorf("files %v, %d snapshots: one bundle stopped the census", w.written(t), w.snapshotCount(t, "acme"))
	}
}

func TestWatchSaysAMissedRunBeforeAnythingCanStopIt(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	os.WriteFile(filepath.Join(w.home(), "tenants", "acme", "tenant.toml"), []byte("not toml ["), 0o600)
	if c := w.run(t0.Add(72*time.Hour), "--expect-every", "25h"); c == exitOK || c == exitMissed {
		t.Errorf("exit %d", c)
	}
	if n := strings.Count(w.ta.err.String(), "missed run"); n != 1 {
		t.Errorf("said %d times:\n%s", n, w.ta.err.String())
	}
}

func TestWatchWritesCountsWhenTheChangesAreTooLong(t *testing.T) {
	w := newWatchWorld(t)
	w.mustRun(t, t0, laptopBundle(t, w.ta, t0.Add(-time.Hour), plan))
	setLimit(t, &watchFileMax, 1000)
	b := laptopBundle(t, w.ta, t0.Add(71*time.Hour), bypass)
	c := w.run(t0.Add(72*time.Hour), "--expect-every", "25h", "--format", "md,json", b)
	if c != exitRefused || !strings.Contains(w.ta.err.String(), "over the limit of 1000") {
		t.Errorf("exit %d: %s", c, w.ta.err.String())
	}
	if n := strings.Count(w.ta.err.String(), "missed run"); n != 1 {
		t.Errorf("the missed run is said %d times:\n%s", n, w.ta.err.String())
	}
	if w.snapshotCount(t, "acme") != 2 {
		t.Fatalf("%d snapshots: the next run would compare with the same old census again", w.snapshotCount(t, "acme"))
	}
	_, md := w.file(t, "acme-diff-20270111T091244Z-*.md")
	for _, want := range []string{"MISSED RUN", "over the limit of 1000", "New findings: ", "Records changed: "} {
		if !strings.Contains(string(md), want) {
			t.Errorf("no %q in\n%s", want, md)
		}
	}
	if strings.Contains(string(md), "# Changes since the last census") {
		t.Errorf("the list of changes is in the file:\n%s", md)
	}
	_, js := w.file(t, "acme-diff-20270111T091244Z-*.json")
	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/watch.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate(js); err != nil {
		t.Errorf("schema: %v\n%s", err, js)
	}
	var doc struct {
		Run     string
		Missed  bool
		Diff    json.RawMessage
		Summary struct {
			Changed     int
			FindingsNew map[string]int `json:"findings_new"`
		}
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	total := 0
	for _, n := range doc.Summary.FindingsNew {
		total += n
	}
	if doc.Run != "summary" || !doc.Missed || doc.Diff != nil || doc.Summary.Changed == 0 || total == 0 {
		t.Errorf("%s", js)
	}
	// The run after it is back to normal.
	setLimit(t, &watchFileMax, 1<<20)
	w.mustRun(t, t0.Add(96*time.Hour), "--expect-every", "25h")
}

func TestWatchReadsAMachineHiddenBehindItsOwnName(t *testing.T) {
	for name, at := range map[string]time.Time{"dated in the future": t0.Add(9000 * time.Hour), "dated after the real one": t0.Add(-30 * time.Minute)} {
		t.Run(name, func(t *testing.T) {
			w := newWatchWorld(t)
			setLimit(t, &inboxMax, 4)
			dir := inboxOf(t, w, t0.Add(-time.Hour), "laptop")
			for i := range 12 {
				os.WriteFile(filepath.Join(dir, bundle.Name("acme", "laptop", at.Add(time.Duration(i)*time.Second))), []byte("not a bundle"), 0o600)
			}
			for i := range 40 {
				w.run(t0.Add(time.Duration(i)*time.Hour), "--inbox", dir)
				if len(w.importedNames(t)) == 1 {
					return
				}
			}
			t.Error("the real bundle was never read")
		})
	}
}

func TestInTurnsKeepsEveryNameOnce(t *testing.T) {
	var names []string
	for h := range 5 {
		for i := range h * 3 {
			names = append(names, bundle.Name("acme", fmt.Sprintf("h%d", h), t0.Add(time.Duration(i-4)*time.Hour)))
		}
	}
	slices.Sort(names)
	for i := range 200 {
		got := inTurns(names, t0.Add(time.Duration(i)*time.Minute))
		slices.Sort(got)
		if !slices.Equal(got, names) {
			t.Fatalf("run %d: %v", i, got)
		}
	}
	late, real := bundle.Name("acme", "a", t0.Add(time.Hour)), bundle.Name("acme", "b", t0.Add(-time.Hour))
	for i := range 20 {
		if got := inTurns([]string{late, real}, t0.Add(time.Duration(i)*time.Second)); !slices.Equal(got, []string{real, late}) {
			t.Fatalf("a name dated in the future is not last: %v", got)
		}
	}
	if got := inTurns(nil, t0); len(got) != 0 {
		t.Errorf("%v", got)
	}
}
