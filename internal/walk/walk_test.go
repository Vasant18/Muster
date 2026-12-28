package walk

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func reason(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func write(t *testing.T, path, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, dir string, lim Limits) *Walker {
	t.Helper()
	w, err := Open(dir, lim, -1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w
}

func TestWalkNeverFollowsLinks(t *testing.T) {
	outside := t.TempDir()
	write(t, filepath.Join(outside, "secret"), "SECRET")
	dir := t.TempDir()
	write(t, filepath.Join(dir, "d", "a.txt"), "a")
	write(t, filepath.Join(dir, "inside-secret"), "SECRET")
	for name, target := range map[string]string{
		"linkdir":  "d",
		"linkfile": "d/a.txt",
		"inlink":   "inside-secret",
		"out":      outside,
		"outfile":  filepath.Join(outside, "secret"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	w := open(t, dir, Limits{})
	var opened []string
	w.OnOpen = func(rel string) { opened = append(opened, rel) }

	links := map[string]string{}
	err := w.Walk(".", func(e Entry) error {
		if strings.HasPrefix(e.Path, "linkdir/") || strings.HasPrefix(e.Path, "out/") {
			t.Errorf("walk descended into a link: %q", e.Path)
		}
		if e.Type == TypeLink {
			links[e.Path] = e.Target
		}
		if e.Type == TypeRegular {
			if _, _, err := w.ReadFile(e.Path, 0); err != nil {
				t.Errorf("read %q: %v", e.Path, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 5 || links["linkdir"] != "d" {
		t.Errorf("links recorded = %v", links)
	}
	for _, rel := range []string{"linkdir", "linkfile", "inlink", "out", "outfile", "linkdir/a.txt", "out/secret"} {
		data, _, err := w.ReadFile(rel, 0)
		if err == nil || reason(err) != ReasonLink {
			t.Errorf("ReadFile(%q) = %q, %v; want a link refusal", rel, data, err)
		}
	}
	for _, rel := range opened {
		if _, ok := links[rel]; ok || strings.HasPrefix(rel, "linkdir/") || strings.HasPrefix(rel, "out/") {
			t.Errorf("opened a link path %q", rel)
		}
	}
	if err := w.Walk("linkdir", func(Entry) error { return nil }); reason(err) != ReasonNotRegular {
		t.Errorf("Walk(linkdir) = %v", err)
	}
}

// TestWalkRaceSwapToLink swaps a regular file and a link to a secret under
// the same name while the walker reads it. The walker must never return the
// secret.
func TestWalkRaceSwapToLink(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "secret"), "SECRET")
	write(t, filepath.Join(dir, "f"), "safe")
	w := open(t, dir, Limits{})

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		reg, lnk := filepath.Join(dir, "tmp-r"), filepath.Join(dir, "tmp-l")
		for !stop.Load() {
			os.WriteFile(reg, []byte("safe"), 0o600)
			os.Rename(reg, filepath.Join(dir, "f"))
			os.Symlink("secret", lnk)
			os.Rename(lnk, filepath.Join(dir, "f"))
		}
	}()
	counts := map[string]int{}
	// Reads go on for a while, then until both states were seen: a loaded
	// machine may run the swapper rarely.
	start := time.Now()
	for time.Since(start) < 1500*time.Millisecond ||
		(counts["ok"] == 0 || counts[ReasonLink] == 0) && time.Since(start) < time.Minute {
		data, _, err := w.ReadFile("f", 0)
		if err != nil {
			counts[reason(err)]++
			continue
		}
		if string(data) != "safe" {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("link check failed: read %q through a swapped-in link", data)
		}
		counts["ok"]++
	}
	stop.Store(true)
	wg.Wait()
	for r := range counts {
		if !slices.Contains([]string{"ok", ReasonLink, ReasonChanged, ReasonUnreadable}, r) {
			t.Errorf("outcome check failed: unexpected outcome %q", r)
		}
	}
	t.Logf("outcomes: %v", counts)
	if counts["ok"] == 0 || counts[ReasonLink] == 0 {
		t.Errorf("both-states check failed: the file and the link were not both seen in a minute: %v", counts)
	}
}

func TestWalkLimitsReportThemselves(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		write(t, filepath.Join(dir, "many", n), n)
	}
	write(t, filepath.Join(dir, "deep", "1", "2", "3", "f"), "x")
	write(t, filepath.Join(dir, "big"), strings.Repeat("x", 20))
	w := open(t, dir, Limits{MaxEntries: 3, MaxDepth: 2, MaxFile: 10, MaxPath: 40})

	var seen []string
	if err := w.Walk(".", func(e Entry) error { seen = append(seen, e.Path); return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(seen, "many/c") || slices.Contains(seen, "many/d") || slices.Contains(seen, "deep/1/2/3") {
		t.Errorf("limits not applied: %v", seen)
	}
	if _, _, err := w.ReadFile("big", 0); reason(err) != ReasonTooLarge {
		t.Errorf("big file: %v", err)
	}
	if _, _, err := w.ReadFile(strings.Repeat("a/", 25)+"f", 0); reason(err) != ReasonPathTooLong {
		t.Errorf("long path: %v", err)
	}
	got := map[string]bool{}
	for _, n := range w.Notes() {
		got[n.Reason] = true
		if n.Rule != "MS-900" {
			t.Errorf("limit note rule %q", n.Rule)
		}
	}
	for _, r := range []string{ReasonTooMany, ReasonTooDeep, ReasonTooLarge, ReasonPathTooLong} {
		if !got[r] {
			t.Errorf("no note for %s; notes %v", r, w.Notes())
		}
	}
}

func TestWalkBadPathsRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "a", "b"), "x")
	w := open(t, dir, Limits{})
	for _, rel := range []string{"", "/etc/passwd", "../x", "a/../a/b", "a//b", "a/./b", "a/b\x00", "a/"} {
		if _, _, err := w.ReadFile(rel, 0); !errors.Is(err, ErrRefused) {
			t.Errorf("ReadFile(%q) = %v", rel, err)
		}
	}
	if _, _, err := w.ReadFile("a", 0); reason(err) != ReasonNotRegular {
		t.Errorf("directory read: %v", err)
	}
}

func TestWalkForeignOwnerRefused(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "f"), "x")
	w, err := Open(dir, Limits{}, os.Getuid()+1)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	e, _ := w.Lstat("f")
	if e.UID < 0 {
		t.Skip("platform reports no owner")
	}
	if _, _, err := w.ReadFile("f", 0); reason(err) != ReasonForeignOwner {
		t.Errorf("foreign owner: %v", err)
	}
}

func TestWalkAbsentPathIsNotARefusal(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "d", "f"), "x")
	w := open(t, dir, Limits{})
	for _, rel := range []string{"gone-abc123", "d/gone-abc123", "gone-abc123/f", "d/gone-abc123/f"} {
		_, lerr := w.Lstat(rel)
		_, _, rerr := w.ReadFile(rel, 0)
		werr := w.Walk(rel, func(Entry) error { return nil })
		for _, err := range []error{lerr, rerr, werr} {
			if !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "abc123") {
				t.Errorf("%q: error = %v", rel, err)
			}
		}
	}
	if n := w.Notes(); len(n) != 0 {
		t.Errorf("notes: %+v", n)
	}
}

func TestWalkErrorsCarryNoPath(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "token-abc123"), strings.Repeat("x", 100))
	w := open(t, dir, Limits{MaxFile: 10})
	_, _, err := w.ReadFile("token-abc123", 0)
	if err == nil || strings.Contains(err.Error(), "abc123") || strings.Contains(err.Error(), "xxxx") {
		t.Errorf("error = %v", err)
	}
}

func TestWalkFileGrowingPastLimitRefused(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	write(t, p, "small")
	w := open(t, dir, Limits{MaxFile: 10})
	w.OnOpen = func(string) { write(t, p, strings.Repeat("x", 50)) }
	if data, _, err := w.ReadFile("f", 0); reason(err) != ReasonTooLarge {
		t.Errorf("grown file = %d bytes, %v", len(data), err)
	}
}
