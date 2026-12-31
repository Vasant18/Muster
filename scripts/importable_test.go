package scripts

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// takeIn imports the one bundle in a folder into a copy of the tenant and takes
// a census of it, with the binary.
func takeIn(t *testing.T, w *world, tenantHome, bin, out, who string) {
	t.Helper()
	env := w.env("MUSTER_HOME=" + cloneHome(t, tenantHome))
	for _, args := range [][]string{{"import", "--tenant", "acme", onlyBundle(t, out)}, {"census", "--tenant", "acme"}} {
		r := runIn(t, env, append([]string{bin}, args...)...)
		if r.code != 0 && !(args[0] == "census" && r.code == 1) {
			t.Fatalf("%s: %s: exit %d: %s", who, args[0], r.code, r.stderr[max(0, len(r.stderr)-600):])
		}
	}
}

// The worst trees a collector meets: very long names, content that packs a
// thousand to one and many links. Import takes what each collector writes.
func TestImportAcceptsWhatEveryCollectorWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the names are longer than Windows takes")
	}
	w := newWorld(t)
	bin := musterBinary(t)
	tenantHome, key := acme(t, w, bin)
	w.key = key
	root := t.TempDir()
	home, project := filepath.Join(root, "alice"), filepath.Join(root, strings.Repeat("a", 200), strings.Repeat("a", 200), "p")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), "x\n")
	alike := strings.Repeat("aaaaaaaaaaaaaaa\n", 4096)
	for i := range 40 {
		put(t, filepath.Join(project, ".cursor", "rules", fmt.Sprintf("%s%02d.mdc", strings.Repeat("a", 150), i)), alike)
	}
	odd := filepath.Join(root, strings.Repeat("\x01", 200), strings.Repeat("\x01", 200), "p")
	if err := os.MkdirAll(filepath.Join(odd, ".claude", "agents"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := range 150 {
		if err := os.Symlink("nowhere", filepath.Join(odd, ".claude", "agents", fmt.Sprintf("l%03d.md", i))); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ name, project string }{{"content", project}, {"links", odd}} {
		args := []string{"--home", home, "--projects", c.project}
		t.Run(c.name+"/binary", func(t *testing.T) {
			out := filepath.Join(t.TempDir(), "out")
			if r := runIn(t, w.env("MUSTER_COLLECT_KEY="+w.key), append([]string{bin, "collect", "--tenant", "acme", "--out", out}, args...)...); r.code != 0 {
				t.Fatalf("exit %d: %s", r.code, r.stderr)
			}
			takeIn(t, w, tenantHome, bin, out, "binary")
		})
		for _, tw := range bundleTwins(t) {
			t.Run(c.name+"/"+tw.name, func(t *testing.T) {
				_, out, _ := w.collect(t, tw, args...)
				takeIn(t, w, tenantHome, bin, out, tw.name)
			})
		}
	}
}

// Each limit of a bundle holds in a script too, and says so.
func TestScriptBundleStaysUnderTheLimitsOfImport(t *testing.T) {
	w := newWorld(t)
	bin := musterBinary(t)
	tenantHome, key := acme(t, w, bin)
	w.key = key
	home := filepath.Join(t.TempDir(), "alice")
	put(t, filepath.Join(home, ".claude", "CLAUDE.md"), strings.Repeat("x", 250)+"\n")
	put(t, filepath.Join(home, ".claude", "settings.json"), `{"env":{"A_TOKEN":"abcdefgh"}}`+"\n")
	for i := range 5 {
		put(t, filepath.Join(home, ".claude", "skills", fmt.Sprint(i), "SKILL.md"), strings.Repeat("y", 100)+"\n")
		put(t, filepath.Join(home, ".claude", "agents", fmt.Sprintf("a%d.md", i)), "x\n")
	}
	if runtime.GOOS != "windows" {
		for i := range 5 {
			if err := os.Symlink("nowhere", filepath.Join(home, ".claude", "agents", fmt.Sprintf("l%d.md", i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, tw := range bundleTwins(t) {
		if i != 0 && !isPowerShell(tw) {
			continue
		}
		for _, c := range []struct {
			limit string
			value int
			note  string
		}{
			{"mu_max_content", 300, "note the bundle holds at most 300 bytes of files; the rest were not read\n"},
			{"mu_max_file_bytes", 900, "note the bundle holds at most 900 bytes of file entries; the rest were not read\n"},
			{"mu_max_skipped_bytes", 200, "note too-many skipped paths to list: "},
			{"mu_max_member", 31, "skipped ~alice/.claude/settings.json: too-large\n"},
			{"mu_max_path", 20, "skipped ~alice/.claude/settings.json: path-too-long\n"},
		} {
			if c.limit == "mu_max_skipped_bytes" && runtime.GOOS == "windows" {
				continue
			}
			t.Run(tw.name+"/"+c.limit, func(t *testing.T) {
				b, out, _ := w.collect(t, lowered(t, tw, c.limit, c.value), "--home", home)
				if !strings.Contains(b.Notes.Raw(), c.note) {
					t.Errorf("no %q\n%s", c.note, b.Notes.Raw())
				}
				takeIn(t, w, tenantHome, bin, out, tw.name)
			})
		}
	}
}
