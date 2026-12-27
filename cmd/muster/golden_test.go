package main

import (
	"bytes"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// A bundle's digest covers the test user's uid, so it is masked.
var digest = regexp.MustCompile(`[0-9a-f]{64}`)

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	got = digest.ReplaceAll(got, []byte("SHA256"))
	p := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs; run go test ./cmd/muster -update and read the change\n%s", name, got)
	}
}

// office is the first tenant of the small-office world, taken through the
// commands with a fixed key so that its output does not change between runs.
type office struct {
	ta      *testApp
	slug    string
	bundles []string // in the order they were collected
}

func officeWorld(t *testing.T, weeks int) *office {
	t.Helper()
	w, err := worlds.Build("small-office", evalSeed)
	if err != nil {
		t.Fatal(err)
	}
	disk := t.TempDir()
	if err := sim.Write(w, diskFS(disk)); err != nil {
		t.Fatal(err)
	}
	then := t0.Add(-24 * time.Hour)
	fixTimes(t, disk, then)

	ta := newTestApp(t)
	ta.goos, ta.goarch = "darwin", "arm64"
	ta.fixedRoot = t.TempDir()
	tn := w.Tenants[0]
	o := &office{ta: ta, slug: tn.Slug}
	o.do(t, "tenant", "init", tn.Slug, "--name", "Example "+tn.Slug)
	write(t, filepath.Join(ta.env["MUSTER_HOME"], "tenants", tn.Slug, "keys", "collection.key"), strings.Repeat("k", 32))
	kits := filepath.Join(ta.dir, "kits")
	o.do(t, "tenant", "kit", "--out", kits)
	found, _ := filepath.Glob(filepath.Join(kits, "kit-*", "collect.key"))
	if len(found) != 1 {
		t.Fatalf("kits: %v", found)
	}
	week := tn.Weeks[0]
	base := filepath.Join(disk, "tenants", tn.Slug, "week-"+sim.WeekName(0), "hosts")
	for i := range weeks {
		if i == 1 {
			secondWeek(t, base, week)
			fixTimes(t, disk, then)
		}
		ta.clock = clock.Fixed{T: t0.Add(time.Duration(i) * 7 * 24 * time.Hour)}
		for _, h := range week.Hosts {
			ta.hostname = func() (string, error) { return h.Name, nil }
			out := filepath.Join(ta.dir, "out", sim.WeekName(i), h.Name)
			home := filepath.Join(base, h.Name, "home", h.User)
			args := []string{"collect", "--tenant", tn.Slug, "--key", found[0], "--out", out, "--home", home}
			for _, p := range h.Projects {
				args = append(args, "--projects", filepath.Join(home, p))
			}
			o.do(t, args...)
			bundle := onlyBundle(t, out)
			o.bundles = append(o.bundles, bundle)
			o.do(t, "import", bundle)
		}
		o.do(t, "census")
	}
	ta.out.Reset()
	ta.err.Reset()
	return o
}

func fixTimes(t *testing.T, root string, at time.Time) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		return os.Chtimes(p, at, at)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// secondWeek changes what the world, which has one week, leaves alone: the
// first host gets another server and the second loses its skill.
func secondWeek(t *testing.T, base string, week sim.Week) {
	t.Helper()
	first, second := week.Hosts[0], week.Hosts[1]
	write(t, filepath.Join(base, first.Name, "home", first.User, ".cursor", "mcp.json"),
		`{"mcpServers":{"notes":{"command":"npx","args":["-y","notes-server"]}}}`)
	if err := os.RemoveAll(filepath.Join(base, second.Name, "home", second.User, ".claude", "skills")); err != nil {
		t.Fatal(err)
	}
}

func (o *office) do(t *testing.T, args ...string) {
	t.Helper()
	if c := o.ta.do(args...); c != exitOK {
		t.Fatalf("%v: exit %d: %s", args, c, o.ta.err.String())
	}
}
