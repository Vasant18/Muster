package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/eval"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
)

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := filepath.ToSlash(value(filepath.Rel(root, p)))
		if d.Type()&fs.ModeSymlink != 0 {
			out[rel] = "-> " + value(os.Readlink(p))
			return nil
		}
		out[rel] = string(read(t, p))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSimCommand(t *testing.T) {
	ta := newTestApp(t)
	dir := filepath.Join(ta.dir, "world")
	if c := ta.do("sim", "small-office", "--out", dir); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	golden(t, "sim.txt", []byte(strings.ReplaceAll(ta.out.String(), dir, "$DIR")))

	want := t.TempDir()
	if err := sim.Write(value(worlds.Build("small-office", evalSeed)), diskFS(want)); err != nil {
		t.Fatal(err)
	}
	if got := tree(t, dir); !reflect.DeepEqual(got, tree(t, want)) {
		t.Error("the world written differs from sim.Write of seed 1")
	}
	if _, err := os.Stat(ta.env["MUSTER_HOME"]); err == nil {
		t.Error("sim made MUSTER_HOME")
	}
}

func TestSimSourceDateEpoch(t *testing.T) {
	ta := newTestApp(t)
	ta.env["SOURCE_DATE_EPOCH"] = "1700000000"
	dir := filepath.Join(ta.dir, "world")
	if c := ta.do("sim", "hostile", "--out", dir); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	fi := value(os.Stat(filepath.Join(dir, "truth.json")))
	if !fi.ModTime().Equal(time.Unix(1700000000, 0)) {
		t.Errorf("truth.json is dated %v", fi.ModTime())
	}
}

func TestSimExitCodes(t *testing.T) {
	ta := newTestApp(t)
	full := filepath.Join(ta.dir, "full")
	write(t, filepath.Join(full, "keep"), "x")
	file := filepath.Join(ta.dir, "file")
	write(t, file, "x")
	out := filepath.Join(ta.dir, "out")
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"sim"}, exitUsage},
		{[]string{"sim", "small-office"}, exitUsage},
		{[]string{"sim", "nowhere", "--out", out}, exitUsage},
		{[]string{"sim", "small-office", "clean-1", "--out", out}, exitUsage},
		{[]string{"sim", "small-office", "--out", out, "--seed", "2"}, exitUsage},
		{[]string{"sim", "small-office", "--out", full}, exitRefused},
		{[]string{"sim", "small-office", "--out", file}, exitRefused},
	} {
		if got := ta.do(c.args...); got != c.want {
			t.Errorf("%v: exit %d, want %d: %s", c.args, got, c.want, ta.err.String())
		}
	}
	ta.env["SOURCE_DATE_EPOCH"] = "yesterday"
	if got := ta.do("sim", "small-office", "--out", out); got != exitUsage {
		t.Errorf("bad SOURCE_DATE_EPOCH: exit %d", got)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused command wrote the world")
	}
	if got := len(tree(t, full)); got != 1 {
		t.Errorf("%d files in the directory that was not empty", got)
	}
}

func TestEvalCommand(t *testing.T) {
	ta := newTestApp(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if c := ta.do("eval", "small-office"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	golden(t, "eval.txt", ta.out.Bytes())
	if left := value(os.ReadDir(tmp)); len(left) != 0 {
		t.Errorf("left in the temporary directory: %v", left)
	}
	if _, err := os.Stat(ta.env["MUSTER_HOME"]); err == nil {
		t.Error("eval made the caller's MUSTER_HOME")
	}

	printed := ta.out.String()
	ta.out.Reset()
	file := filepath.Join(ta.dir, "eval.txt")
	if c := ta.do("eval", "small-office", "--out", file); c != exitOK {
		t.Fatalf("--out: exit %d: %s", c, ta.err.String())
	}
	if ta.out.Len() != 0 || string(read(t, file)) != printed {
		t.Errorf("--out: stdout %q, file differs %v", ta.out.String(), string(read(t, file)) != printed)
	}
}

// The command takes its own route through the pipeline; the counts must agree.
func TestEvalMatchesTests(t *testing.T) {
	r := simulate(t, "small-office")
	want := metricLines(eval.Score(r.world.Truth, r.obs))
	ta := newTestApp(t)
	if c := ta.do("eval", "small-office"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), want) {
		t.Errorf("command printed\n%s\nthe tests count\n%s", ta.out.String(), want)
	}
}

func TestEvalExitCodes(t *testing.T) {
	ta := newTestApp(t)
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"eval"}, exitUsage},
		{[]string{"eval", "nowhere"}, exitUsage},
		{[]string{"eval", "small-office", "clean-1"}, exitUsage},
		{[]string{"eval", "small-office", "--nope"}, exitUsage},
		{[]string{"eval", "small-office", "--out", filepath.Join(ta.dir, "absent", "f")}, exitRefused},
	} {
		if got := ta.do(c.args...); got != c.want {
			t.Errorf("%v: exit %d, want %d: %s", c.args, got, c.want, ta.err.String())
		}
	}
}
