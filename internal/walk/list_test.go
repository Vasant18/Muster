package walk

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestListNamesAFolderAndLeavesNoNote(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"s/b", "s/a", "s/sub/deep", "s/closed/x", "other"} {
		write(t, filepath.Join(dir, filepath.FromSlash(p)), "x")
	}
	if err := os.Symlink("sub", filepath.Join(dir, "s", "link")); err != nil {
		t.Fatal(err)
	}
	w := open(t, dir, DefaultLimits())
	names := func(rel string) (out []string, complete bool) {
		ents, complete := w.List(rel)
		for _, e := range ents {
			out = append(out, e.Path)
		}
		return out, complete
	}
	got, complete := names("s")
	if !complete || !slices.Equal(got, []string{"s/a", "s/b", "s/closed", "s/link", "s/sub"}) {
		t.Errorf("%v %q", complete, got)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		closed := filepath.Join(dir, "s", "closed")
		if err := os.Chmod(closed, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(closed, 0o700) })
		if _, complete := names("s/closed"); complete {
			t.Error("an unreadable folder was listed in full")
		}
	}
	if _, complete := names("gone"); complete {
		t.Error("a folder that is not there was listed in full")
	}
	small := DefaultLimits()
	small.MaxEntries = 2
	if ents, complete := open(t, dir, small).List("s"); complete || len(ents) != 2 {
		t.Errorf("past the entry limit: %v %d", complete, len(ents))
	}
	if n := w.Notes(); len(n) != 0 {
		t.Errorf("notes %+v", n)
	}
}
