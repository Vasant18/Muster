package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A trailing slash makes the system follow the link it names, so what is judged
// has to be what is opened.
func TestProjectBehindALinkAndASlashIsRefused(t *testing.T) {
	root := t.TempDir()
	alice, bob := filepath.Join(root, "alice"), filepath.Join(root, "bob")
	for _, d := range []string{alice, filepath.Join(bob, "secret")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(alice, "link")
	if err := os.Symlink(filepath.Join(bob, "secret"), link); err != nil {
		t.Skip("cannot make a link here")
	}
	fi, err := os.Stat(bob)
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{a: &app{}, seen: map[string]bool{}, known: []fs.FileInfo{fi}}
	dir := link + string(filepath.Separator)
	c.project(dir, account{home: alice, uid: -1})
	want := filepath.ToSlash(dir) + " other-home"
	var got []string
	for _, s := range c.skipped {
		got = append(got, s.Path.Raw()+" "+s.Reason.Raw())
	}
	if !slices.Contains(got, want) {
		t.Errorf("skipped %q, want %q", got, want)
	}
}
