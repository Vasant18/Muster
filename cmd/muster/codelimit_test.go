package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/repo"
)

func codeTree(t *testing.T, dir string, binary, text int) {
	t.Helper()
	at := func(i int) string {
		return filepath.Join(dir, fmt.Sprintf("d%02d", i/1000), fmt.Sprintf("f%05d.py", i))
	}
	for i := range binary {
		write(t, at(i), "\x00\xff\x00")
	}
	for i := binary; i < binary+text; i++ {
		write(t, at(i), "x = 1\n")
	}
}

// Files that are dropped must not use up the limit and leave it unsaid.
func TestTheSourceFileLimitIsSaidAfterAFileIsDropped(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	dir := filepath.Join(ta.dir, "widgets")
	codeTree(t, dir, 1, repo.MaxCodeFiles+2)
	if c := ta.do("repo", dir); c != exitOK {
		t.Fatalf("repo: exit %d: %s", c, ta.err.String())
	}
	out := ta.out.String()
	// One more than the scanner reads is given to it, and no more are opened.
	if !strings.Contains(out, fmt.Sprintf("%d file(s) read", repo.MaxCodeFiles+1)) {
		t.Errorf("the count limit does not stop the reading:\n%.200s", out)
	}
	if !strings.Contains(out, "more than 5,000 source files") {
		t.Errorf("the limit is not reported:\n%s", out)
	}
}

func TestSourceFilesNotTriedAreCounted(t *testing.T) {
	old := maxCodeTries
	maxCodeTries = 5
	defer func() { maxCodeTries = old }()
	subject := map[string]string{}
	ta := newTestApp(t)
	ta.initAcme(t)
	for _, name := range []string{"widgets", "gadgets"} {
		dir := filepath.Join(ta.dir, name)
		codeTree(t, dir, 4, 4)
		ta.out.Reset()
		if c := ta.do("repo", dir); c != exitOK {
			t.Fatalf("repo: exit %d: %s", c, ta.err.String())
		}
		got := subjects(ta.out.String(), "MS-902", "d00/f00005.py")
		if len(got) != 1 || !strings.Contains(ta.out.String(), "3 source files were not tried") {
			t.Fatalf("%s:\n%s", name, ta.out.String())
		}
		subject[got[0]] = name
	}
	if len(subject) != 2 {
		t.Error("two repositories have one subject")
	}
}
