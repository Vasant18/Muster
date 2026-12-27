package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func tree(t *testing.T) (root, bin string) {
	t.Helper()
	root, bin = t.TempDir(), t.TempDir()
	put := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range append(append([]string{}, documents...), scripts...) {
		put(filepath.Join(root, name), "content of "+name)
	}
	put(filepath.Join(root, example), "an example")
	put(filepath.Join(root, "docs/collect.md"), "a page")
	put(filepath.Join(root, "docs/.DS_Store"), "left by a file browser")
	for _, p := range platforms {
		put(filepath.Join(bin, p.dir(), p.binary()), "program for "+p.dir())
	}
	return root, bin
}

const example = "examples/office/homes/sam/.claude/settings.json"

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPackIsTheSameTwice(t *testing.T) {
	root, bin := tree(t)
	a, b := t.TempDir(), t.TempDir()
	o := options{version: "v0.1.0", epoch: 1_700_000_000, root: root, bin: bin, out: a}
	if err := pack(o); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(root, "LICENSE"), later, later); err != nil {
		t.Fatal(err)
	}
	o.out = b
	if err := pack(o); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(a)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(platforms)+2 {
		t.Fatalf("want %d files, got %d", len(platforms)+2, len(entries))
	}
	for _, e := range entries {
		if !bytes.Equal(read(t, filepath.Join(a, e.Name())), read(t, filepath.Join(b, e.Name()))) {
			t.Errorf("%s differs", e.Name())
		}
	}
}

func TestPackContentsAndDigests(t *testing.T) {
	root, bin := tree(t)
	out := t.TempDir()
	if err := pack(options{version: "v0.1.0", epoch: 1_700_000_000, root: root, bin: bin, out: out}); err != nil {
		t.Fatal(err)
	}
	sums := string(read(t, filepath.Join(out, "SHA256SUMS")))
	for _, name := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"} {
		file := "muster-v0.1.0-" + name + ".tar.gz"
		h := sha256.Sum256(read(t, filepath.Join(out, file)))
		if !strings.Contains(sums, hex.EncodeToString(h[:])+"  "+file+"\n") {
			t.Errorf("SHA256SUMS has no line for %s:\n%s", file, sums)
		}
	}
	digests := string(read(t, filepath.Join(out, "SCRIPT-DIGESTS")))
	for _, name := range scripts {
		h := sha256.Sum256([]byte("content of " + name))
		if !strings.Contains(digests, hex.EncodeToString(h[:])+"  "+filepath.Base(name)+"\n") {
			t.Errorf("SCRIPT-DIGESTS has no line for %s:\n%s", name, digests)
		}
	}

	z, err := gzip.NewReader(bytes.NewReader(read(t, filepath.Join(out, "muster-v0.1.0-windows-arm64.tar.gz"))))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.ModTime.Unix() != 1_700_000_000 || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: header %+v", h.Name, h)
		}
		got[h.Name] = h.Mode
	}
	const dir = "muster-v0.1.0-windows-arm64/"
	if got[dir+"muster.exe"] != 0o755 || got[dir+"LICENSE"] != 0o644 || got[dir+example] != 0o644 || got[dir+"docs/collect.md"] != 0o644 || len(got) != len(documents)+3 {
		t.Errorf("contents: %v", got)
	}
}

func TestPackRefusesAMissingBinary(t *testing.T) {
	root, bin := tree(t)
	if err := os.Remove(filepath.Join(bin, "linux-arm64", "muster")); err != nil {
		t.Fatal(err)
	}
	if err := pack(options{version: "v0.1.0", epoch: 1, root: root, bin: bin, out: t.TempDir()}); err == nil {
		t.Error("packed without the linux-arm64 binary")
	}
}

func TestPackRefusesALinkAmongTheExamples(t *testing.T) {
	root, bin := tree(t)
	if err := os.Symlink(filepath.Join(root, "LICENSE"), filepath.Join(root, "examples", "link")); err != nil {
		t.Skip(err)
	}
	if err := pack(options{version: "v0.1.0", epoch: 1, root: root, bin: bin, out: t.TempDir()}); err == nil {
		t.Error("packed a link")
	}
}

func TestArchivedPagesLinkOnlyToArchivedFiles(t *testing.T) {
	_, bin := tree(t)
	out := t.TempDir()
	if err := pack(options{version: "v0.1.0", epoch: 1, root: "../..", bin: bin, out: out}); err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(read(t, filepath.Join(out, "muster-v0.1.0-linux-amd64.tar.gz"))))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	pages := map[string]string{}
	for r := tar.NewReader(z); ; {
		h, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		name := strings.TrimPrefix(h.Name, "muster-v0.1.0-linux-amd64/")
		for d := name; d != "."; d = path.Dir(d) {
			have[d] = true
		}
		if strings.HasSuffix(name, ".md") && !strings.HasPrefix(name, "examples/") {
			b, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			pages[name] = string(b)
		}
	}
	link := regexp.MustCompile(`\]\(([^)#\s]+)[^)\s]*\)`)
	code := regexp.MustCompile("(?s)```.*?```|`[^`\n]*`")
	for name, text := range pages {
		for _, m := range link.FindAllStringSubmatch(code.ReplaceAllString(text, ""), -1) {
			if strings.Contains(m[1], "://") {
				continue
			}
			if to := path.Join(path.Dir(name), m[1]); !have[to] {
				t.Errorf("%s links to %s, which is not in the archive", name, m[1])
			}
		}
	}
}

func TestReleaseNotesNameTheScriptDigests(t *testing.T) {
	notes := string(read(t, "../../CHANGELOG.md"))
	for _, name := range scripts {
		h := sha256.Sum256(read(t, "../../"+name))
		if want := hex.EncodeToString(h[:]) + "  " + filepath.Base(name); !strings.Contains(notes, want) {
			t.Errorf("CHANGELOG.md has no line %q", want)
		}
	}
}
