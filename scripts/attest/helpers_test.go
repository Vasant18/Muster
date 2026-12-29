package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testCommit = "0123456789abcdef0123456789abcdef01234567"
	testEpoch  = 1_700_000_000
)

var testParams = params{version: "v0.1.0", tag: "v0.1.0", commit: testCommit, epoch: testEpoch}

var allPlatforms = [][2]string{
	{"darwin", "amd64"}, {"darwin", "arm64"}, {"linux", "amd64"}, {"linux", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"},
}

// A fixture is a small module named like Muster, built for every platform and
// packed with the real dist tool, so the tests read real build information.
var fix struct {
	once      sync.Once
	root, out string
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if fix.root != "" {
		os.RemoveAll(filepath.Dir(fix.root))
	}
	os.Exit(code)
}

func put(t testing.TB, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sh(dir string, env []string, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Dir = dir
	c.Env = append(os.Environ(), env...)
	if out, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("%s %v: %v\n%s", name, args, err, out)
	}
	return nil
}

func write(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0o644)
}

func fixture(t testing.TB) (root, out string) {
	t.Helper()
	fix.once.Do(func() {
		base, err := os.MkdirTemp("", "attest-fixture-")
		if err != nil {
			fix.err = err
			return
		}
		fix.root, fix.out = filepath.Join(base, "src"), filepath.Join(base, "out")
		fix.err = buildFixture(base)
	})
	if fix.err != nil {
		t.Fatal(fix.err)
	}
	return fix.root, copyDir(t, fix.out)
}

// tinyFiles is the source of the fixture: a module named like Muster whose
// program embeds one data file and carries the version and commit stamps.
func tinyFiles() map[string]string {
	files := map[string]string{
		"go.mod":                     "module github.com/Vasant18/muster\n\ngo " + strings.TrimPrefix(runtime.Version(), "go") + "\n",
		"go.sum":                     "",
		"cmd/muster/data/rules.json": `{"rules":[]}`,
		"cmd/muster/main.go": `package main

import _ "embed"

//go:embed data/rules.json
var rules string

var version, commit, date string

func main() { println(version, commit, date, len(rules)) }
`,
	}
	for _, n := range []string{"LICENSE", "README.md", "DESIGN.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md", "scripts/collect-unix.sh", "scripts/collect-windows.ps1", "docs/page.md", "examples/e.json"} {
		files[n] = "content of " + n
	}
	return files
}

func buildFixture(base string) error {
	root := fix.root
	files := tinyFiles()
	for n, c := range files {
		if err := write(filepath.Join(root, n), c); err != nil {
			return err
		}
	}
	for _, p := range allPlatforms {
		ext := ""
		if p[0] == "windows" {
			ext = ".exe"
		}
		err := sh(root, []string{"CGO_ENABLED=0", "GOOS=" + p[0], "GOARCH=" + p[1], "GOFLAGS=-mod=readonly"},
			"go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid= -X main.version=v0.1.0 -X main.commit="+testCommit+" -X main.date=2023-11-14T22:13:20Z",
			"-o", filepath.Join(base, "bin", p[0]+"-"+p[1], "muster"+ext), "./cmd/muster")
		if err != nil {
			return err
		}
	}
	dist := filepath.Join(base, "dist-tool")
	if err := sh("../dist", nil, "go", "build", "-o", dist, "."); err != nil {
		return err
	}
	if err := sh(root, nil, dist, "-version", "v0.1.0", "-epoch", "1700000000", "-root", root, "-bin", filepath.Join(base, "bin"), "-out", fix.out); err != nil {
		return err
	}
	out, err := generate(root, fix.out, testParams)
	if err != nil {
		return err
	}
	return writeAll(fix.out, out)
}

func copyDir(t testing.TB, from string) string {
	t.Helper()
	to := t.TempDir()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(from, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return to
}

func readFile(t testing.TB, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func firstMatch(t testing.TB, dir, suffix string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
	if err != nil || len(m) == 0 {
		t.Fatalf("no %s in %s", suffix, dir)
	}
	return m[0]
}

func edit(t testing.TB, path string, f func([]byte) []byte) {
	t.Helper()
	b := readFile(t, path)
	n := f(append([]byte(nil), b...))
	if bytes.Equal(b, n) {
		t.Fatalf("edit of %s changed nothing", path)
	}
	if err := os.WriteFile(path, n, 0o644); err != nil {
		t.Fatal(err)
	}
}

// testInfo is the build information of a binary with two dependencies.
func testInfo() *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: "go1.27.4",
		Path:      "github.com/Vasant18/muster/cmd/muster",
		Main:      debug.Module{Path: "github.com/Vasant18/muster", Version: "(devel)"},
		Deps: []*debug.Module{
			{Path: "go.yaml.in/yaml/v3", Version: "v3.0.4", Sum: "h1:" + strings.Repeat("B", 43) + "="},
			{Path: "github.com/pelletier/go-toml/v2", Version: "v2.4.3", Sum: "h1:" + strings.Repeat("A", 43) + "="},
		},
		Settings: []debug.BuildSetting{
			{Key: "-buildmode", Value: "exe"},
			{Key: "-compiler", Value: "gc"},
			{Key: "-ldflags", Value: "-s -w -buildid= -X main.version=v0.1.0"},
			{Key: "-trimpath", Value: "true"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "GOARCH", Value: "arm64"},
			{Key: "GOOS", Value: "linux"},
		},
	}
}

func testGoSum() map[string]string {
	return map[string]string{
		"go.yaml.in/yaml/v3 v3.0.4":              "h1:" + strings.Repeat("B", 43) + "=",
		"go.yaml.in/yaml/v3 v3.0.4/go.mod":       "h1:" + strings.Repeat("C", 43) + "=",
		"github.com/pelletier/go-toml/v2 v2.4.3": "h1:" + strings.Repeat("A", 43) + "=",
	}
}

func testInput() sbomInput {
	return sbomInput{
		archive: "muster-v0.1.0-linux-arm64.tar.gz", archiveSHA: strings.Repeat("a1", 32),
		binary: "muster", binarySHA: strings.Repeat("b2", 32),
		info: testInfo(), goSum: testGoSum(), module: "github.com/Vasant18/muster",
		data: []dataFile{
			{path: "internal/catalog/data/catalog.json", sha: strings.Repeat("d4", 32)},
			{path: "cmd/muster/kit/collect-unix.sh", sha: strings.Repeat("c3", 32)},
		},
		p: testParams,
	}
}

func timeOf(sec int64) time.Time { return time.Unix(sec, 0) }

func globAll(t testing.TB, dir, pat string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, pat))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func copyTree(t testing.TB, from string) string {
	t.Helper()
	to := t.TempDir()
	err := filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return write(filepath.Join(to, rel), string(b))
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}
