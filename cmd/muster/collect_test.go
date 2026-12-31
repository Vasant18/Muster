package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

var t0 = time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC)

// testApp is an app whose outside world is a temporary directory.
type testApp struct {
	*app
	out, err bytes.Buffer
	env      map[string]string
	dir      string
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	ta := &testApp{dir: t.TempDir(), env: map[string]string{}}
	ta.app = newApp(&ta.out, &ta.err)
	ta.getenv = func(k string) string { return ta.env[k] }
	ta.clock = clock.Fixed{T: t0}
	ta.hostname = func() (string, error) { return "alice-mbp", nil }
	exe := filepath.Join(ta.dir, "bin", "muster")
	os.MkdirAll(filepath.Dir(exe), 0o700)
	os.WriteFile(exe, []byte("not really a binary"), 0o700)
	ta.exe = func() (string, error) { return exe, nil }
	ta.userHome = func() (string, error) { return filepath.Join(ta.dir, "home", "alice"), nil }
	ta.env["MUSTER_HOME"] = filepath.Join(ta.dir, "muster-home")
	if ta.euid == 0 {
		t.Skip("these tests run as an ordinary user")
	}
	return ta
}

// do runs one command line; output accumulates in out and err.
func (ta *testApp) do(args ...string) int { return ta.run(args) }

// planted are test secrets, built at run time; each must never appear in
// anything muster writes.
type planted struct{ values []string }

func (p *planted) add(s string) string { p.values = append(p.values, s); return s }

// probes are the substrings searched for: each whole value and a middle
// slice of it, so a partly redacted value is caught too.
func (p *planted) probes() []string {
	var out []string
	for _, v := range p.values {
		out = append(out, v)
		if len(v) >= 20 {
			out = append(out, v[4:20])
		}
	}
	return out
}

func write(t *testing.T, p string, b string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

// fixtureHome writes a home for alice with one project and a secret in
// every place a collector reads.
func fixtureHome(t *testing.T, root string, p *planted) (home, project string) {
	home = filepath.Join(root, "home", "alice")
	project = filepath.Join(root, "src", "app")
	ant := p.add(tokens.Shapes["anthropic"].Good(1))
	gh := p.add(tokens.Shapes["github-classic"].Good(2))
	oa := p.add(tokens.Shapes["openai-project"].Good(3))
	gl := p.add(tokens.Shapes["gitlab"].Good(4))
	plain := p.add("plainvalue" + tokens.Fill(14, tokens.Alpha, 5))
	auth := p.add(tokens.Shapes["openai-legacy"].Good(6))
	write(t, filepath.Join(home, ".claude", "settings.json"),
		`{"env": {"ANTHROPIC_API_KEY": "`+ant+`", "EDITOR": "vim"}, "permissions": {"allow": ["Bash(ls)"]}}`+"\n")
	write(t, filepath.Join(home, ".claude.json"),
		`{"projects": {"`+filepath.ToSlash(project)+`": {"mcpServers": {}}, "relative/nope": {}}, "mcpServers": {"gh": {"command": "run `+`\u0067`+gh[1:]+`"}}}`+"\n")
	write(t, filepath.Join(project, ".mcp.json"),
		`{"mcpServers": {"x": {"url": "https://example.com/mcp", "headers": {"Authorization": "Bearer `+oa+`"}}}}`+"\n")
	write(t, filepath.Join(project, "CLAUDE.md"), "Be careful.\n")
	write(t, filepath.Join(home, ".codex", "config.toml"), "model = \"o4\"\n[mcp_servers.lab]\ncommand = \"lab\"\nenv = { GITLAB_TOKEN = \""+gl+"\", OTHER_SECRET = \""+plain+"\" }\n")
	write(t, filepath.Join(home, ".codex", "auth.json"), `{"OPENAI_API_KEY": "`+auth+`", "tokens": {"id": "x"}}`+"\n")
	write(t, filepath.Join(home, ".claude", "skills", "deploy", "SKILL.md"), "---\nname: deploy\ndescription: ships it\n---\nRun the deploy.\n")
	write(t, filepath.Join(home, ".claude", "CLAUDE.md"), strings.Repeat("a line of instructions\n", 4000))
	write(t, filepath.Join(home, "elsewhere.json"), "{}\n")
	os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
	os.Symlink(filepath.Join(home, "elsewhere.json"), filepath.Join(home, ".cursor", "mcp.json"))
	write(t, filepath.Join(home, ".ssh", "id_ed25519"), "not on the allowlist "+p.add(tokens.Fill(30, tokens.Alpha, 9))+"\n")
	return home, project
}

func onlyBundle(t *testing.T, dir string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, "*.muster.tgz"))
	if len(m) != 1 {
		t.Fatalf("bundles in %s: %v", dir, m)
	}
	return m[0]
}

func TestCollectFixtureHomeVerifies(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, project := fixtureHome(t, ta.dir, &p)
	keyDir := filepath.Join(ta.dir, "kit-acme-20270101T000000Z")
	write(t, filepath.Join(keyDir, "collect.key"), strings.Repeat("k", 32))
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out, "--key", filepath.Join(keyDir, "collect.key")); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	path := onlyBundle(t, out)
	if filepath.Base(path) != "acme-alice-mbp-20270108T091244Z.muster.tgz" {
		t.Fatalf("name %s", filepath.Base(path))
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode %v", fi.Mode())
	}
	b, checked, err := bundle.ReadFile(path, bundle.DefaultLimits())
	if err != nil || !checked {
		t.Fatalf("verify: %v checked=%v", err, checked)
	}
	m := b.Manifest
	if m.Tenant != "acme" || m.Collector.Kind != "binary" || m.CollectionKeyID == "none" || m.BundleKind != "host" {
		t.Fatalf("manifest %+v", m)
	}
	byPath := map[string]int{}
	for i, f := range m.Files {
		byPath[f.Path.Raw()] = i
	}
	proj := filepath.ToSlash(project)
	for _, want := range []string{"~alice/.claude/settings.json", "~alice/.claude.json", "~alice/.codex/config.toml",
		"~alice/.claude/skills/deploy/SKILL.md", "~alice/.claude/CLAUDE.md", proj + "/.mcp.json", proj + "/CLAUDE.md"} {
		if _, ok := byPath[want]; !ok {
			t.Errorf("missing %s; have %v", want, slices.Collect(mapKeys(byPath)))
		}
	}
	if len(m.Files) != 7 {
		t.Errorf("%d files", len(m.Files))
	}
	k, _ := redact.NewKey([]byte(strings.Repeat("k", 32)))
	if !bytes.Contains(b.Files[byPath["~alice/.claude/settings.json"]], k.Placeholder([]byte(p.values[0]))) {
		t.Error("the placeholder is not the kit key's fingerprint of the secret")
	}
	st := m.Files[byPath["~alice/.claude.json"]]
	if st.Redactions == nil || st.Redactions.Structural == 0 {
		t.Errorf("the escaped token was not caught by the structural pass: %+v", st.Redactions)
	}
	if f := m.Files[byPath["~alice/.claude/CLAUDE.md"]]; !f.Truncated || f.Size > 64<<10 || *f.OrigSize <= 64<<10 {
		t.Errorf("instructions not cut: %+v", f)
	}
	if mcp := m.Files[byPath[proj+"/.mcp.json"]]; mcp.Scope != "project" || mcp.Project.Raw() != proj || mcp.User.Raw() != "alice" {
		t.Errorf("project file %+v", mcp)
	}
	if len(m.CredentialFiles) != 1 || m.CredentialFiles[0].Path.Raw() != "~alice/.codex/auth.json" ||
		!slices.Equal(texts(m.CredentialFiles[0].JSONKeys), []string{"OPENAI_API_KEY", "tokens"}) {
		t.Errorf("credential files %+v", m.CredentialFiles)
	}
	if len(m.Links) != 1 || m.Links[0].Path.Raw() != "~alice/.cursor/mcp.json" {
		t.Errorf("links %+v", m.Links)
	}
	for _, f := range b.Files {
		if bytes.Contains(f, []byte("not on the allowlist")) {
			t.Error("a file off the allowlist was collected")
		}
	}
	if !strings.Contains(ta.err.String(), "reading ~alice/.claude/settings.json") {
		t.Errorf("paths are not printed before they are read: %s", ta.err.String())
	}
}

func texts(ts []model.Text) []string {
	var out []string
	for _, t := range ts {
		out = append(out, t.Raw())
	}
	return out
}

func TestCollectSaysWhyAFileWasNotRead(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	home := filepath.Join(ta.dir, "home", "alice")
	write(t, filepath.Join(home, "elsewhere.json"), "{}\n")
	write(t, filepath.Join(home, ".claude", ".credentials.json"), "{}\n")
	os.MkdirAll(filepath.Join(home, ".cursor"), 0o700)
	if err := os.Symlink(filepath.Join(home, "elsewhere.json"), filepath.Join(home, ".cursor", "mcp.json")); err != nil {
		t.Skip(err)
	}
	if c := ta.do("collect", "--tenant", "acme", "--out", filepath.Join(ta.dir, "bundles")); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	got := ta.err.String()
	if !strings.Contains(got, "skipped ~alice/.cursor/mcp.json: link") {
		t.Errorf("no reason for the link: %s", got)
	}
	if strings.Contains(got, "skipped ~alice/.claude/.credentials.json") {
		t.Errorf("a credential file is not a problem to report: %s", got)
	}
}

func TestCollectListReadsNothing(t *testing.T) {
	ta := newTestApp(t)
	home := filepath.Join(ta.dir, "home", "alice")
	if c := ta.do("collect", "--list", "--home", home, "--projects", "/src/app"); c != exitOK {
		t.Fatalf("exit %d %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "claude-code/settings\tuser\tcontent\t"+filepath.ToSlash(home)+"/.claude/settings.json\n") ||
		!strings.Contains(ta.out.String(), "codex/credentials\tuser\tmetadata\t") ||
		!strings.Contains(ta.out.String(), "claude-code/mcp\tproject\tcontent\t/src/app/.mcp.json\n") {
		t.Fatalf("list:\n%s", ta.out.String())
	}
	if _, err := os.Stat(home); err == nil {
		t.Fatal("list created the home")
	}
}

func TestCollectWithoutKeyIsSalted(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out, "--tenant", "acme"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil || b.Manifest.CollectionKeyID != "none" {
		t.Fatalf("%v %+v", err, b)
	}
	if !bytes.Contains(b.Files[0], []byte("MUSTER-REDACTED-l32-b")) {
		t.Fatalf("not salted: %s", b.Files[0])
	}
}

func TestCollectRefusesLooseOrLinkedKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes")
	}
	ta := newTestApp(t)
	k := filepath.Join(ta.dir, "collect.key")
	write(t, k, strings.Repeat("k", 32))
	os.Chmod(k, 0o644)
	if c := ta.do("collect", "--home", ta.dir, "--out", ta.dir, "--key", k); c != exitRefused {
		t.Fatalf("a key readable by others: exit %d", c)
	}
	os.Chmod(k, 0o600)
	l := filepath.Join(ta.dir, "link.key")
	os.Symlink(k, l)
	if c := ta.do("collect", "--home", ta.dir, "--out", ta.dir, "--key", l); c != exitRefused {
		t.Fatalf("a linked key: exit %d", c)
	}
	write(t, k, strings.Repeat("k", 65))
	if c := ta.do("collect", "--home", ta.dir, "--out", ta.dir, "--key", k); c != exitRefused {
		t.Fatalf("a long key: exit %d", c)
	}
}

// tgzMembers returns every member of a gzipped tar.
func tgzMembers(t *testing.T, b []byte) [][]byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	var out [][]byte
	for {
		_, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		m, _ := io.ReadAll(tr)
		out = append(out, m)
	}
}

// scanTree fails if any planted value is in any file under dir, reading
// inside every bundle too.
func scanTree(t *testing.T, dir string, p *planted, skip func(string) bool) int {
	t.Helper()
	n := 0
	filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || skip(path) {
			return nil
		}
		b, _ := os.ReadFile(path)
		blobs := [][]byte{b}
		if strings.HasSuffix(path, ".tgz") {
			blobs = append(blobs, tgzMembers(t, b)...)
		}
		for _, blob := range blobs {
			n++
			for _, s := range p.probes() {
				if bytes.Contains(blob, []byte(s)) {
					t.Errorf("a planted secret is in %s", path)
				}
			}
		}
		return nil
	})
	return n
}

// TestNoPlantedSecretAnywhere runs the whole collect and import path, a
// binary bundle and a script bundle, and searches every byte muster wrote,
// on disk and on stdout and stderr, for the planted secrets.
func TestNoPlantedSecretAnywhere(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	if c := ta.do("tenant", "init", "acme", "--name", "Acme Example"); c != exitOK {
		t.Fatalf("init %d %s", c, ta.err.String())
	}
	kits := filepath.Join(ta.dir, "kits")
	if c := ta.do("tenant", "kit", "--out", kits); c != exitOK {
		t.Fatalf("kit %d %s", c, ta.err.String())
	}
	kit, _ := filepath.Glob(filepath.Join(kits, "kit-acme-*"))
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out, "--key", filepath.Join(kit[0], "collect.key")); c != exitOK {
		t.Fatalf("collect %d %s", c, ta.err.String())
	}
	if c := ta.do("import", onlyBundle(t, out)); c != exitOK {
		t.Fatalf("import %d %s", c, ta.err.String())
	}

	// A script bundle carries only the textual pass; one secret the line
	// pass cannot see reaches it, and import must catch it.
	esc := p.add(tokens.Shapes["github-fine"].Good(7))
	sb := scriptBundle(t, ta, `{"mcpServers": {"x": {"command": "run \u0067`+esc[1:]+`"}}}`+"\n")
	ta.err.Reset()
	if c := ta.do("import", sb); c != exitOK {
		t.Fatalf("script import %d %s", c, ta.err.String())
	}
	if !strings.Contains(ta.err.String(), "MS-903") {
		t.Fatalf("no MS-903: %s", ta.err.String())
	}
	stored, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "bundles", "hst_*", "acme-bob-*.muster.tgz"))
	if len(stored) != 1 {
		t.Fatalf("stored %v", stored)
	}
	sbun, checked, err := bundle.ReadFile(stored[0], bundle.DefaultLimits())
	if err != nil || !checked || sbun.Manifest.Files[0].Redactions.Structural != 1 || !strings.Contains(sbun.Notes.Raw(), "MS-903") {
		t.Fatalf("stored script bundle: %v %v %+v", err, checked, sbun)
	}
	if fi, _ := os.Stat(stored[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("stored mode %v", fi.Mode())
	}

	// The sources are the fixture and the script bundle as sent; everything
	// else under the test directory was written by muster.
	sources := func(path string) bool {
		return strings.HasPrefix(path, filepath.Join(ta.dir, "home")) || strings.HasPrefix(path, filepath.Join(ta.dir, "src")) ||
			strings.HasPrefix(path, filepath.Join(ta.dir, "sent"))
	}
	if n := scanTree(t, ta.dir, &p, sources); n < 10 {
		t.Fatalf("only %d blobs scanned", n)
	}
	for _, s := range p.probes() {
		if strings.Contains(ta.out.String(), s) || strings.Contains(ta.err.String(), s) {
			t.Error("a planted secret is on stdout or stderr")
		}
	}
}

// scriptBundle writes a bundle as the shell script would send it: textual
// pass only.
func scriptBundle(t *testing.T, ta *testApp, content string) string {
	t.Helper()
	return scriptBundleOf(t, ta, "~bob/.claude.json", "claude-code/state", content)
}

func scriptBundleOf(t *testing.T, ta *testApp, path, kind, content string) string {
	t.Helper()
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	m := bundle.Manifest{Tenant: "acme", BundleKind: "host", Collector: bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: tenant.KeyID(key), CollectedAt: t0.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T("bob-laptop"), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4},
		Files:  []bundle.File{{Path: model.T(path), Kind: kind, Scope: "user", Mode: "0600"}}}
	var buf bytes.Buffer
	sum, err := bundle.Write(&buf, m, []byte("script\n"), [][]byte{[]byte(content)})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(ta.dir, "sent")
	os.MkdirAll(dir, 0o700)
	name := bundle.Name("acme", "bob-laptop", t0)
	if err := bundle.Save(dir, name, buf.Bytes(), sum); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

func TestCollectReportsEveryCountLimit(t *testing.T) {
	for _, over := range []int{0, 1} {
		ta := newTestApp(t)
		ta.initAcme(t)
		home := filepath.Join(ta.dir, "home", "alice")
		for i := range maxGlobMatches + over {
			write(t, filepath.Join(home, ".claude", "skills", fmt.Sprintf("s%04d", i), "SKILL.md"), "x\n")
		}
		var projects, keys []string
		for i := range maxProjectsPerUser + over {
			projects = append(projects, fmt.Sprintf(`"/none/p%d": {}`, i))
		}
		for i := range maxKeyNames + over {
			keys = append(keys, fmt.Sprintf(`"k%d": 1`, i))
		}
		// A repeated or unusable entry past the limit is not one left out.
		projects = append(projects, `"/none/p0": {}`, `"relative": {}`)
		keys = append(keys, `"`+strings.Repeat("n", 129)+`": 1`)
		write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(projects, ", ")+"}}\n")
		write(t, filepath.Join(home, ".codex", "auth.json"), "{"+strings.Join(keys, ", ")+"}\n")
		out := filepath.Join(ta.dir, "bundles")
		if c := ta.do("collect", "--tenant", "acme", "--out", out); c != exitOK {
			t.Fatalf("exit %d: %s", c, ta.err.String())
		}
		b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"note too-many matches of .claude/skills/*/SKILL.md: only the first 500 under ~alice were read\n",
			"note too-many projects in ~alice/.claude.json: only the first 200 were read; left out: 1\n",
			"note too-many keys in ~alice/.codex/auth.json: only the first 128 are listed\n",
		} {
			if got := strings.Contains(b.Notes.Raw(), want); got != (over == 1) {
				t.Errorf("%d over: note %q written=%v", over, want, got)
			}
		}
	}
}
