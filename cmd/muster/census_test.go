package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
)

func latestSnapshot(t *testing.T, ta *testApp) (*census.Snapshot, []byte) {
	t.Helper()
	h, _ := ta.home()
	defer h.Close()
	tn, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	root, err := tn.Sub("snapshots")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	st := store.New(root, "acme")
	name, err := st.Latest()
	if err != nil || name == "" {
		t.Fatalf("no snapshot: %v", err)
	}
	data, err := st.Read(name)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := census.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return snap, data
}

// laptopBundle is one machine's bundle collected at the given time.
func laptopBundle(t *testing.T, ta *testApp, at time.Time, settings string) string {
	t.Helper()
	return oneFileBundle(t, ta, at, bundle.File{Path: model.T("~bob/.claude/settings.json"), Kind: "claude-code/settings",
		Scope: "user", User: model.T("bob"), Mode: "0600"}, settings)
}

// oneFileBundle is that machine's bundle holding one file.
func oneFileBundle(t *testing.T, ta *testApp, at time.Time, file bundle.File, content string) string {
	t.Helper()
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	m := bundle.Manifest{Tenant: "acme", BundleKind: "host",
		Collector:       bundle.Collector{Kind: "script-sh", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: tenant.KeyID(key), CollectedAt: at.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T("bob-laptop"), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4},
		Files:  []bundle.File{file}}
	var buf bytes.Buffer
	sum, err := bundle.Write(&buf, m, []byte("script\n"), [][]byte{[]byte(content)})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(ta.dir, "sent")
	os.MkdirAll(dir, 0o700)
	name := bundle.Name("acme", "bob-laptop", at)
	if err := bundle.Save(dir, name, buf.Bytes(), sum); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, name)
}

const bypass = `{"permissions":{"defaultMode":"bypassPermissions"}}`

func agentModes(s *census.Snapshot) []string {
	var out []string
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok {
			out = append(out, a.Modes["user.permission_mode"].Raw())
		}
	}
	return out
}

func TestCollectImportCensus(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	keyDir := filepath.Join(ta.dir, "kit-acme-20270101T000000Z")
	write(t, filepath.Join(keyDir, "collect.key"), string(key))
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out, "--key", filepath.Join(keyDir, "collect.key")); c != exitOK {
		t.Fatalf("collect %d: %s", c, ta.err.String())
	}
	if c := ta.do("import", onlyBundle(t, out)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	snap, data := latestSnapshot(t, ta)
	tools := map[string]bool{}
	for _, r := range snap.Records {
		if a, ok := r.(*model.Agent); ok {
			tools[a.Tool] = true
		}
	}
	if !tools["claude-code"] || !tools["codex"] {
		t.Errorf("agents %v", tools)
	}
	if len(snap.Inputs) != 1 || snap.Inputs[0].Refused != 0 {
		t.Errorf("inputs %+v", snap.Inputs)
	}
	if len(snap.Findings) == 0 {
		t.Error("no findings")
	}
	for i, secret := range p.probes() {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("planted secret %d is in the snapshot", i)
		}
	}
	// A second run reads the first as the previous census.
	if c := ta.do("census", "--tenant", "acme"); c != exitOK {
		t.Fatalf("second census %d: %s", c, ta.err.String())
	}
}

func TestCensusReadsTheNewestBundleOfAHost(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	for _, b := range []string{
		laptopBundle(t, ta, t0.Add(-48*time.Hour), bypass),
		laptopBundle(t, ta, t0.Add(-time.Hour), `{"permissions":{"defaultMode":"plan"}}`),
		laptopBundle(t, ta, t0.Add(72*time.Hour), bypass),
	} {
		if c := ta.do("import", b); c != exitOK {
			t.Fatalf("import %d: %s", c, ta.err.String())
		}
	}
	ta.err.Reset()
	if c := ta.do("census"); c != exitRefused {
		t.Errorf("a bundle from the future must be reported: exit %d", c)
	}
	if !strings.Contains(ta.err.String(), "future") {
		t.Errorf("message %q", ta.err.String())
	}
	snap, _ := latestSnapshot(t, ta)
	if got := agentModes(snap); len(snap.Inputs) != 1 || len(got) != 1 || got[0] != "plan" {
		t.Errorf("inputs %d modes %v", len(snap.Inputs), got)
	}
}

func TestCensusDoesNotRollAHostBack(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("import", laptopBundle(t, ta, t0.Add(-time.Hour), bypass)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	stored, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "bundles", "hst_*", "*.muster.tgz*"))
	for _, f := range stored {
		os.Remove(f)
	}
	if c := ta.do("import", laptopBundle(t, ta, t0.Add(-48*time.Hour), `{}`)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	ta.err.Reset()
	if c := ta.do("census"); c != exitRefused {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.err.String(), "read a newer bundle") {
		t.Errorf("message %q", ta.err.String())
	}
}

func TestCensusLeavesOutAChangedBundle(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	stored, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "bundles", "hst_*", "*.muster.tgz"))
	other, err := os.ReadFile(laptopBundle(t, ta, t0.Add(-time.Hour), `{}`))
	if err != nil || len(stored) != 1 {
		t.Fatal(stored, err)
	}
	os.Chmod(stored[0], 0o600)
	write(t, stored[0], string(other))
	os.Chmod(stored[0], 0o400)
	ta.err.Reset()
	if c := ta.do("census"); c != exitRefused {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.err.String(), "digest") {
		t.Errorf("message %q", ta.err.String())
	}
}

// A path with a line break must not write a second line into notes.txt.
func TestImportedSecretBecomesAFindingOnItsFileOnly(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	secret := "ghp_" + strings.Repeat("X", 36)
	odd := "~bob/a\nMS-903 ~bob/b line 1\n/.mcp.json"
	content := `{"mcpServers":{"x":{"command":"x","env":{"GITHUB_TOKEN":"` + secret + `"}}}}`
	if c := ta.do("import", scriptBundleOf(t, ta, odd, "claude-code/mcp", content)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	stored, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "bundles", "hst_*", "*.muster.tgz"))
	if len(stored) != 1 {
		t.Fatal(stored)
	}
	b, _, err := bundle.ReadFile(stored[0], bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(b.Notes.Raw(), "\n") {
		if strings.HasPrefix(line, "MS-903 ~bob/b ") {
			t.Errorf("forged line %q", line)
		}
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	snap, data := latestSnapshot(t, ta)
	n := 0
	for _, f := range snap.Findings {
		if f.Rule == "MS-903" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d MS-903 findings", n)
	}
	if bytes.Contains(data, []byte(secret)) {
		t.Error("the secret is in the snapshot")
	}
}

func TestCensusNeedsABundleAndNoArguments(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("census"); c != exitRefused {
		t.Errorf("no bundles: exit %d", c)
	}
	if c := ta.do("census", "extra"); c != exitUsage {
		t.Errorf("argument: exit %d", c)
	}
}

func TestCensusReadsAcceptedFindings(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("import", laptopBundle(t, ta, t0, bypass)); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	path := filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "accepted.toml")
	write(t, path, "not = [toml\n")
	os.Chmod(path, 0o600)
	if c := ta.do("census"); c != exitRefused {
		t.Errorf("a broken accepted.toml must stop the census: exit %d %s", c, ta.err.String())
	}
}
