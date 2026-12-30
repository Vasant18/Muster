package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// processFixture collects the fixture home with a process list written to a
// file, and returns the bundle and the secrets that were planted in the list.
func processFixture(t *testing.T, ta *testApp, list func(p *planted) string, extra ...string) (*bundle.Bundle, string, *planted) {
	t.Helper()
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	key, _ := tn.Key()
	tn.Close()
	h.Close()
	keyDir := filepath.Join(ta.dir, "kit-acme-20270101T000000Z")
	write(t, filepath.Join(keyDir, "collect.key"), string(key))
	file := filepath.Join(ta.dir, "processes.txt")
	write(t, file, list(&p))
	out := filepath.Join(ta.dir, "out")
	args := append([]string{"collect", "--home", home, "--out", out, "--key", filepath.Join(keyDir, "collect.key"), "--processes", file}, extra...)
	if c := ta.do(args...); c != exitOK {
		t.Fatalf("collect %d: %s", c, ta.err.String())
	}
	path := onlyBundle(t, out)
	b, checked, err := bundle.ReadFile(path, bundle.DefaultLimits())
	if err != nil || !checked {
		t.Fatalf("verify: %v checked=%v", err, checked)
	}
	return b, path, &p
}

func processFile(t *testing.T, b *bundle.Bundle) (bundle.File, []byte) {
	t.Helper()
	for i, f := range b.Manifest.Files {
		if f.Kind == procs.Kind {
			return f, b.Files[i]
		}
	}
	t.Fatal("the bundle holds no process list")
	return bundle.File{}, nil
}

func TestCollectStoresTheProcessListRedactedAndHashed(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	b, _, p := processFixture(t, ta, func(p *planted) string {
		gh := p.add(tokens.Shapes["github-classic"].Good(11))
		pw := p.add("pw" + tokens.Fill(18, tokens.Alpha, 12))
		jk := p.add(tokens.Shapes["openai-project"].Good(13))
		return "1 root /sbin/init\n" +
			"2 alice /usr/local/bin/codex exec --password " + pw + "\n" +
			"3 alice /opt/run " + gh + "\n" +
			`{"pid":4,"user":"alice","args":["/opt/run"],"` + jk + `":1}` + "\n"
	})
	f, content := processFile(t, b)
	if f.Path.Raw() != procs.Path || f.Scope != "" || f.Mode != "0600" || len(f.SHA256) != 64 || f.Size != int64(len(content)) ||
		f.OrigSize == nil || f.Truncated || f.Redactions == nil || f.Redactions.Textual+f.Redactions.Structural < 3 {
		t.Fatalf("manifest entry %+v", f)
	}
	for _, s := range p.probes() {
		if bytes.Contains(content, []byte(s)) {
			t.Errorf("a secret is in the stored list: %q", content)
		}
		if strings.Contains(ta.err.String(), s) || strings.Contains(ta.out.String(), s) {
			t.Error("a secret reached the terminal")
		}
	}
	// the secret JSON key became a placeholder, which is a key the format does not define
	if got := procs.Parse(content); len(got.Entries) != 4 || got.Counts != (procs.Counts{UnknownKeys: 1}) {
		t.Fatalf("%+v", got.Counts)
	}
	if !strings.Contains(ta.err.String(), "process list: 4 records") {
		t.Errorf("stderr: %s", ta.err.String())
	}
}

func TestCollectWithoutAListHoldsNone(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range b.Manifest.Files {
		if f.Kind == procs.Kind {
			t.Fatal("a process list is in a bundle that was given none")
		}
	}
	if strings.Contains(ta.err.String(), "process list") {
		t.Errorf("stderr mentions a list: %s", ta.err.String())
	}
}

func TestProcessListFromCollectToReport(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	_, path, p := processFixture(t, ta, func(p *planted) string {
		pw := p.add("pw" + tokens.Fill(18, tokens.Alpha, 21))
		return "2 alice /usr/local/bin/codex exec --password " + pw + "\n"
	})
	if c := ta.do("import", path); c != exitOK {
		t.Fatalf("import %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census %d: %s", c, ta.err.String())
	}
	snap, data := latestSnapshot(t, ta)
	running := map[string]bool{}
	for _, r := range snap.Records {
		if a, ok := r.(*model.Agent); ok {
			running[a.Tool] = a.SeenRunning
		}
	}
	if !running["codex"] || running["claude-code"] {
		t.Fatalf("running: %v", running)
	}
	for _, s := range p.probes() {
		if bytes.Contains(data, []byte(s)) {
			t.Error("a planted secret is in the snapshot")
		}
	}
	if c := ta.do("report", "--format", "md"); c != exitOK {
		t.Fatalf("report %d: %s", c, ta.err.String())
	}
	md, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "reports", "*", "report.md"))
	if len(md) != 1 {
		t.Fatalf("reports %v", md)
	}
	text, _ := os.ReadFile(md[0])
	if !strings.Contains(string(text), "Seen running") || strings.Count(string(text), "| yes |") != 1 {
		t.Errorf("the report does not show exactly one running agent:\n%s", text)
	}
}

func TestProcessListFileIsRefusedUnlessRegular(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	real := filepath.Join(ta.dir, "real.txt")
	write(t, real, "1 a /x\n")
	link := filepath.Join(ta.dir, "link.txt")
	if err := os.Symlink(real, link); err != nil {
		t.Skip(err)
	}
	for name, arg := range map[string]string{"a link": link, "a folder": ta.dir, "a missing file": filepath.Join(ta.dir, "nope.txt")} {
		ta.out.Reset()
		ta.err.Reset()
		out := filepath.Join(ta.dir, "out-"+strings.ReplaceAll(name, " ", "-"))
		if c := ta.do("collect", "--home", home, "--out", out, "--processes", arg); c != exitRefused {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
		if name != "a missing file" && !strings.Contains(ta.err.String(), "process-list-not-a-regular-file") {
			t.Errorf("%s: the reason is not said: %s", name, ta.err.String())
		}
		if m, _ := filepath.Glob(filepath.Join(out, "*")); len(m) != 0 {
			t.Errorf("%s: a bundle was written", name)
		}
	}
}

func TestProcessListAndListDoNotMix(t *testing.T) {
	ta := newTestApp(t)
	if c := ta.do("collect", "--list", "--processes", "x"); c != exitUsage {
		t.Fatalf("exit %d", c)
	}
}

func TestHostileProcessListIsBoundedAndNoted(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	var big strings.Builder
	big.WriteString("1 alice /usr/local/bin/codex\n")
	big.WriteString("2 alice /bin/a\x00b\n3 alice /bin/a\u202eb\n4 alice /bin/a\u2800b\n5 alice /bin/a\rb\n")
	big.WriteString("6 alice /x " + strings.Repeat("y", procs.MaxLineBytes) + "\n")
	for range procs.MaxBytes / 8 {
		big.WriteString("9 u /p\n")
	}
	b, _, _ := processFixture(t, ta, func(*planted) string { return big.String() })
	f, content := processFile(t, b)
	if !f.Truncated || f.OrigSize == nil || *f.OrigSize <= int64(len(content)) || len(content) > procs.MaxBytes+procs.MaxLines {
		t.Fatalf("%+v, %d bytes", f, len(content))
	}
	for _, bad := range []string{"\x00", "\u202e", "\u2800", "\r"} {
		if bytes.Contains(content, []byte(bad)) {
			t.Errorf("%q survived", bad)
		}
	}
	got := ta.err.String()
	for _, want := range []string{"4 lines were not a process record", "1 lines over", "were not read"} {
		if !strings.Contains(got, want) {
			t.Errorf("stderr misses %q:\n%s", want, got)
		}
	}
}

// A bundle from a script, or one made by hand, has had no structural pass: a
// secret written with an escape in a list reaches import, which redacts it in
// the stored copy and says so.
func TestImportRedactsASecretAProcessListHid(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	gh := tokens.Shapes["github-classic"].Good(41)
	list := `{"pid":1,"user":"bob","args":["/opt/run","\u0067` + gh[1:] + `"]}` + "\n"
	if c := ta.do("import", scriptBundleOf(t, ta, procs.Path, procs.Kind, list)); c != exitOK {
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
	_, content := processFile(t, b)
	if bytes.Contains(content, []byte(gh[4:])) || !strings.Contains(string(content), "MUSTER-REDACTED-") {
		t.Fatalf("the stored list still holds the secret: %q", content)
	}
	if !strings.Contains(ta.err.String(), "a secret reached this bundle") {
		t.Errorf("import did not say so: %s", ta.err.String())
	}
}

func TestProcessListReadStopsAtTheSizeLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "big")
	write(t, file, strings.Repeat("1 u /p\n", procs.MaxBytes/6))
	pl, err := readProcessList(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(pl.raw) != procs.MaxBytes+1 || pl.size <= int64(len(pl.raw)) {
		t.Fatalf("read %d of %d bytes", len(pl.raw), pl.size)
	}
}

func TestProcessListNameSwappedBetweenChecksIsRefused(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	write(t, a, "1 u /p\n")
	write(t, b, "2 u /p\n")
	lfi, err := os.Lstat(a)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := sameAsListed(lfi, f); err == nil || !strings.Contains(err.Error(), "process-list-changed") {
		t.Fatalf("a swapped file was accepted: %v", err)
	}
	g, _ := os.Open(a)
	defer g.Close()
	if _, err := sameAsListed(lfi, g); err != nil {
		t.Fatal(err)
	}
}

func TestProcessListWithASecretNotFoundAsWrittenIsNotKept(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	var v string
	b, _, _ := processFixture(t, ta, func(*planted) string {
		v = "pw" + tokens.Fill(18, tokens.Alpha, 21)
		// the secret is written with an escape, so it cannot be located in the file
		return "1 alice /sbin/init\n" + `{"pid":2,"user":"alice","cmdline":"run --password \u0070` + v[1:] + `"}` + "\n"
	})
	for _, f := range b.Manifest.Files {
		if f.Kind == procs.Kind {
			t.Fatal("the list was kept")
		}
	}
	var why string
	for _, s := range b.Manifest.Skipped {
		if s.Path.Raw() == procs.Path {
			why = s.Reason.Raw()
		}
	}
	if why != "secret-not-located" {
		t.Errorf("skipped reason %q", why)
	}
	if !strings.Contains(ta.err.String(), "the process list was not kept") || strings.Contains(ta.err.String(), v[2:]) {
		t.Errorf("stderr: %s", ta.err.String())
	}
}
