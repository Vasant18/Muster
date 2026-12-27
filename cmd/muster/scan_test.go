package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gunzip(t *testing.T, data []byte) []byte {
	t.Helper()
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return data
	}
	out, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// noSecrets reads every file under dir and fails if one holds a planted value.
func noSecrets(t *testing.T, dir string, p *planted) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || d.Name() == "collection.key" {
			return err
		}
		data := read(t, path)
		data = gunzip(t, data)
		for _, s := range p.probes() {
			if strings.Contains(string(data), s) {
				t.Errorf("%s holds a planted secret", path)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestScanProducesAReport(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	fixtureHome(t, ta.dir, &p)
	mh := ta.env["MUSTER_HOME"]
	if c := ta.do("scan"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	out := ta.out.String()
	for _, want := range []string{"snapshot ", "1 host(s)", "subject "} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q:\n%s", want, out)
		}
	}
	ta.out.Reset()
	if c := ta.do("report"); c != exitOK {
		t.Fatalf("report: exit %d: %s", c, ta.err.String())
	}
	dir := filepath.Join(mh, "tenants", "local", "reports", "20270108T091244Z")
	html := string(read(t, filepath.Join(dir, "report.html")))
	md := string(read(t, filepath.Join(dir, "report.md")))
	for _, want := range []string{"claude-code", "codex", "account:alice"} {
		if !strings.Contains(html, want) || !strings.Contains(md, want) {
			t.Errorf("the report does not name %s", want)
		}
	}
	noSecrets(t, mh, &p)
	for _, s := range p.probes() {
		if strings.Contains(out+ta.err.String(), s) {
			t.Error("a planted secret was printed")
		}
	}
}

func TestScanAgain(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	if c := ta.do("scan", "--fail-on", "info"); c != exitFindings {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("scan"); c != exitOK {
		t.Fatalf("same second: exit %d: %s", c, ta.err.String())
	}
	if err := os.RemoveAll(filepath.Join(home, ".codex")); err != nil {
		t.Fatal(err)
	}
	ta.later(24 * time.Hour)
	ta.out.Reset()
	if c := ta.do("scan"); c != exitOK {
		t.Fatalf("a day later: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "1 host(s)") {
		t.Errorf("stdout: %s", ta.out.String())
	}
	if c := ta.do("diff"); c != exitOK {
		t.Errorf("diff: exit %d: %s", c, ta.err.String())
	}
}

func TestScanUsage(t *testing.T) {
	ta := newTestApp(t)
	for _, args := range [][]string{{"scan", "x"}, {"scan", "--tenant", "acme"}, {"scan", "--fail-on", "severe"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
	if _, err := os.Stat(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "local")); err == nil {
		t.Error("a refused command made the tenant")
	}
}
