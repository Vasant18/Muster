package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
)

func TestVersionCommand(t *testing.T) {
	ta := newTestApp(t)
	if c := ta.do("version"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	for _, want := range []string{"muster ", "\ncommit ", "\ncatalog 1", "\ncollectors\n", "claude-code ", "repo "} {
		if !strings.Contains(ta.out.String(), want) {
			t.Errorf("no %q in:\n%s", want, ta.out.String())
		}
	}
	ta.out.Reset()
	if c := ta.do("version", "--json"); c != exitOK {
		t.Fatalf("json exit %d", c)
	}
	var v struct {
		Version, Commit, Catalog string
		Collectors               map[string]string
	}
	if err := json.Unmarshal(ta.out.Bytes(), &v, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if v.Version != version || v.Commit == "" || v.Catalog == "" || v.Collectors["repo"] == "" {
		t.Errorf("%+v", v)
	}
	for _, args := range [][]string{{"version", "x"}, {"version", "--nope"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestVersionCarriesTheReleaseStamp(t *testing.T) {
	oldVersion, oldCommit, oldDate := version, commit, date
	t.Cleanup(func() { version, commit, date = oldVersion, oldCommit, oldDate })
	version, commit, date = "v9.8.7", "abc123", "2026-01-02T03:04:05Z"

	ta := newTestApp(t)
	for _, args := range [][]string{{"--version"}, {"-version"}} {
		ta.out.Reset()
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
		if got := ta.out.String(); got != "muster v9.8.7 (abc123, 2026-01-02T03:04:05Z)\n" {
			t.Errorf("%v: %q", args, got)
		}
	}
	ta.out.Reset()
	if c := ta.do("version"); c != exitOK {
		t.Fatalf("exit %d", c)
	}
	if want := "muster v9.8.7\ncommit abc123\ndate 2026-01-02T03:04:05Z\n"; !strings.HasPrefix(ta.out.String(), want) {
		t.Errorf("no %q at the start of:\n%s", want, ta.out.String())
	}
	ta.out.Reset()
	if c := ta.do("version", "--json"); c != exitOK {
		t.Fatalf("json exit %d", c)
	}
	var v struct{ Date string }
	if err := json.Unmarshal(ta.out.Bytes(), &v, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if v.Date != date {
		t.Errorf("date: %q", v.Date)
	}
	if c := ta.do("--version", "x"); c != exitUsage {
		t.Errorf("--version x: exit %d", c)
	}
}

func TestRulesCommand(t *testing.T) {
	ta := newTestApp(t)
	if c := ta.do("rules"); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	golden(t, "rules.txt", ta.out.Bytes())

	ta.out.Reset()
	if c := ta.do("rules", "MS-001"); c != exitOK {
		t.Fatalf("one rule: exit %d", c)
	}
	if s := ta.out.String(); !strings.HasPrefix(s, "MS-001 ") || strings.Contains(s, "MS-002") {
		t.Errorf("one rule:\n%s", s)
	}

	ta.out.Reset()
	if c := ta.do("rules", "--json"); c != exitOK {
		t.Fatalf("json exit %d", c)
	}
	var rules []struct {
		ID, Severity, Title string
		Points              map[string]float64
	}
	if err := json.Unmarshal(ta.out.Bytes(), &rules, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if len(rules) != len(analysis.Rules) || rules[0].ID != "MS-001" || rules[0].Points["critical"] != 40 {
		t.Errorf("%d rules, first %+v", len(rules), rules[0])
	}
	for _, args := range [][]string{{"rules", "MS-999"}, {"rules", "MS-001", "MS-002"}, {"rules", "--nope"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestVerify(t *testing.T) {
	o := officeWorld(t, 1)
	ta := o.ta
	empty := newTestApp(t)
	if c := empty.do("verify", o.bundles[0]); c != exitOK {
		t.Fatalf("exit %d: %s", c, empty.err.String())
	}
	golden(t, "verify.txt", empty.out.Bytes())
	if _, err := os.Lstat(empty.env["MUSTER_HOME"]); err == nil {
		t.Error("verify wrote a MUSTER_HOME")
	}

	ta.out.Reset()
	if c := ta.do("verify", "--json", o.bundles[0]); c != exitOK {
		t.Fatalf("json exit %d: %s", c, ta.err.String())
	}
	var v struct {
		Tenant  string
		Sidecar bool
		Files   int
	}
	if err := json.Unmarshal(ta.out.Bytes(), &v, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if v.Tenant != o.slug || !v.Sidecar || v.Files == 0 {
		t.Errorf("%+v", v)
	}

	data, err := os.ReadFile(o.bundles[0])
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	alone := filepath.Join(dir, filepath.Base(o.bundles[0]))
	write(t, alone, string(data))
	ta.out.Reset()
	if c := ta.do("verify", alone); c != exitOK || !strings.Contains(ta.out.String(), "no .sha256 file") {
		t.Errorf("no sidecar: exit %d:\n%s", c, ta.out.String())
	}
	write(t, alone+".sha256", strings.Repeat("0", 64)+"  x\n")
	ta.err.Reset()
	if c := ta.do("verify", alone); c != exitRefused || !strings.Contains(ta.err.String(), "digest-mismatch") {
		t.Errorf("wrong digest: exit %d: %s", c, ta.err.String())
	}
	junk := filepath.Join(dir, "junk.muster.tgz")
	write(t, junk, "not a bundle")
	for _, p := range []string{junk, filepath.Join(dir, "absent.muster.tgz")} {
		if c := ta.do("verify", p); c != exitRefused {
			t.Errorf("%s: exit %d", filepath.Base(p), c)
		}
	}
	for _, args := range [][]string{{"verify"}, {"verify", junk, junk}, {"verify", "--nope", junk}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}
