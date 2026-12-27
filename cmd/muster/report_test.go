package main

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/census"
)

func (o *office) snapshots(t *testing.T) []string {
	t.Helper()
	found, err := filepath.Glob(filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", o.slug, "snapshots", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range found {
		found[i] = filepath.Base(p)
	}
	slices.Sort(found)
	return found
}

// reportDir is where the report of the second week's census goes.
func (o *office) reportDir() string {
	return filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", o.slug, "reports", "20270115T091244Z")
}

func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDiffCommand(t *testing.T) {
	o := officeWorld(t, 2)
	ta := o.ta
	names := o.snapshots(t)
	if len(names) != 2 {
		t.Fatalf("snapshots: %v", names)
	}

	o.do(t, "diff", "--json")
	golden(t, "diff.json", ta.out.Bytes())
	var d struct {
		Tenant string
		Added  []census.Ref
	}
	if err := json.Unmarshal(ta.out.Bytes(), &d, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	if d.Tenant != o.slug || len(d.Added) == 0 {
		t.Errorf("tenant %q, %d added", d.Tenant, len(d.Added))
	}
	latest := ta.out.String()

	for _, args := range [][]string{{"diff", "--json", names[0]}, {"diff", "--json", names[0], names[1]}} {
		ta.out.Reset()
		o.do(t, args...)
		if ta.out.String() != latest {
			t.Errorf("%v differs from the default", args[2:])
		}
	}

	ta.out.Reset()
	o.do(t, "diff")
	text := ta.out.String()
	golden(t, "diff.md", ta.out.Bytes())

	ta.out.Reset()
	out := filepath.Join(ta.dir, "weekly.md")
	o.do(t, "diff", "--out", out)
	if ta.out.Len() != 0 || string(read(t, out)) != text {
		t.Errorf("--out: stdout %q", ta.out.String())
	}

	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"diff", "a", "b", "c"}, exitUsage},
		{[]string{"diff", "--nope"}, exitUsage},
		{[]string{"diff", "--tenant", "nobody"}, exitRefused},
		{[]string{"diff", "../../tenant.toml"}, exitRefused},
		{[]string{"diff", strings.Replace(names[0], "2027", "2026", 1)}, exitRefused},
		{[]string{"diff", "--out", filepath.Join(ta.dir, "no", "such", "dir", "d.md")}, exitRefused},
	} {
		if got := ta.do(c.args...); got != c.want {
			t.Errorf("%v: exit %d, want %d: %s", c.args, got, c.want, ta.err.String())
		}
	}
}

func TestReportCommand(t *testing.T) {
	o := officeWorld(t, 2)
	ta := o.ta
	dir := o.reportDir()

	o.do(t, "report")
	want := []string{"audit.csv", "census.json", "diff.md", "report.html", "report.md"}
	if got := files(t, dir); !slices.Equal(got, want) {
		t.Fatalf("wrote %v", got)
	}
	for _, name := range want {
		if !strings.Contains(ta.out.String(), filepath.Join(dir, name)) {
			t.Errorf("stdout does not name %s:\n%s", name, ta.out.String())
		}
	}
	golden(t, "report.md", read(t, filepath.Join(dir, "report.md")))
	golden(t, "audit.csv", read(t, filepath.Join(dir, "audit.csv")))
	if html := string(read(t, filepath.Join(dir, "report.html"))); !strings.Contains(html, "Example "+o.slug) {
		t.Error("report.html does not name the tenant")
	}
	// A second run replaces the files.
	o.do(t, "report")

	for _, c := range []struct {
		format string
		want   []string
	}{
		{"csv", []string{"audit.csv"}},
		{"md", []string{"diff.md", "report.md"}},
		{"html,json", []string{"census.json", "report.html"}},
	} {
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		o.do(t, "report", "--format", c.format)
		if got := files(t, dir); !slices.Equal(got, c.want) {
			t.Errorf("--format %s wrote %v", c.format, got)
		}
	}

	if c := ta.do("report", "--fail-on", "info"); c != exitFindings {
		t.Errorf("--fail-on info: exit %d: %s", c, ta.err.String())
	}
	for _, args := range [][]string{{"report", "x"}, {"report", "--format", "pdf"}, {"report", "--format", ""},
		{"report", "--fail-on", "severe"}, {"report", "--nope"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestExportCommand(t *testing.T) {
	o := officeWorld(t, 2)
	ta := o.ta
	o.do(t, "export", "agentshield-plan")
	plan := filepath.Join(o.reportDir(), "agentshield-plan.sh")
	if !strings.Contains(ta.out.String(), plan) {
		t.Errorf("stdout: %s", ta.out.String())
	}
	golden(t, "agentshield-plan.sh", read(t, plan))
	for _, args := range [][]string{{"export"}, {"export", "other"}, {"export", "agentshield-plan", "x"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestFirstCensusHasNoDiff(t *testing.T) {
	o := officeWorld(t, 1)
	ta := o.ta
	o.do(t, "report")
	dir := filepath.Join(ta.env["MUSTER_HOME"], "tenants", o.slug, "reports", "20270108T091244Z")
	if got := files(t, dir); slices.Contains(got, "diff.md") || len(got) != 4 {
		t.Errorf("wrote %v", got)
	}
	if c := ta.do("diff"); c != exitRefused {
		t.Errorf("diff of one snapshot: exit %d", c)
	}
}

func TestNoSnapshot(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	for _, args := range [][]string{{"diff"}, {"report"}, {"export", "agentshield-plan"}} {
		ta.err.Reset()
		if c := ta.do(args...); c != exitRefused || !strings.Contains(ta.err.String(), "muster census") {
			t.Errorf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
}
