package main

import (
	"encoding/json/v2"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The office in examples/ is what the README walks through.
func TestExampleOffice(t *testing.T) {
	office, err := filepath.Abs("../../examples/office")
	if err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(t)
	ta.initAcme(t)
	out := filepath.Join(ta.dir, "bundles")
	do := func(args ...string) {
		t.Helper()
		ta.out.Reset()
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
	do("collect", "--tenant", "acme", "--out", out,
		"--home", filepath.Join(office, "homes", "dana"), "--home", filepath.Join(office, "homes", "sam"))
	bundles, err := filepath.Glob(filepath.Join(out, "*.muster.tgz"))
	if err != nil || len(bundles) != 1 {
		t.Fatalf("bundles: %v %v", bundles, err)
	}
	do("import", bundles[0])
	do("repo", filepath.Join(office, "shop-web"))
	owners, err := os.ReadFile(filepath.Join(office, "owners.csv"))
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "owners.csv"), string(owners))
	do("census")

	var c struct {
		Records []struct {
			Kind, ID, Agent string
			OSUser          string `json:"os_user"`
			AgentKind       string `json:"agent_kind"`
		}
		Findings []struct{ Rule, Subject string }
	}
	files := reportFiles(t, ta)
	if err := json.Unmarshal([]byte(files["census.json"]), &c, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	who := map[string]string{}
	for _, r := range c.Records {
		switch {
		case r.AgentKind == "ci-agent":
			who[r.ID] = "ci"
		case r.Kind == "agent":
			who[r.ID] = r.OSUser
		}
	}
	for _, r := range c.Records {
		if r.Kind == "context" {
			who[r.ID] = who[r.Agent]
		}
	}
	got := map[string][]string{}
	for _, f := range c.Findings {
		got[who[f.Subject]] = append(got[who[f.Subject]], f.Rule)
	}
	if !slices.Contains(got["dana"], "MS-001") {
		t.Errorf("dana has no trifecta: %v", got)
	}
	if !slices.Contains(slices.Collect(maps.Values(who)), "sam") || len(got["sam"]) != 0 {
		t.Errorf("sam is the quiet one: %v", got)
	}
	if !slices.Contains(got["ci"], "MS-070") {
		t.Errorf("the workflow has no MS-070: %v", got)
	}
	if slices.Contains(got["dana"], "MS-021") {
		t.Errorf("docker run -i is not a package index: %v", got)
	}
}
