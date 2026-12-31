package ingest

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
)

func windsurfProject() [][3]string {
	return [][3]string{
		{"~alice/p/.devin/mcp_config.json", "windsurf/mcp", `{"mcpServers":{"a":{"command":"x","env":{"API_TOKEN":"${env:T}"}}}}`},
		{"~alice/p/.devin/config.json", "windsurf/config", `{"permissions":{"allow":["Exec(ls)"]}}`},
		{"~alice/p/.devin/hooks.v1.json", "windsurf/hooks", `{"Stop":[{"hooks":[{"command":"c"}]}]}`},
		{"~alice/p/.devin/skills/s/SKILL.md", "windsurf/skill", "---\nname: s\n---\n"},
	}
}

func ingestFiles(t *testing.T, files ...[3]string) census.Bundle {
	t.Helper()
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	b := bundleOf(files...)
	out, err := Bundle(Options{Tenant: tn, Catalog: testCatalog(t), Allowlist: al}, host, "a.muster.tgz", b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func countKinds(out census.Bundle) map[model.Kind]int {
	m := map[model.Kind]int{}
	for _, r := range out.Records {
		m[r.RecordKind()]++
	}
	return m
}

var windsurfKinds = []model.Kind{model.KindAgent, model.KindContext, model.KindMcpServer, model.KindCredential,
	model.KindPermission, model.KindHook, model.KindSkill}

func TestContextWithoutAgentDropped(t *testing.T) {
	out := ingestFiles(t, windsurfProject()...)
	got := countKinds(out)
	for _, k := range windsurfKinds {
		if got[k] != 0 {
			t.Errorf("%d %s records from project files alone", got[k], k)
		}
	}
	if got[model.KindSource] != 5 { // the manifest is the fifth
		t.Errorf("%d sources", got[model.KindSource])
	}
	var said []string
	for _, n := range out.Notes {
		if n.Reason == "context-without-agent" {
			said = append(said, n.Message.Raw())
		}
	}
	all := strings.Join(said, "\n")
	if len(said) != 4 {
		t.Fatalf("notes: %q", said)
	}
	for _, want := range []string{"1 servers", "1 permission rules", "1 hooks", "1 skills", "1 credentials"} {
		if !strings.Contains(all, want) {
			t.Errorf("%q is not said: %s", want, all)
		}
	}
}

func TestAUserFolderMakesTheProjectFilesCount(t *testing.T) {
	for _, shows := range [][3]string{
		{"~alice/.config/devin/config.json", "windsurf/config", "{}"},
		{"~alice/.codeium/windsurf/memories/global_rules.md", "windsurf/rules", "be careful\n"},
	} {
		// The user's file is last, so that the order of the bundle does not matter.
		out := ingestFiles(t, append(windsurfProject(), shows)...)
		got := countKinds(out)
		for _, k := range windsurfKinds {
			if got[k] == 0 {
				t.Errorf("%s: no %s records", shows[1], k)
			}
		}
		for _, n := range out.Notes {
			if n.Reason == "context-without-agent" {
				t.Errorf("%s: %s", shows[1], n.Message.Raw())
			}
		}
		projects := map[string]bool{}
		for _, r := range out.Records {
			if c, ok := r.(*model.Context); ok && !c.Project.IsZero() {
				projects[c.Project.Raw()] = true
			}
		}
		if len(projects) != 1 || !projects["~alice/p"] {
			t.Errorf("projects %v", projects)
		}
		if out.Collectors["windsurf"] != "1" {
			t.Errorf("collectors %v", out.Collectors)
		}
	}
}

func TestTwoProjectsWithTheSameFileEachCountTheirOwn(t *testing.T) {
	body := windsurfProject()[0]
	other := [3]string{strings.Replace(body[0], "/p/", "/p/q/", 1), body[1], body[2]}
	if other[0] == body[0] {
		t.Fatal("the two files have one path")
	}
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	b := bundleOf(body, other)
	b.Manifest.Files[1].SHA256 = b.Manifest.Files[0].SHA256 // a real bundle hashes the content only
	out, err := Bundle(Options{Tenant: tn, Catalog: testCatalog(t), Allowlist: al}, host, "a.muster.tgz", b)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	for _, n := range out.Notes {
		if n.Reason == "context-without-agent" {
			said = append(said, n.Message.Raw())
		}
	}
	for _, m := range said {
		if strings.Contains(m, "2 servers") || strings.Contains(m, "2 credentials") || strings.Contains(m, "2 permission rules") || strings.Contains(m, "2 hooks") {
			t.Errorf("counted twice: %s", m)
		}
	}
	if len(said) != 2 {
		t.Errorf("notes: %q", said)
	}
}
