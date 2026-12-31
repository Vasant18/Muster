package ingest

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

func continueAndGooseProject() [][3]string {
	return [][3]string{
		{"~alice/p/.continue/mcpServers/a.yaml", "continue/block", "mcpServers: [{name: a, command: x}]\n"},
		{"~alice/p/.continue/rules/a.md", "continue/rules", "be careful\n"},
		{"~alice/p/.agents/plugins/c/hooks/hooks.json", "goose/plugin", `{"hooks":{"Stop":[{"hooks":[{"command":"c"}]}]}}`},
		{"~alice/p/.goosehints", "goose/hints", "be careful\n"},
	}
}

func agentNames(records []model.Record) []string {
	var out []string
	for _, r := range records {
		if a, ok := r.(*model.Agent); ok {
			out = append(out, a.Name.Raw())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestContinueAndGooseProjectFilesAloneMakeNoAgent(t *testing.T) {
	out := ingestFiles(t, continueAndGooseProject()...)
	got := countKinds(out)
	for _, k := range windsurfKinds {
		if got[k] != 0 {
			t.Errorf("%d %s records from project files alone", got[k], k)
		}
	}
}

func TestContinueAndGooseUserFilesShowTheAgents(t *testing.T) {
	for _, tc := range []struct {
		name, collector string
		file            [3]string
	}{
		{"Continue", "continue", [3]string{"~alice/.continue/config.yaml", "continue/config", "name: x\n"}},
		{"Continue", "", [3]string{"~alice/.continue/rules/a.md", "continue/rules", "be careful\n"}},
		{"Goose", "goose", [3]string{"~alice/.config/goose/config.yaml", "goose/config", "GOOSE_MODE: approve\n"}},
		{"Goose", "", [3]string{"~alice/.config/goose/.goosehints", "goose/hints", "be careful\n"}},
	} {
		out := ingestFiles(t, append(continueAndGooseProject(), tc.file)...)
		if got := agentNames(out.Records); !slices.Equal(got, []string{tc.name}) {
			t.Errorf("%s: agents %v", tc.file[0], got)
		}
		if tc.collector != "" && out.Collectors[tc.collector] != "1" {
			t.Errorf("%s: collectors %v", tc.file[0], out.Collectors)
		}
	}
}

func TestSharedAgentsFoldersDoNotShowGoose(t *testing.T) {
	skill := [3]string{"~alice/.agents/skills/x/SKILL.md", "goose/skill", "---\nname: x\n---\n"}
	plugin := [3]string{"~alice/.agents/plugins/c/plugin.json", "goose/plugin", `{"name":"c"}`}
	if got := agentNames(ingestFiles(t, skill, plugin).Records); len(got) != 0 {
		t.Errorf("agents %v", got)
	}
}

func TestSecretStoresAreNeverReadForValues(t *testing.T) {
	al, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range al.Entries {
		ours := e.Kind == "continue/credentials" || e.Kind == "goose/secrets"
		if ours {
			n++
		}
		if store := strings.HasSuffix(e.Path, ".env") || strings.HasSuffix(e.Path, "secrets.yaml"); (ours || store) && !e.Credential {
			t.Errorf("%s %s would be copied into a bundle", e.Kind, e.Path)
		}
	}
	if n != 5 {
		t.Errorf("%d entries", n)
	}
}

// A skill in the shared folder is collected under Goose's kind: the other
// editors that read the folder have it whether or not Goose is there.
func TestASharedSkillReachesAnEditorWithoutGoose(t *testing.T) {
	skill := [3]string{"~alice/.agents/skills/x/SKILL.md", "goose/skill", "---\nname: x\n---\n"}
	cline := [3]string{"~alice/.cline/data/settings/global-settings.json", "cline/settings", "{}"}
	goose := [3]string{"~alice/.config/goose/config.yaml", "goose/config", "{}"}
	for _, tc := range []struct {
		files [][3]string
		want  []string
	}{
		{[][3]string{skill, cline}, []string{"Cline"}},
		{[][3]string{cline, skill, goose}, []string{"Cline", "Goose"}},
		{[][3]string{goose, skill}, []string{"Goose"}},
	} {
		out := ingestFiles(t, tc.files...)
		names := map[model.ID]string{}
		for _, r := range out.Records {
			if a, ok := r.(*model.Agent); ok {
				names[a.ID] = a.Name.Raw()
			}
		}
		var owners []string
		for _, r := range out.Records {
			if s, ok := r.(*model.Skill); ok {
				owners = append(owners, names[s.Agent])
			}
		}
		slices.Sort(owners)
		if !slices.Equal(owners, tc.want) {
			t.Errorf("skill of %q, want %q", owners, tc.want)
		}
	}
}
