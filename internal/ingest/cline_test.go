package ingest

import (
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
)

func clineProject() [][3]string {
	return [][3]string{
		{"~alice/p/.roo/mcp.json", "roo/mcp", `{"mcpServers":{"a":{"command":"x","env":{"API_TOKEN":"${env:T}"},"alwaysAllow":["t"]}}}`},
		{"~alice/p/.clinerules/hooks/PreToolUse", "cline/hook", "true\n"},
		{"~alice/p/.cline/skills/s/SKILL.md", "cline/skill", "---\nname: s\n---\n"},
		{"~alice/p/.cline/plugins/n.ts", "cline/plugin", "export {}\n"},
	}
}

var clineKinds = []model.Kind{model.KindAgent, model.KindContext, model.KindMcpServer, model.KindCredential,
	model.KindPermission, model.KindHook, model.KindSkill}

func TestClineAndRooProjectFilesAloneMakeNoAgent(t *testing.T) {
	out := ingestFiles(t, clineProject()...)
	got := countKinds(out)
	for _, k := range clineKinds {
		if got[k] != 0 {
			t.Errorf("%d %s records from project files alone", got[k], k)
		}
	}
}

func TestClineAndRooUserFilesShowTheAgents(t *testing.T) {
	for _, tc := range []struct {
		collector string
		file      [3]string
	}{
		{"cline", [3]string{"~alice/.cline/data/settings/global-settings.json", "cline/settings", "{}"}},
		{"cline", [3]string{"~alice/.cline/rules/a.md", "cline/rules", "be careful\n"}},
		{"roo", [3]string{"~alice/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json", "roo/mcp", "{}"}},
		{"roo", [3]string{"~alice/.roo/rules/a.md", "roo/rules", "be careful\n"}},
		{"roo", [3]string{"~alice/.config/Code/User/settings.json", "vscode/settings", `{"roo-cline.allowedCommands":["ls"]}`}},
		{"roo", [3]string{"~alice/.config/Windsurf/User/settings.json", "windsurf/settings", `{"roo-cline.allowedCommands":["ls"]}`}},
	} {
		out := ingestFiles(t, append(clineProject(), tc.file)...)
		agents := map[string]bool{}
		for _, r := range out.Records {
			if a, ok := r.(*model.Agent); ok {
				agents[a.Name.Raw()] = true
			}
		}
		name, other := "Cline", "Roo Code"
		if tc.collector == "roo" {
			name, other = other, name
		}
		if !agents[name] || agents[other] {
			t.Errorf("%s: agents %v", tc.file[0], agents)
		}
		if out.Collectors[tc.collector] != "1" && !strings.HasSuffix(tc.file[1], "/settings") {
			t.Errorf("%s: collectors %v", tc.file[0], out.Collectors)
		}
	}
}

func TestClineAndRooSecretsInArgumentsAreRedactedAtImport(t *testing.T) {
	s := "sk-" + strings.Repeat("a1b2c3d4", 4)
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	key, err := redact.NewBundleSalt(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const settings = "~alice/.config/Code/User/settings.json"
	for name, file := range map[string][3]string{
		"args":          {"~alice/.cline/data/settings/cline_mcp_settings.json", "cline/mcp", `{"mcpServers":{"a":{"command":"node","args":["--api-key","` + s + `"]}}}`},
		"allowed":       {settings, "vscode/settings", `{"roo-cline.allowedCommands":["curl -H 'Authorization: Bearer ` + s + `'"]}`},
		"allowed again": {settings, "vscode/settings", `{"roo-cline.allowedCommands":["export API_KEY=` + s + `"]}`},
		"denied":        {settings, "vscode/settings", `{"roo-cline":{"deniedCommands":["login --token ` + s + `"]}}`},
		"auto import":   {settings, "vscode/settings", `{"roo-cline.autoImportSettingsPath":"https://u:` + s + `@h.example.com/x"}`},
	} {
		cleaned := scrub.Structural(eng, []byte(file[2]), "json5", key, parse.Limits{})
		if cleaned.Drop == "" {
			file[2] = string(cleaned.Text)
		}
		out := ingestFiles(t, file)
		data, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Records) == 0 {
			t.Errorf("%s: nothing was read", name)
		}
		if strings.Contains(string(data), s) {
			t.Errorf("%s copied the value", name)
		}
	}
}
