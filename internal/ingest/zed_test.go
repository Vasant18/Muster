package ingest

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func zedProject() [][3]string {
	return [][3]string{
		{"~alice/p/.zed/settings.json", "zed/settings", `{"context_servers":{"a":{"command":"x"}},"agent_servers":{"repo":{"command":"r","env":{"API_KEY":"$K"}}}}`},
		{"~alice/p/.rules", "zed/instructions", "be careful\n"},
		{"~alice/p/.junie/guidelines.md", "jetbrains/rules", "be careful\n"},
	}
}

func TestZedAndJetBrainsProjectFilesAloneMakeNoAgent(t *testing.T) {
	out := ingestFiles(t, zedProject()...)
	got := countKinds(out)
	for _, k := range windsurfKinds {
		if got[k] != 0 {
			t.Errorf("%d %s records from project files alone", got[k], k)
		}
	}
}

// An outside agent a project file declares is kept when Zed is on the host.
func TestZedUserFilesShowTheProjectsOutsideAgent(t *testing.T) {
	for _, user := range [][3]string{
		{"~alice/.config/zed/settings.json", "zed/settings", "{}"},
		{"~alice/.config/zed/AGENTS.md", "zed/instructions", "be careful\n"},
	} {
		for _, files := range [][][3]string{append(zedProject(), user), append([][3]string{user}, zedProject()...)} {
			out := ingestFiles(t, files...)
			if got := agentNames(out.Records); !slices.Equal(got, []string{"ACP agent repo", "Zed"}) {
				t.Errorf("%s: agents %v", user[0], got)
			}
			if got := countKinds(out); got[model.KindCredential] != 1 || got[model.KindMcpServer] != 1 {
				t.Errorf("%s: %v", user[0], got)
			}
		}
	}
}

// JetBrains on the host does not show what a Zed project file declares.
func TestAnotherEditorDoesNotProveAnOutsideAgent(t *testing.T) {
	out := ingestFiles(t, append(zedProject(), [3]string{"~alice/.jetbrains/acp.json", "jetbrains/acp", "{}"})...)
	if got := agentNames(out.Records); !slices.Equal(got, []string{"JetBrains AI Assistant"}) {
		t.Errorf("agents %v", got)
	}
}

func TestTwoEditorsDoNotShareAnOutsideAgent(t *testing.T) {
	out := ingestFiles(t,
		[3]string{"~alice/.config/zed/settings.json", "zed/settings", `{"agent_servers":{"a":{"command":"z"}}}`},
		[3]string{"~alice/.jetbrains/acp.json", "jetbrains/acp", `{"agent_servers":{"a":{"command":"j"}}}`})
	ids := map[model.ID]bool{}
	for _, r := range out.Records {
		if a, ok := r.(*model.Agent); ok && strings.HasPrefix(a.Tool, "acp:") {
			ids[a.ID] = true
		}
	}
	if len(ids) != 2 {
		t.Errorf("%d outside agents", len(ids))
	}
}

// Skills in the shared folder reach Zed, and do not show Goose.
func TestASharedSkillReachesZed(t *testing.T) {
	out := ingestFiles(t,
		[3]string{"~alice/.agents/skills/x/SKILL.md", "goose/skill", "---\nname: x\n---\n"},
		[3]string{"~alice/.config/zed/settings.json", "zed/settings", "{}"})
	if got := agentNames(out.Records); !slices.Equal(got, []string{"Zed"}) {
		t.Errorf("agents %v", got)
	}
	if got := countKinds(out)[model.KindSkill]; got != 1 {
		t.Errorf("%d skills", got)
	}
}

// Zed reads the first rule file that matches; every candidate is kept.
func TestFirstMatchInstructionAllCandidatesKept(t *testing.T) {
	files := [][3]string{
		{"~alice/.config/zed/settings.json", "zed/settings", "{}"},
		{"~alice/p/.rules", "zed/instructions", "a\n"},
		{"~alice/p/.cursorrules", "cursor/rules", "b\n"},
		{"~alice/p/.windsurfrules", "windsurf/rules", "c\n"},
		{"~alice/p/.clinerules", "cline/rules", "d\n"},
		{"~alice/p/.github/copilot-instructions.md", "copilot/instructions", "e\n"},
		{"~alice/p/AGENT.md", "windsurf/rules", "f\n"},
		{"~alice/p/AGENTS.md", "codex/instructions", "g\n"},
		{"~alice/p/CLAUDE.md", "claude-code/instructions", "h\n"},
		{"~alice/p/GEMINI.md", "gemini/instructions", "i\n"},
	}
	out := ingestFiles(t, files...)
	var zed model.ID
	for _, r := range out.Records {
		if a, ok := r.(*model.Agent); ok && a.Tool == "zed" {
			zed = a.ID
		}
	}
	var paths []string
	for _, r := range out.Records {
		if c, ok := r.(*model.Context); ok && c.Agent == zed && !c.Project.IsZero() {
			paths = append(paths, c.Evidence[0].Path.Raw())
		}
	}
	slices.Sort(paths)
	if len(slices.Compact(paths)) != 9 {
		t.Errorf("Zed's context rests on %q", paths)
	}
}

func TestJetBrainsMarkersShowTheAssistantAndSayNotRead(t *testing.T) {
	out := ingestFiles(t, [3]string{"~alice/p/CLAUDE.md", "claude-code/instructions", "a\n"})
	if got := agentNames(out.Records); len(got) != 0 {
		t.Errorf("agents %v", got)
	}
}
