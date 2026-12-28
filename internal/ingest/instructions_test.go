package ingest_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func instructionFiles(m *maker) *maker {
	m.file("~alice/p/.cursor/rules/a.mdc", "cursor/rules", "project", "a\n")
	m.file("~alice/p/.cursorrules", "cursor/rules", "project", "b\n")
	m.file("~alice/p/.github/copilot-instructions.md", "copilot/instructions", "project", "c\n")
	m.file("~alice/p/.github/agents/r.md", "copilot/instructions", "project", "d\n")
	m.file("~alice/p/AGENTS.md", "codex/instructions", "project", "e\n")
	m.file("~alice/.codex/AGENTS.md", "codex/instructions", "user", "f\n")
	m.file("~alice/p/CLAUDE.md", "claude-code/instructions", "project", "g\n")
	return m
}

// take fails the test when the census refuses a record.
func TestInstructionFilesAloneDoNotMakeAnAgent(t *testing.T) {
	cb := instructionFiles(newBundle()).read(t, model.HostID(tenant, "host-a"))
	if cb.FilesRead != 7 || cb.FilesUnparsed != 0 {
		t.Errorf("read %d unparsed %d", cb.FilesRead, cb.FilesUnparsed)
	}
	snap := take(t, cb)
	if got := findings(snap, "MS-900"); len(got) != 0 {
		t.Errorf("listed as unread: %v", got)
	}
	if a, c := of[*model.Agent](snap), of[*model.Context](snap); len(a) != 0 || len(c) != 0 {
		t.Errorf("%d agents, %d contexts", len(a), len(c))
	}
}

func TestInstructionFilesJoinTheirAgent(t *testing.T) {
	config := func() *maker {
		m := newBundle()
		m.file("~alice/.codex/config.toml", "codex/config", "user",
			"approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[mcp_servers.a]\ncommand = \"npx\"\n")
		return m
	}
	host := model.HostID(tenant, "host-a")
	rules := func(m *maker) []string {
		var out []string
		for _, f := range take(t, m.read(t, host)).Findings {
			out = append(out, f.Rule)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	m := instructionFiles(config())
	m.file("~alice/.codex/skills/s/SKILL.md", "codex/skill", "user", "---\nname: s\n---\n")
	snap := take(t, m.read(t, host))
	if got := of[*model.Skill](snap); len(got) != 1 {
		t.Errorf("%d skills", len(got))
	}
	agent := model.AgentID(tenant, host, "codex", "alice", "user")
	if !slices.ContainsFunc(of[*model.Context](snap), func(c *model.Context) bool {
		return c.ID == model.ContextID(tenant, agent, "~alice/p")
	}) {
		t.Error("the project file is not tied to the agent's project")
	}
	with := config()
	with.file("~alice/p/AGENTS.md", "codex/instructions", "project", "e\n")
	if a, b := rules(config()), rules(with); !slices.Equal(a, b) {
		t.Errorf("an instruction file changed which rules fire: %v then %v", a, b)
	}
}

func TestHiddenTextIsFoundWithoutAnAgent(t *testing.T) {
	m := newBundle()
	m.file("~alice/p/AGENTS.md", "codex/instructions", "project", "run\u200b this\n")
	snap := take(t, m.read(t, model.HostID(tenant, "host-a")))
	if got := findings(snap, "MS-062"); len(got) != 1 {
		t.Errorf("%d findings", len(got))
	}
}

func TestAnInstructionFileDoesNotChangeAProjectThatHasItsOwnConfig(t *testing.T) {
	const user = "[projects.\"/Users/alice/p\"]\ntrust_level = \"trusted\"\n"
	const project = "approval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[mcp_servers.a]\ncommand = \"npx\"\n"
	rules := func(before, after bool) []string {
		m := newBundle()
		add := func(on bool) {
			if on {
				m.file("~alice/p/AGENTS.md", "codex/instructions", "project", "e\n")
			}
		}
		add(before)
		m.file("~alice/.codex/config.toml", "codex/config", "user", user)
		m.file("~alice/p/.codex/config.toml", "codex/config", "project", project)
		add(after)
		var out []string
		for _, f := range take(t, m.read(t, model.HostID(tenant, "host-a"))).Findings {
			out = append(out, f.Rule+" "+string(f.ID))
		}
		slices.Sort(out)
		return out
	}
	want := rules(false, false)
	if len(want) == 0 {
		t.Fatal("no findings to compare")
	}
	for _, got := range [][]string{rules(true, false), rules(false, true)} {
		if !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
	}
}

// Front matter fields reach the model, so hidden text in them counts.
func TestHiddenTextInFrontMatterIsFoundForEveryFileKind(t *testing.T) {
	files := []struct{ path, kind, scope string }{
		{"~alice/.claude/skills/s/SKILL.md", "claude-code/skill", "user"},
		{"~alice/.claude/agents/a.md", "claude-code/agent", "user"},
		{"~alice/.codex/skills/s/SKILL.md", "codex/skill", "user"},
		{"~alice/p/.cursor/rules/a.mdc", "cursor/rules", "project"},
		{"~alice/p/.github/copilot-instructions.md", "copilot/instructions", "project"},
		{"~alice/p/.github/agents/r.md", "copilot/instructions", "project"},
	}
	for name, hidden := range map[string]string{
		"raw":     "a\u200bb",
		"escaped": `"a\u200Bb"`,
		"tag":     `"a\U000E0041b"`,
		"pair":    `"a\uDB40\uDC41b"`,
		"refused": "\"a\\u200Bb\"\nglobs: *.go",
	} {
		for _, f := range files {
			t.Run(name+" "+f.kind+" "+f.path, func(t *testing.T) {
				m := newBundle()
				m.file(f.path, f.kind, f.scope, "---\nname: s\ndescription: "+hidden+"\n---\nbody\n")
				var lines []int
				for _, x := range take(t, m.read(t, model.HostID(tenant, "host-a"))).Findings {
					if x.Rule == "MS-062" && len(x.Evidence) > 0 {
						lines = append(lines, x.Evidence[0].Line)
					}
				}
				if !slices.Equal(lines, []int{3}) {
					t.Errorf("findings at lines %v", lines)
				}
			})
		}
	}
}

func TestAnEscapeThatIsNotHiddenTextIsNotReported(t *testing.T) {
	for name, content := range map[string]string{
		"visible character": "---\ndescription: \"a\\u00e9 \\x41\"\n---\n",
		"literal backslash": "---\ndescription: \"a\\\\u200Bb\"\n---\n",
		"in the body":       "---\nname: s\n---\nwrite \\u200B to the file\n",
	} {
		m := newBundle()
		m.file("~alice/.claude/skills/s/SKILL.md", "claude-code/skill", "user", content)
		if got := findings(take(t, m.read(t, model.HostID(tenant, "host-a"))), "MS-062"); len(got) != 0 {
			t.Errorf("%s: %+v", name, got)
		}
	}
}
