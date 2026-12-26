package claudecode_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// A bundle that does not name the project root of each project file: the
// collector must work it out the same way for every kind of file.
func projectBundle(t testing.TB, root string) []collect.Input {
	state := `{"lastReleaseNotesSeen":"2.1.0","projects":{"` + root + `":{"enabledMcpjsonServers":["a"],"disabledMcpjsonServers":["b"]}}}`
	mcp := `{"mcpServers":{"a":{"command":"x"},"b":{"command":"y"},"c":{"command":"z"}}}`
	set := `{"permissions":{"allow":["Bash"]}}`
	ins := []collect.Input{
		collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.claude.json", Kind: "claude-code/state", Scope: "user", User: "fixture"}, []byte(state)),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.mcp.json", Kind: "claude-code/mcp", Scope: "project", User: "fixture"}, []byte(mcp)),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.claude/settings.json", Kind: "claude-code/settings", Scope: "project", User: "fixture"}, []byte(set)),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.claude/settings.local.json", Kind: "claude-code/settings", Scope: "local", User: "fixture"}, []byte(set)),
		collecttest.Input(t, collecttest.Spec{Path: root + "/CLAUDE.md", Kind: "claude-code/instructions", Scope: "project", User: "fixture"}, []byte("# rules\n")),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.claude/CLAUDE.md", Kind: "claude-code/instructions", Scope: "project", User: "fixture"}, []byte("# rules\n")),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.claude/skills/review/SKILL.md", Kind: "claude-code/skill", Scope: "project", User: "fixture"}, []byte("---\nname: review\n---\nbody\n")),
		collecttest.Input(t, collecttest.Spec{Path: root + "/.claude/agents/helper.md", Kind: "claude-code/agent", Scope: "project", User: "fixture"}, []byte("---\nname: helper\n---\nbody\n")),
	}
	collecttest.Relate(ins)
	return ins
}

func TestProjectFilesAgreeOnTheirProject(t *testing.T) {
	root := "/Users/fixture/p1"
	want := ctxID("~fixture/p1")
	c := run(t, projectBundle(t, root))

	if got := active(c, want); !slices.Equal(got, []string{"a"}) {
		t.Errorf("the .mcp.json servers are decided by the state file's entry for the same project: active %v", got)
	}
	if got := declared(c, want); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Errorf("declared in the project context: %v", got)
	}
	for _, p := range of[*model.Permission](c) {
		if p.Context != want {
			t.Errorf("a %s permission is attached to another context", p.Scope)
		}
	}
	// Every context made for this bundle is the user's or this project's.
	for _, x := range of[*model.Context](c) {
		if x.ID != want && x.ID != ctxID("") {
			t.Errorf("a file was attached to a context of its own: project %q", x.Project.Raw())
		}
	}
}

func TestProjectRootFromEveryKindOfPath(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"/Users/u/p/.mcp.json", "/Users/u/p"},
		{"/Users/u/p/CLAUDE.md", "/Users/u/p"},
		{"/Users/u/p/.claude/CLAUDE.md", "/Users/u/p"},
		{"/Users/u/p/.claude/settings.json", "/Users/u/p"},
		{"/Users/u/p/.claude/settings.local.json", "/Users/u/p"},
		{"/Users/u/p/.claude/skills/x/SKILL.md", "/Users/u/p"},
		{"/Users/u/p/.claude/agents/x.md", "/Users/u/p"},
		{`C:\Users\u\p\.claude\settings.json`, "C:/Users/u/p"},
		{`C:\Users\u\p\.mcp.json`, "C:/Users/u/p"},
		{"/Users/u/p/sub/.mcp.json", "/Users/u/p/sub"},
	} {
		got := collect.ProjectRoot(collect.File{Path: model.T(tc.path)})
		if got != tc.want {
			t.Errorf("ProjectRoot(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
	if got := collect.ProjectRoot(collect.File{Path: model.T("/x/y/.mcp.json"), Project: model.T("/given")}); got != "/given" {
		t.Errorf("a root the bundle gave wins: %q", got)
	}
}

func TestInstructionFileWithNoProjectRootStillAttachesToItsProject(t *testing.T) {
	in := collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/p1/CLAUDE.md", Kind: "claude-code/instructions",
		Scope: "project", User: "fixture"}, []byte("x\n"))
	res := instructions.Collector{}.Collect(in)
	for _, r := range res.Records {
		if c, ok := r.(*model.Context); ok && c.ID != ctxID("~fixture/p1") {
			t.Errorf("attached to %q", c.Project.Raw())
		}
	}
}
