package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func startedAgent(b *bld, launch string) (*model.Agent, *model.Context) {
	a := b.agent("acp:x", model.CodingAgent, "alice", map[string]string{"user.acp_launch": launch})
	return a, b.ctx(a, "", "")
}

// An agent an editor starts has no tool list, so what it can do is unknown.
func TestOutsideAgentHasUnknownTools(t *testing.T) {
	b := &bld{}
	a, c := startedAgent(b, "")
	r := b.run()
	if got := builtin(r, a, c, model.UnknownTools); got != model.AutonomyUnknown {
		t.Errorf("unknown tools: %q", got)
	}
}

func TestOutsideAgentPackagePinAndSource(t *testing.T) {
	for _, tc := range []struct {
		name, launch string
		pin, source  int
	}{
		{"latest", `{"command":"npx","args":["some-adapter"],"package":"some-adapter","pin":"none"}`, 1, 0},
		{"pinned", `{"command":"npx","args":["some-adapter@1.2.3"],"package":"some-adapter@1.2.3","pin":"exact"}`, 0, 0},
		{"a program", `{"command":"agent","pin":"not-applicable"}`, 0, 0},
		{"a git package", `{"command":"npx","args":["github:a/b"],"package":"github:a/b","pin":"none"}`, 1, 1},
		{"another registry", `{"command":"npx","args":["--registry","http://r.example","a@1.0.0"],"package":"a@1.0.0","pin":"exact"}`, 0, 1},
		{"two readings", `{"command":"npx","args":["a@1.0.0"],"package":"a@1.0.0","pin":"exact"}` + "\n" + `{"command":"uvx","args":["b"],"package":"b","pin":"latest"}`, 1, 0},
		{"two unpinned", `{"command":"npx","args":["a"],"package":"a","pin":"none"}` + "\n" + `{"command":"npx","args":["b"],"package":"b","pin":"none"}`, 2, 0},
		{"not JSON", `{`, 0, 0},
	} {
		b := &bld{}
		startedAgent(b, tc.launch)
		r := b.run()
		if got := len(findings(r, "MS-020")); got != tc.pin {
			t.Errorf("%s: %d MS-020", tc.name, got)
		}
		if got := len(findings(r, "MS-021")); got != tc.source {
			t.Errorf("%s: %d MS-021", tc.name, got)
		}
	}
	// A project's own key is read too.
	p := &bld{}
	p.agent("acp:x", model.CodingAgent, "alice", map[string]string{"project.acp_launch@ctx_x": `{"command":"npx","args":["a"],"package":"a","pin":"none"}`})
	if got := findings(p.run(), "MS-020"); len(got) != 1 {
		t.Errorf("%d MS-020 from a project", len(got))
	}
	// The mode is read of outside agents only.
	b := &bld{}
	a := b.agent("zed", model.CodingAgent, "alice", map[string]string{"user.acp_launch": `{"command":"npx","args":["a"],"package":"a","pin":"none"}`})
	b.ctx(a, "", "")
	if got := findings(b.run(), "MS-020"); len(got) != 0 {
		t.Errorf("%d MS-020 on an editor", len(got))
	}
}

// A server's name in Zed's mcp:<server>:<tool> may hold spaces.
func TestZedServerNameWithSpacesIsMatched(t *testing.T) {
	for _, rule := range []string{"mcp:My Server:run", "mcp:My Server:run(x)"} {
		if r := parseRule(rule); !r.ok || r.tool != "mcp__My Server__run" {
			t.Errorf("%s: %+v", rule, r)
		}
	}
	if parseRule("Bash (x)").ok {
		t.Error("a tool name with a space")
	}
}
