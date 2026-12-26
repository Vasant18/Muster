package claudecode_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// A value of the wrong kind in a key the collector reads must be reported at
// its place, never dropped without a word.
func TestWrongShapesAreReportedNotDropped(t *testing.T) {
	user := func(kind, path string) collecttest.Spec {
		return collecttest.Spec{Path: path, Kind: kind, Scope: "user", User: "fixture"}
	}
	settings := user("claude-code/settings", "/Users/fixture/.claude/settings.json")
	state := user("claude-code/state", "/Users/fixture/.claude.json")
	mcp := collecttest.Spec{Path: "/Users/fixture/p/.mcp.json", Kind: "claude-code/mcp", Scope: "project", User: "fixture"}
	managedMCP := collecttest.Spec{Path: "/etc/claude-code/managed-mcp.json", Kind: "claude-code/managed-mcp", Scope: "managed"}

	for _, tc := range []struct {
		name string
		spec collecttest.Spec
		doc  string
		ptr  string
	}{
		{"settings root is a list", settings, `[1]`, ""},
		{"permissions a string", settings, `{"permissions":"all"}`, "/permissions"},
		{"allow a string", settings, `{"permissions":{"allow":"Bash"}}`, "/permissions/allow"},
		{"allow item a number", settings, `{"permissions":{"allow":["Bash",5]}}`, "/permissions/allow/1"},
		{"defaultMode a list", settings, `{"permissions":{"defaultMode":["plan"]}}`, "/permissions/defaultMode"},
		{"additionalDirectories a string", settings, `{"permissions":{"additionalDirectories":"/x"}}`, "/permissions/additionalDirectories"},
		{"a flag a list", settings, `{"disableAllHooks":[1]}`, "/disableAllHooks"},
		{"hooks a string", settings, `{"hooks":"x"}`, "/hooks"},
		{"hook event a string", settings, `{"hooks":{"PreToolUse":"x"}}`, "/hooks/PreToolUse"},
		{"hook group a string", settings, `{"hooks":{"PreToolUse":["x"]}}`, "/hooks/PreToolUse/0"},
		{"hook handlers a string", settings, `{"hooks":{"PreToolUse":[{"hooks":"x"}]}}`, "/hooks/PreToolUse/0/hooks"},
		{"hook handler a number", settings, `{"hooks":{"PreToolUse":[{"hooks":[5]}]}}`, "/hooks/PreToolUse/0/hooks/0"},
		{"env a list", settings, `{"env":["A=B"]}`, "/env"},
		{"env value a map", settings, `{"env":{"API_KEY":{"x":1}}}`, "/env/API_KEY"},
		{"helper a list", settings, `{"apiKeyHelper":["x"]}`, "/apiKeyHelper"},
		{"enabledPlugins a string", settings, `{"enabledPlugins":"x"}`, "/enabledPlugins"},
		{"enabledPlugins item a number", settings, `{"enabledPlugins":[5]}`, "/enabledPlugins/0"},
		{"enabledMcpjsonServers a string", settings, `{"enabledMcpjsonServers":"a"}`, "/enabledMcpjsonServers"},
		{"disabledMcpjsonServers item a number", settings, `{"disabledMcpjsonServers":["a",1]}`, "/disabledMcpjsonServers/1"},
		{"state root is a list", state, `[1]`, ""},
		{"projects a list", state, `{"projects":[1]}`, "/projects"},
		{"project a number", state, `{"projects":{"/x":5}}`, "/projects/~1x"},
		{"project enabled a string", state, `{"projects":{"/x":{"enabledMcpjsonServers":"a"}}}`, "/projects/~1x/enabledMcpjsonServers"},
		{"project allowedTools a string", state, `{"projects":{"/x":{"allowedTools":"Bash"}}}`, "/projects/~1x/allowedTools"},
		{"project allowedTools item a map", state, `{"projects":{"/x":{"allowedTools":[{"a":1}]}}}`, "/projects/~1x/allowedTools/0"},
		{"command a list", state, `{"mcpServers":{"x":{"command":["a"]}}}`, "/mcpServers/x/command"},
		{"args a string", state, `{"mcpServers":{"x":{"command":"a","args":"-y b"}}}`, "/mcpServers/x/args"},
		{"args item a map", state, `{"mcpServers":{"x":{"command":"a","args":["ok",{"a":1}]}}}`, "/mcpServers/x/args/1"},
		{"env a list in a server", state, `{"mcpServers":{"x":{"command":"a","env":["K=V"]}}}`, "/mcpServers/x/env"},
		{"headers a list", state, `{"mcpServers":{"x":{"url":"https://x.test/m","headers":["A: b"]}}}`, "/mcpServers/x/headers"},
		{"url a map", state, `{"mcpServers":{"x":{"url":{"a":1}}}}`, "/mcpServers/x/url"},
		{"mcp.json root a list", mcp, `[1]`, ""},
		{"managed mcp root a list", managedMCP, `[1]`, ""},
	} {
		ins := []collect.Input{collecttest.Input(t, tc.spec, []byte(tc.doc))}
		collecttest.Relate(ins)
		c := run(t, ins)
		found := false
		for _, n := range c.notes {
			if n.Reason == collect.ReasonShape && n.Pointer.Raw() == tc.ptr && n.Rule == "MS-901" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no shape note at %q (notes %+v)", tc.name, tc.ptr, c.notes)
		}
		collecttest.Check(t, c.recs, c.notes)
	}
}

// Wrong shapes must not turn into silence for the files that are fine.
func TestAGoodFileRaisesNoShapeNote(t *testing.T) {
	c := run(t, load(t, nil))
	for _, n := range c.notes {
		if n.Reason == collect.ReasonShape {
			t.Errorf("the fixtures are well formed, yet: %+v", n)
		}
	}
}
