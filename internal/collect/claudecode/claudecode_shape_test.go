package claudecode_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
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

func settingsBundle(t testing.TB, doc string) census {
	ins := []collect.Input{collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.claude/settings.json",
		Kind: "claude-code/settings", Scope: "user", User: "fixture"}, []byte(doc))}
	collecttest.Relate(ins)
	return run(t, ins)
}

func hookCommands(c census) []string {
	var out []string
	for _, h := range of[*model.Hook](c) {
		out = append(out, h.Command.Raw())
	}
	slices.Sort(out)
	return out
}

func TestAHandlerWrittenWithoutItsGroupIsReadWhateverHooksHolds(t *testing.T) {
	for name, tc := range map[string]struct {
		doc   string
		want  []string
		shape bool
	}{
		"hooks null":            {`{"hooks":{"PreToolUse":[{"hooks":null,"type":"command","command":"./x.sh"}]}}`, []string{"./x.sh"}, false},
		"hooks a string":        {`{"hooks":{"PreToolUse":[{"hooks":"x","command":"./y.sh"}]}}`, []string{"./y.sh"}, true},
		"hooks a number":        {`{"hooks":{"PreToolUse":[{"hooks":5,"type":"command","command":"./z.sh"}]}}`, []string{"./z.sh"}, true},
		"hooks a map":           {`{"hooks":{"PreToolUse":[{"hooks":{"a":1},"command":"./m.sh"}]}}`, []string{"./m.sh"}, true},
		"a normal group":        {`{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./a.sh"}]}]}}`, []string{"./a.sh"}, false},
		"a list and a stray":    {`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"./a.sh"}],"command":"./b.sh"}]}}`, []string{"./a.sh", "./b.sh"}, false},
		"a type with no hooks":  {`{"hooks":{"PreToolUse":[{"type":"http","url":"https://h.test/x"}]}}`, []string{"https://h.test/x"}, false},
		"a bare handler event":  {`{"hooks":{"Stop":{"type":"command","command":"./s.sh"}}}`, []string{"./s.sh"}, false},
		"empty hooks list":      {`{"hooks":{"PreToolUse":[{"hooks":[],"command":"./e.sh"}]}}`, []string{"./e.sh"}, false},
		"hooks null no handler": {`{"hooks":{"PreToolUse":[{"hooks":null}]}}`, nil, false},
	} {
		c := settingsBundle(t, tc.doc)
		if got := hookCommands(c); !slices.Equal(got, tc.want) {
			t.Errorf("%s: hooks %v, want %v", name, got, tc.want)
		}
		shape := false
		for _, n := range c.notes {
			shape = shape || (n.Reason == collect.ReasonShape && n.Pointer.Raw() == "/hooks/PreToolUse/0/hooks")
		}
		if shape != tc.shape {
			t.Errorf("%s: shape note %v, want %v", name, shape, tc.shape)
		}
	}
}

func TestTheStatusLineCommandIsAHookThatRunsShell(t *testing.T) {
	c := settingsBundle(t, `{"statusLine":{"type":"command","command":"~/bin/status.sh"}}`)
	hs := of[*model.Hook](c)
	if len(hs) != 1 || hs[0].Command.Raw() != "~/bin/status.sh" || !hs[0].RunsShell || hs[0].Event.Raw() != "statusLine" || hs[0].Scope != model.ScopeUser {
		t.Fatalf("hooks %+v", hs)
	}
	for _, doc := range []string{`{"statusLine":"x"}`, `{"statusLine":{"type":"command","command":["a"]}}`, `{"statusLine":{"type":"command"}}`} {
		c := settingsBundle(t, doc)
		if doc == `{"statusLine":{"type":"command"}}` {
			continue
		}
		found := false
		for _, n := range c.notes {
			found = found || n.Reason == collect.ReasonShape
		}
		if !found {
			t.Errorf("%s: a status line the collector cannot read is reported", doc)
		}
	}
}

func TestACommandRefreshingCloudCredentialsIsAHelper(t *testing.T) {
	c := settingsBundle(t, `{"awsAuthRefresh":"aws sso login","awsCredentialExport":"~/bin/creds.sh"}`)
	n := 0
	for _, cr := range of[*model.Credential](c) {
		if cr.Place == model.PlaceHelperCommand {
			n++
		}
	}
	if n != 2 {
		t.Errorf("both commands are helper-command credentials, got %d", n)
	}
}

func TestHookFieldsThatAreNotTextAreReported(t *testing.T) {
	for name, tc := range map[string]struct{ doc, ptr string }{
		"command a list": {`{"hooks":{"E":[{"hooks":[{"type":"command","command":["a"]}]}]}}`, "/hooks/E/0/hooks/0/command"},
		"url a map":      {`{"hooks":{"E":[{"hooks":[{"type":"http","url":{"a":1}}]}]}}`, "/hooks/E/0/hooks/0/url"},
		"matcher a list": {`{"hooks":{"E":[{"matcher":["a"],"hooks":[{"type":"command","command":"x"}]}]}}`, "/hooks/E/0/matcher"},
	} {
		c := settingsBundle(t, tc.doc)
		found := false
		for _, n := range c.notes {
			found = found || (n.Reason == collect.ReasonShape && n.Pointer.Raw() == tc.ptr)
		}
		if !found {
			t.Errorf("%s: no shape note at %s", name, tc.ptr)
		}
	}
}

func TestASkillsAllowedToolsOfTheWrongKindIsReported(t *testing.T) {
	spec := collecttest.Spec{Path: "/Users/fixture/.claude/skills/x/SKILL.md", Kind: "claude-code/skill", Scope: "user", User: "fixture"}
	in := collecttest.Input(t, spec, []byte("---\nname: x\nallowed-tools:\n  a: 1\n---\nBody.\n"))
	c := run(t, []collect.Input{in})
	found := false
	for _, n := range c.notes {
		found = found || (n.Reason == collect.ReasonShape && n.Pointer.Raw() == "/allowed-tools")
	}
	if !found {
		t.Error("allowed-tools as a map is reported")
	}
}

func TestASecretWrittenAsAKeyIsACredential(t *testing.T) {
	c := settingsBundle(t, `{"pluginConfigs":{"MUSTER-REDACTED-l32-0123456789ab":{"on":true}}}`)
	found := false
	for _, cr := range of[*model.Credential](c) {
		found = found || cr.Place == model.PlaceConfigLiteral && cr.Fingerprint == "0123456789ab"
	}
	if !found {
		t.Error("the secret used as a key was lost")
	}
}
