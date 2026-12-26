package claudecode_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const pluginDir = "/Users/fixture/.claude/plugins/marketplaces/m/plugins/lint"

func pluginBundle(t testing.TB, pluginJSON string, files map[string]string) []collect.Input {
	ins := []collect.Input{collecttest.Input(t, collecttest.Spec{Path: pluginDir + "/.claude-plugin/plugin.json",
		Kind: "claude-code/plugin", Scope: "user", User: "fixture"}, []byte(pluginJSON))}
	for path, body := range files {
		ins = append(ins, collecttest.Input(t, collecttest.Spec{Path: pluginDir + "/" + path,
			Kind: "claude-code/mcp", Scope: "user", User: "fixture"}, []byte(body)))
	}
	collecttest.Relate(ins)
	return ins[:1]
}

func pluginNotes(c census, reason string) []model.Note {
	var out []model.Note
	for _, n := range c.notes {
		if n.Reason == reason {
			out = append(out, n)
		}
	}
	return out
}

const pluginMCP = `{"mcpServers":{"plug-srv":{"command":"npx","args":["-y","plug@1.0.0"]}}}`

func TestPluginServersGivenAsAPathAreReadWhenTheFileWasCollected(t *testing.T) {
	c := run(t, pluginBundle(t, `{"name":"lint","mcpServers":"./mcp.json"}`, map[string]string{"mcp.json": pluginMCP}))
	if got := declared(c, ctxID("")); !slices.Contains(got, "plug-srv") {
		t.Errorf("the referenced file's servers are the plugin's: %v", got)
	}
	if n := pluginNotes(c, "referenced-file-not-read"); len(n) != 0 {
		t.Errorf("nothing to report when the file was read: %+v", n)
	}
}

func TestPluginReferencedFileThatWasNotCollectedIsReported(t *testing.T) {
	c := run(t, pluginBundle(t, `{"name":"lint","mcpServers":"./mcp.json","hooks":["./hooks/a.json","./hooks/b.json"]}`, nil))
	ns := pluginNotes(c, "referenced-file-not-read")
	if len(ns) != 3 {
		t.Fatalf("three referenced files, three notes: %+v", ns)
	}
	want := map[string]string{"/mcpServers": pluginDir + "/mcp.json", "/hooks/0": pluginDir + "/hooks/a.json", "/hooks/1": pluginDir + "/hooks/b.json"}
	for _, n := range ns {
		if n.Rule != "MS-902" || want[n.Pointer.Raw()] != n.Message.Raw() {
			t.Errorf("note %+v: want the resolved path %q", n, want[n.Pointer.Raw()])
		}
	}
}

func TestPluginListOfPathsAndInlineMapsMix(t *testing.T) {
	c := run(t, pluginBundle(t, `{"name":"lint","mcpServers":["./a.json",{"inline":{"command":"node","args":["x.js"]}}]}`,
		map[string]string{"a.json": pluginMCP}))
	got := declared(c, ctxID(""))
	if !slices.Contains(got, "plug-srv") || !slices.Contains(got, "inline") {
		t.Errorf("both the file's and the inline servers: %v", got)
	}
}

func TestPluginHooksFileIsReadWhenCollected(t *testing.T) {
	c := run(t, pluginBundle(t, `{"name":"lint","hooks":"./hooks/hooks.json"}`,
		map[string]string{"hooks/hooks.json": `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"./c.sh"}]}]}}`}))
	hs := of[*model.Hook](c)
	if len(hs) != 1 || hs[0].Command.Raw() != "./c.sh" {
		t.Errorf("hooks %+v", hs)
	}
}

func TestPluginAlwaysSaysItMayLoadMoreFromItsOwnDirectory(t *testing.T) {
	c := run(t, pluginBundle(t, `{"name":"lint"}`, nil))
	if n := pluginNotes(c, collect.ReasonLimits); len(n) != 1 {
		t.Errorf("one limits note per plugin: %+v", n)
	}
}

func TestPluginShapes(t *testing.T) {
	for name, body := range map[string]string{
		"servers a number":   `{"name":"p","mcpServers":5}`,
		"servers list junk":  `{"name":"p","mcpServers":[5,null]}`,
		"hooks a number":     `{"name":"p","hooks":7}`,
		"hooks list of junk": `{"name":"p","hooks":[1]}`,
	} {
		c := run(t, pluginBundle(t, body, nil))
		if len(pluginNotes(c, collect.ReasonShape)) == 0 {
			t.Errorf("%s: reported", name)
		}
		collecttest.Check(t, c.recs, c.notes)
	}
	// A path that climbs out of the plugin's directory is only text to look up.
	c := run(t, pluginBundle(t, `{"name":"p","mcpServers":"../../../../../../etc/passwd"}`, nil))
	collecttest.Check(t, c.recs, c.notes)
}

func pluginWith(t testing.TB, pluginJSON string, others ...collecttest.Spec) []collect.Input {
	ins := []collect.Input{collecttest.Input(t, collecttest.Spec{Path: pluginDir + "/.claude-plugin/plugin.json",
		Kind: "claude-code/plugin", Scope: "user", User: "fixture"}, []byte(pluginJSON))}
	for _, s := range others {
		ins = append(ins, collecttest.Input(t, s, []byte(pluginMCP)))
	}
	collecttest.Relate(ins)
	return ins[:1]
}

func TestPluginReferencesNeverLeaveThePluginsDirectory(t *testing.T) {
	otherUser := "/Users/other/.claude/plugins/marketplaces/m/plugins/lint/mcp.json"
	for name, tc := range map[string]struct {
		ref   string
		other collecttest.Spec
	}{
		"climbs into another user's file": {"../../../../../../../../../Users/other/.claude/plugins/marketplaces/m/plugins/lint/mcp.json",
			collecttest.Spec{Path: otherUser, Kind: "claude-code/mcp", Scope: "user", User: "other"}},
		"absolute path to another user's file": {otherUser,
			collecttest.Spec{Path: otherUser, Kind: "claude-code/mcp", Scope: "user", User: "other"}},
		"absolute path to this user's other file": {"/Users/fixture/.claude/secret/mcp.json",
			collecttest.Spec{Path: "/Users/fixture/.claude/secret/mcp.json", Kind: "claude-code/mcp", Scope: "user", User: "fixture"}},
		"a sibling plugin": {"../other-plugin/mcp.json",
			collecttest.Spec{Path: "/Users/fixture/.claude/plugins/marketplaces/m/plugins/other-plugin/mcp.json", Kind: "claude-code/mcp", Scope: "user", User: "fixture"}},
		"home drive path": {`C:\Users\other\mcp.json`,
			collecttest.Spec{Path: `C:\Users\other\mcp.json`, Kind: "claude-code/mcp", Scope: "user", User: "other"}},
		"tilde path": {"~/mcp.json",
			collecttest.Spec{Path: "~/mcp.json", Kind: "claude-code/mcp", Scope: "user", User: "fixture"}},
		"inside the plugin but another user's entry": {"./mcp.json",
			collecttest.Spec{Path: pluginDir + "/mcp.json", Kind: "claude-code/mcp", Scope: "user", User: "other"}},
		"inside the plugin but another scope": {"./mcp.json",
			collecttest.Spec{Path: pluginDir + "/mcp.json", Kind: "claude-code/mcp", Scope: "project", User: "fixture"}},
	} {
		doc := `{"name":"lint","mcpServers":` + jsonString(tc.ref) + `,"hooks":` + jsonString(tc.ref) + `}`
		c := run(t, pluginWith(t, doc, tc.other))
		if got := declared(c, ctxID("")); slices.Contains(got, "plug-srv") {
			t.Errorf("%s: the reference was resolved to a file that is not this plugin's: %v", name, got)
		}
		n := pluginNotes(c, "reference-outside-plugin")
		if len(n) != 2 {
			t.Errorf("%s: both references are named, not resolved: %+v", name, pluginNotes(c, "reference-outside-plugin"))
			continue
		}
		for _, x := range n {
			if x.Rule != "MS-902" || x.Message.Raw() != tc.ref {
				t.Errorf("%s: the note names the reference as written: %+v", name, x)
			}
		}
		collecttest.Check(t, c.recs, c.notes)
	}
}

func TestPluginReferenceInsideItsDirectoryStillResolves(t *testing.T) {
	for _, ref := range []string{"./mcp.json", "mcp.json", "./sub/../mcp.json"} {
		c := run(t, pluginWith(t, `{"name":"lint","mcpServers":`+jsonString(ref)+`}`,
			collecttest.Spec{Path: pluginDir + "/mcp.json", Kind: "claude-code/mcp", Scope: "user", User: "fixture"}))
		if got := declared(c, ctxID("")); !slices.Contains(got, "plug-srv") {
			t.Errorf("%q: %v", ref, got)
		}
		if n := pluginNotes(c, "reference-outside-plugin"); len(n) != 0 {
			t.Errorf("%q: %+v", ref, n)
		}
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
