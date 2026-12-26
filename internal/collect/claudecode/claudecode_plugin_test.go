package claudecode_test

import (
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
