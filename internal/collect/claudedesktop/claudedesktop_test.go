package claudedesktop_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudedesktop"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixture = "../../../testdata/fixtures/claude-desktop/0.3"

var (
	configSpec = collecttest.Spec{Path: "/Users/fixture/Library/Application Support/Claude/claude_desktop_config.json",
		Kind: claudedesktop.KindConfig, Scope: "user", User: "fixture"}
	extSpec = collecttest.Spec{Path: "/Users/fixture/Library/Application Support/Claude/Claude Extensions/weather/manifest.json",
		Kind: claudedesktop.KindExtension, Scope: "user", User: "fixture"}
)

func read(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixture, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func collectOne(t testing.TB, s collecttest.Spec, body []byte) collect.Result {
	t.Helper()
	in := collecttest.Input(t, s, body)
	c := claudedesktop.Collector{}
	if !c.Claims(in.File) {
		t.Fatalf("does not claim %s", s.Kind)
	}
	res := collect.Run(c, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func of[T model.Record](res collect.Result) []T {
	var out []T
	for _, r := range res.Records {
		if x, ok := r.(T); ok {
			out = append(out, x)
		}
	}
	return out
}

func byName(res collect.Result) map[string]*model.McpServer {
	m := map[string]*model.McpServer{}
	for _, s := range of[*model.McpServer](res) {
		m[s.Name.Raw()] = s
	}
	return m
}

func TestConfig(t *testing.T) {
	res := collectOne(t, configSpec, read(t, "claude_desktop_config.json"))
	ss := byName(res)
	if len(ss) != 3 {
		t.Fatalf("want 3 servers, got %d", len(ss))
	}
	if s := ss["files"]; s.Transport != model.TransportStdio || s.Pin != model.PinExact ||
		s.Package.Raw() != "@modelcontextprotocol/server-filesystem@2025.1.14" || s.CatalogEntry == "" {
		t.Errorf("files: %+v", s)
	}
	if s := ss["search"]; s.Pin != model.PinNone {
		t.Errorf("an unpinned uvx package is not pinned: %s", s.Pin)
	}
	if s := ss["remote-notes"]; s.Transport != model.TransportHTTP || s.RemoteHost.Raw() != "notes.example.test" || s.Auth != model.AuthHeader {
		t.Errorf("remote-notes: %+v", s)
	}

	creds := map[string]*model.Credential{}
	for _, c := range of[*model.Credential](res) {
		creds[c.KeyName.Raw()] = c
	}
	if c := creds["SEARCH_API_KEY"]; c == nil || c.Place != model.PlaceEnvLiteral || c.Fingerprint != "c0ffee123456" || c.LengthClass != model.L32 {
		t.Errorf("SEARCH_API_KEY: %+v", c)
	}
	if c := creds["X-Api-Key"]; c == nil || c.Place != model.PlaceHeaderReference {
		t.Errorf("X-Api-Key: %+v", c)
	}
	if len(creds) != 2 {
		t.Errorf("two credentials expected, got %d", len(creds))
	}

	agents := of[*model.Agent](res)
	if len(agents) != 1 || agents[0].AgentKind != model.DesktopAssistant || agents[0].Tool != claudedesktop.Name {
		t.Fatalf("agents %+v", agents)
	}
	a := agents[0]
	ctxs := of[*model.Context](res)
	if len(ctxs) != 1 || !ctxs[0].Project.IsZero() || !slices.Equal(a.Contexts, []model.ID{ctxs[0].ID}) {
		t.Fatalf("one user context expected: %+v", ctxs)
	}
	if got := a.Modes["user."+model.ModePermission].Raw(); got != "default" {
		t.Errorf("desktop asks before every tool call: permission_mode %q", got)
	}
	if got := a.Modes[model.ModeMcpState+"@"+string(ctxs[0].ID)].Raw(); got != "known" {
		t.Errorf("the config lists every server it starts: mcp_state %q", got)
	}
	if len(ctxs[0].Servers) != 3 || len(ctxs[0].ActiveServers) != 3 {
		t.Errorf("all three servers are declared and active: %+v", ctxs[0])
	}

	var unknown, limits bool
	for _, n := range res.Notes {
		switch n.Reason {
		case collect.ReasonUnknownKeys:
			unknown = len(n.Keys) == 1 && n.Keys[0].Raw() == "newTopLevel" && n.Rule == ""
		case collect.ReasonLimits:
			limits = true
		}
	}
	if !unknown || !limits {
		t.Errorf("want an unknown-key note for newTopLevel and a limits note: %+v", res.Notes)
	}
}

func TestExtension(t *testing.T) {
	res := collectOne(t, extSpec, read(t, "extension/manifest.json"))
	ss := of[*model.McpServer](res)
	if len(ss) != 1 {
		t.Fatalf("one server expected, got %d", len(ss))
	}
	s := ss[0]
	if s.Transport != model.TransportStdio || s.Package.Raw() != "extension:weather-tools@0.4.1" || s.Pin != model.PinExact {
		t.Errorf("the installed extension runs the version installed: %+v", s)
	}
	places := map[string]model.Place{}
	for _, c := range of[*model.Credential](res) {
		places[c.KeyName.Raw()] = c.Place
	}
	want := map[string]model.Place{"WEATHER_API_KEY": model.PlaceEnvReference, "api_key": model.PlaceKeychainPresumed}
	if len(places) != len(want) || places["WEATHER_API_KEY"] != want["WEATHER_API_KEY"] || places["api_key"] != want["api_key"] {
		t.Errorf("credentials %v, want %v (units is not sensitive)", places, want)
	}
	var limits bool
	for _, n := range res.Notes {
		limits = limits || n.Reason == collect.ReasonLimits
		if n.Rule == "MS-901" {
			t.Errorf("a manifest at the known version raises no MS-901: %+v", n)
		}
	}
	if !limits {
		t.Error("an installed extension is counted as running; the note says why")
	}
	ctx := of[*model.Context](res)[0]
	if !slices.Contains(ctx.ActiveServers, s.ID) {
		t.Error("the extension's server is active in the user context")
	}
}

func TestNewerManifestRaisesMS901(t *testing.T) {
	res := collectOne(t, extSpec, read(t, "extension-newer/manifest.json"))
	found := false
	for _, n := range res.Notes {
		if n.Rule == "MS-901" && n.Reason == collect.ReasonUnknownKeys {
			found = len(n.Keys) == 1 && n.Keys[0].Raw() == "sandbox_profile"
		}
	}
	if !found {
		t.Errorf("a newer manifest with an unknown key raises MS-901: %+v", res.Notes)
	}
	s := of[*model.McpServer](res)[0]
	if s.Transport != model.TransportStdio {
		t.Errorf("a binary server is still a stdio server: %+v", s)
	}
}

func TestHostileConfigs(t *testing.T) {
	for name, body := range map[string]string{
		"not json":            "{not json",
		"empty":               "",
		"an array":            "[1,2,3]",
		"servers not a map":   `{"mcpServers":["a","b"]}`,
		"server not a map":    `{"mcpServers":{"x":5,"y":null,"z":"str"}}`,
		"deep nesting":        strings.Repeat("[", 5000),
		"duplicate servers":   `{"mcpServers":{"x":{"command":"a"},"x":{"command":"b"}}}`,
		"two mcpServers keys": `{"mcpServers":{"x":{"command":"a"}},"mcpServers":{"y":{"command":"b"}}}`,
		"hostile names":       "{\"mcpServers\":{\"a\\u202eb\\n<script>\":{\"command\":\"x\"}}}",
	} {
		res := collectOne(t, configSpec, []byte(body))
		var src *model.Source
		for _, s := range of[*model.Source](res) {
			src = s
		}
		if src == nil {
			t.Errorf("%s: the file is always listed as a Source", name)
			continue
		}
		if name == "not json" || name == "deep nesting" {
			if src.Parse != model.ParseRefused || len(res.Notes) == 0 {
				t.Errorf("%s: a refused file says so: %s %+v", name, src.Parse, res.Notes)
			}
		}
	}
	// A repeated server name keeps both readings, both ambiguous.
	res := collectOne(t, configSpec, []byte(`{"mcpServers":{"x":{"command":"a"},"x":{"command":"b"}}}`))
	ss := of[*model.McpServer](res)
	if len(ss) != 2 || !ss[0].Ambiguous || !ss[1].Ambiguous {
		t.Errorf("both readings, ambiguous: %+v", ss)
	}
	// Two mcpServers keys: the tool keeps the last, the census keeps both.
	res = collectOne(t, configSpec, []byte(`{"mcpServers":{"x":{"command":"a"}},"mcpServers":{"y":{"command":"b"}}}`))
	if n := len(byName(res)); n != 2 {
		t.Errorf("servers from both keys: %d", n)
	}
}

func TestAPlaceholderNoFieldClaimedIsStillACredential(t *testing.T) {
	res := collectOne(t, configSpec, []byte(`{"mcpServers":{"x":{"command":"a","note":"MUSTER-REDACTED-l16-0123456789ab"}}}`))
	found := false
	for _, c := range of[*model.Credential](res) {
		found = found || c.Place == model.PlaceConfigLiteral
	}
	if !found {
		t.Error("a placeholder anywhere in the file is a literal secret that was there")
	}
}

func TestAnalysisAcceptsTheCensus(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	a := collectOne(t, configSpec, read(t, "claude_desktop_config.json"))
	b := collectOne(t, extSpec, read(t, "extension/manifest.json"))
	recs := append(append([]model.Record{}, a.Records...), b.Records...)
	r := analysis.Run(analysis.Input{Records: recs, Notes: append(a.Notes, b.Notes...), Catalog: cat})
	if len(r.Findings) == 0 {
		t.Error("expected at least one finding (a literal secret in a config)")
	}
}

func TestClaimsOnlyItsKinds(t *testing.T) {
	c := claudedesktop.Collector{}
	for kind, want := range map[string]bool{claudedesktop.KindConfig: true, claudedesktop.KindExtension: true,
		"claude-code/settings": false, "cursor/mcp": false, "": false} {
		if got := c.Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("Claims(%q) = %v", kind, got)
		}
	}
}
