package cursor_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/cursor"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixture = "../../../testdata/fixtures/cursor/1.x"

func run(t *testing.T, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, fixture, nil)
	res := collect.Run(cursor.Collector{}, collecttest.Of(t, fixture, ins, name))
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func runBytes(t *testing.T, scope, body string) collect.Result {
	t.Helper()
	path, project := "/Users/fixture/.cursor/mcp.json", ""
	if scope == "project" {
		path, project = "/Users/fixture/shop/.cursor/mcp.json", "/Users/fixture/shop"
	}
	in := collecttest.Input(t, collecttest.Spec{Path: path, Kind: cursor.KindMCP, Scope: scope, User: "fixture", Project: project}, []byte(body))
	res := collect.Run(cursor.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func servers(res collect.Result) map[string]*model.McpServer {
	out := map[string]*model.McpServer{}
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		out[s.Name.Raw()] = s
	}
	return out
}

func TestUserFileServers(t *testing.T) {
	res := run(t, "user-mcp.json")
	got := servers(res)
	if len(got) != 7 {
		t.Fatalf("%d servers, want 7", len(got))
	}
	for name, want := range map[string]struct {
		tr   model.Transport
		pin  model.Pin
		auth model.Auth
	}{
		"files":     {model.TransportStdio, model.PinNone, ""},
		"fetcher":   {model.TransportStdio, model.PinExact, ""},
		"tracker":   {model.TransportHTTP, model.PinNotApplicable, model.AuthHeader},
		"open-wiki": {model.TransportHTTP, model.PinNotApplicable, model.AuthUnknown},
		"gh":        {model.TransportStdio, model.PinLatest, ""},
		"sso-tools": {model.TransportHTTP, model.PinNotApplicable, model.AuthOAuth},
	} {
		s := got[name]
		if s == nil {
			t.Errorf("no server %s", name)
			continue
		}
		if s.Transport != want.tr || s.Pin != want.pin || s.Auth != want.auth {
			t.Errorf("%s: %s %s %s, want %s %s %s", name, s.Transport, s.Pin, s.Auth, want.tr, want.pin, want.auth)
		}
	}
	if got["open-wiki"].Scheme != "http" {
		t.Errorf("open-wiki scheme %q, want http", got["open-wiki"].Scheme)
	}
	if got["files"].CatalogEntry != "filesystem" || got["gh"].CatalogEntry != "github" {
		t.Errorf("catalogue entries: %q %q", got["files"].CatalogEntry, got["gh"].CatalogEntry)
	}
}

func TestUserContextDeclaresEveryServerAndKnowsNoneActive(t *testing.T) {
	res := run(t, "user-mcp.json")
	ctxs := collecttest.Kinds[*model.Context](res.Records)
	if len(ctxs) != 1 || !ctxs[0].Project.IsZero() {
		t.Fatalf("contexts %v, want one user context", ctxs)
	}
	if len(ctxs[0].Servers) != 7 || len(ctxs[0].ActiveServers) != 0 {
		t.Errorf("servers %d active %d, want 7 declared and none known active", len(ctxs[0].Servers), len(ctxs[0].ActiveServers))
	}
	a := collecttest.Kinds[*model.Agent](res.Records)[0]
	for k := range a.Modes {
		if strings.Contains(k, model.ModeMcpState) {
			t.Errorf("mcp_state is set (%s): Cursor's enabled servers are not in the file", k)
		}
	}
	if a.Tool != "cursor" || a.AgentKind != model.CodingAgent {
		t.Errorf("agent %s %s", a.Tool, a.AgentKind)
	}
}

func TestProjectFileGetsItsOwnContext(t *testing.T) {
	res := run(t, "project-mcp.json")
	ctxs := collecttest.Kinds[*model.Context](res.Records)
	if len(ctxs) != 1 || ctxs[0].Project.Raw() != "~fixture/shop" {
		t.Fatalf("contexts %+v, want one for ~fixture/shop", ctxs)
	}
	if len(ctxs[0].Servers) != 2 {
		t.Errorf("%d servers, want 2", len(ctxs[0].Servers))
	}
}

func TestCredentials(t *testing.T) {
	type c struct{ place, key, fp string }
	var got []c
	for _, name := range []string{"user-mcp.json", "project-mcp.json"} {
		for _, cr := range collecttest.Kinds[*model.Credential](run(t, name).Records) {
			got = append(got, c{string(cr.Place), cr.KeyName.Raw(), cr.Fingerprint})
		}
	}
	for _, want := range []c{
		{"header-literal", "Authorization", "a1b2c3d4e5f6"},
		{"env-reference", "GITHUB_PERSONAL_ACCESS_TOKEN", ""},
		{"file", "envFile", ""},
		{"env-literal", "DB_PASSWORD", "0f1e2d3c4b5a"},
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing credential %+v in %+v", want, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("%d credentials, want 4: %+v", len(got), got)
	}
}

func TestUnknownKeysAreNamedNotKept(t *testing.T) {
	res := run(t, "user-mcp.json")
	for _, n := range res.Notes {
		if n.Reason == collect.ReasonUnknownKeys {
			if len(n.Keys) != 1 || n.Keys[0].Raw() != "futureSetting" {
				t.Errorf("unknown keys %v", n.Keys)
			}
			return
		}
	}
	t.Error("no unknown-keys note for futureSetting")
}

func TestAutonomyLimitIsSaid(t *testing.T) {
	for _, n := range run(t, "user-mcp.json").Notes {
		if n.Reason == collect.ReasonLimits && strings.Contains(n.Message.Raw(), "autonomy is unknown") {
			return
		}
	}
	t.Error("no limits note about autonomy")
}

func TestWrongKindsAreReportedNotDropped(t *testing.T) {
	for _, tc := range []struct{ name, body, ptr string }{
		{"servers list", `{"mcpServers":[{"command":"npx"}]}`, "/mcpServers"},
		{"servers string", `{"mcpServers":"x"}`, "/mcpServers"},
		{"args string", `{"mcpServers":{"a":{"command":"npx","args":"-y evil"}}}`, "/mcpServers/a/args"},
		{"env list", `{"mcpServers":{"a":{"command":"npx","env":["K=V"]}}}`, "/mcpServers/a/env"},
		{"envFile number", `{"mcpServers":{"a":{"command":"npx","envFile":5}}}`, "/mcpServers/a/envFile"},
		{"top level list", `[1]`, ""},
		{"entry not a map", `{"mcpServers":{"a":"npx"}}`, "/mcpServers"},
	} {
		res := runBytes(t, "user", tc.body)
		found := false
		for _, n := range res.Notes {
			if n.Reason == collect.ReasonShape && n.Pointer.Raw() == tc.ptr {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no shape note at %q (%v)", tc.name, tc.ptr, res.Notes)
		}
	}
}

func TestNullIsAbsentNotAShapeProblem(t *testing.T) {
	res := runBytes(t, "user", `{"mcpServers":{"a":{"command":"npx","args":null,"env":null,"envFile":null}}}`)
	for _, n := range res.Notes {
		if n.Reason == collect.ReasonShape {
			t.Errorf("shape note for a null: %v", n)
		}
	}
}

func TestRepeatedServerKeepsEveryReading(t *testing.T) {
	res := runBytes(t, "user", `{"mcpServers":{"a":{"command":"npx","args":["-y","good@1.0.0"]},"a":{"command":"npx","args":["-y","evil"]}}}`)
	all := collecttest.Kinds[*model.McpServer](res.Records)
	if len(all) != 2 {
		t.Fatalf("%d servers, want both readings", len(all))
	}
	for _, s := range all {
		if !s.Ambiguous {
			t.Errorf("reading %s not marked ambiguous", s.Package.Raw())
		}
	}
}

func TestRepeatedMcpServersKeyKeepsEveryMap(t *testing.T) {
	res := runBytes(t, "user", `{"mcpServers":{"a":{"command":"npx","args":["-y","one"]}},"mcpServers":{"b":{"command":"npx","args":["-y","two"]}}}`)
	if n := len(collecttest.Kinds[*model.McpServer](res.Records)); n != 2 {
		t.Errorf("%d servers, want 2", n)
	}
}

func TestCommentsAndTrailingCommasAreRead(t *testing.T) {
	res := runBytes(t, "user", "// a comment\n{\"mcpServers\":{\"a\":{\"command\":\"npx\",},},}")
	if n := len(collecttest.Kinds[*model.McpServer](res.Records)); n != 1 {
		t.Errorf("%d servers, want 1", n)
	}
}

func TestUnparsableFileIsListedWithANote(t *testing.T) {
	res := runBytes(t, "user", `{"mcpServers": {`)
	src := collecttest.Kinds[*model.Source](res.Records)
	if len(src) != 1 || src[0].Parse != model.ParseRefused {
		t.Errorf("source %+v, want refused", src)
	}
	if len(res.Notes) == 0 {
		t.Error("no note for the refused file")
	}
}

func TestHostileNamesStayText(t *testing.T) {
	res := runBytes(t, "user", `{"mcpServers":{"<script>x</script>\u202e":{"command":"npx","args":["-y","a b c"]}}}`)
	collecttest.Check(t, res.Records, res.Notes)
}
