package vscode_test

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/vscode"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixture = "../../../testdata/fixtures/vscode/1.10x"

func collector(in collect.Input) collect.Collector {
	if (vscode.Collector{}).Claims(in.File) {
		return vscode.Collector{}
	}
	return vscode.CopilotCollector{}
}

func run(t *testing.T, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, fixture, nil)
	in := collecttest.Of(t, fixture, ins, name)
	res := collect.Run(collector(in), in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func runBytes(t *testing.T, kind, scope, body string) collect.Result {
	t.Helper()
	path, project := "/Users/fixture/x", ""
	switch kind {
	case vscode.KindMCP:
		path = "/Users/fixture/Library/Application Support/Code/User/mcp.json"
	case vscode.KindSettings:
		path = "/Users/fixture/Library/Application Support/Code/User/settings.json"
	case vscode.KindCopilotMCP:
		path = "/Users/fixture/.copilot/mcp-config.json"
	case vscode.KindCopilotConfig:
		path = "/Users/fixture/.copilot/config.json"
	}
	if scope == "project" {
		path, project = "/Users/fixture/shop/.vscode/settings.json", "/Users/fixture/shop"
	}
	in := collecttest.Input(t, collecttest.Spec{Path: path, Kind: kind, Scope: scope, User: "fixture", Project: project}, []byte(body))
	res := collect.Run(collector(in), in)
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

func modes(res collect.Result) map[string]string {
	out := map[string]string{}
	for _, a := range collecttest.Kinds[*model.Agent](res.Records) {
		for k, v := range a.Modes {
			// A project context's keys end with its ID: drop it for comparison.
			if i := strings.IndexByte(k, '@'); i >= 0 {
				k = k[:i] + "@ctx"
			}
			out[k] = v.Raw()
		}
	}
	return out
}

func hasNote(res collect.Result, reason, ptr string) bool {
	for _, n := range res.Notes {
		if n.Reason == reason && (ptr == "*" || n.Pointer.Raw() == ptr) {
			return true
		}
	}
	return false
}

func TestUserMCPServers(t *testing.T) {
	res := run(t, "user-mcp.json")
	got := servers(res)
	if len(got) != 3 {
		t.Fatalf("%d servers, want 3", len(got))
	}
	if s := got["tracker"]; s.Transport != model.TransportHTTP || s.Auth != model.AuthHeader {
		t.Errorf("tracker: %s %s", s.Transport, s.Auth)
	}
	if s := got["search"]; s.Pin != model.PinLatest {
		t.Errorf("search pin %s, want latest", s.Pin)
	}
	a := collecttest.Kinds[*model.Agent](res.Records)[0]
	if a.Tool != "vscode" {
		t.Errorf("agent tool %s", a.Tool)
	}
}

func TestPromptedSecretIsAReferenceNotALiteral(t *testing.T) {
	res := run(t, "user-mcp.json")
	var found bool
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		if c.KeyName.Raw() == "Authorization" {
			found = true
			if c.Place != model.PlaceHeaderReference || c.Fingerprint != "" {
				t.Errorf("prompted secret read as %s fp %q", c.Place, c.Fingerprint)
			}
		}
		if c.Place.Literal() {
			t.Errorf("literal credential %s %s", c.Place, c.KeyName.Raw())
		}
	}
	if !found {
		t.Error("no credential for the Authorization header")
	}
}

func TestEnvFileIsACredential(t *testing.T) {
	for _, c := range collecttest.Kinds[*model.Credential](run(t, "user-mcp.json").Records) {
		if c.KeyName.Raw() == "envFile" && c.Place == model.PlaceFile {
			return
		}
	}
	t.Error("no envFile credential")
}

func TestBothGenerationsOfAFileMakeTheSameNameAmbiguous(t *testing.T) {
	for _, name := range []string{"project-vscode-mcp.json", "project-copilot-mcp.json"} {
		got := servers(run(t, name))
		if !got["notes"].Ambiguous {
			t.Errorf("%s: notes not marked ambiguous", name)
		}
	}
	if servers(run(t, "project-copilot-mcp.json"))["board"].Ambiguous {
		t.Error("board is defined once and must not be ambiguous")
	}
}

func TestAmbiguityNeedsTheSameUserAndPlace(t *testing.T) {
	ins := collecttest.Fixture(t, fixture, nil)
	in := collecttest.Of(t, fixture, ins, "project-vscode-mcp.json")
	other := in
	other.File.Project = model.T("/Users/fixture/elsewhere")
	other.File.Path = model.T("/Users/fixture/elsewhere/.vscode/mcp.json")
	for i := range other.Related {
		if other.Related[i].File.Kind == vscode.KindCopilotMCP && other.Related[i].File.Scope == "project" {
			other.Related[i].File.Project = model.T("/Users/fixture/shop")
		}
	}
	res := collect.Run(vscode.Collector{}, other)
	if servers(res)["notes"].Ambiguous {
		t.Error("a server of another project's file made this one ambiguous")
	}
	user := in
	user.Related = nil
	for _, r := range in.Related {
		r.File.User = model.T("someone-else")
		user.Related = append(user.Related, r)
	}
	if servers(collect.Run(vscode.Collector{}, user))["notes"].Ambiguous {
		t.Error("a server of another user's file made this one ambiguous")
	}
}

func TestUserSettingsAutoApprove(t *testing.T) {
	m := modes(run(t, "user-settings.json"))
	want := map[string]string{
		"user.permission_mode":       "yolo",
		"user.terminal_auto_approve": "git status\n/^npm (test|run lint)$/",
		"user.edits_auto_approve":    "**/*",
		"user.urls_auto_approve":     "https://example.com/*",
		"user.mcp_access":            "all",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s = %q, want %q", k, m[k], v)
		}
	}
	if len(m) != len(want) {
		t.Errorf("modes %v", m)
	}
}

func TestProjectSettingsAutoApproveIsReadForTheProject(t *testing.T) {
	m := modes(run(t, "project-settings.json"))
	if m["project.permission_mode@ctx"] != "yolo" || m["project.terminal_auto_approve@ctx"] != "curl" {
		t.Errorf("modes %v", m)
	}
}

func TestOlderGlobalAutoApproveNameIsRead(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"chat.tools.autoApprove": true}`)
	if modes(res)["user.permission_mode"] != "yolo" {
		t.Errorf("modes %v", modes(res))
	}
}

func TestAutoApproveFalseSetsNothing(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"chat.tools.global.autoApprove": false, "chat.tools.terminal.autoApprove": {"rm": false, "ls": {"approve": false}}}`)
	if m := modes(res); len(m) != 0 {
		t.Errorf("modes %v, want none", m)
	}
}

func TestAnyTrueValueOfARepeatedKeyWins(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"chat.tools.global.autoApprove": false, "chat.tools.global.autoApprove": true}`)
	if modes(res)["user.permission_mode"] != "yolo" {
		t.Error("a repeated key must keep every value: the riskier one applies")
	}
}

func TestAutoApproveOfTheWrongKindIsReportedAndReadAsOnWhenItSaysOn(t *testing.T) {
	for _, tc := range []struct {
		body string
		yolo bool
	}{
		{`{"chat.tools.global.autoApprove": "true"}`, true},
		{`{"chat.tools.global.autoApprove": 1}`, true},
		{`{"chat.tools.global.autoApprove": "yes"}`, true},
		{`{"chat.tools.global.autoApprove": "no"}`, false},
		{`{"chat.tools.global.autoApprove": ["x"]}`, false},
		{`{"chat.tools.global.autoApprove": {"a": true}}`, false},
	} {
		res := runBytes(t, vscode.KindSettings, "user", tc.body)
		if got := modes(res)["user.permission_mode"] == "yolo"; got != tc.yolo {
			t.Errorf("%s: yolo %v, want %v", tc.body, got, tc.yolo)
		}
		if !hasNote(res, collect.ReasonShape, "/chat.tools.global.autoApprove") {
			t.Errorf("%s: no shape note", tc.body)
		}
	}
}

func TestPatternSettingsOfTheWrongKindAreReported(t *testing.T) {
	for _, tc := range []struct{ body, ptr string }{
		{`{"chat.tools.terminal.autoApprove": ["git"]}`, "/chat.tools.terminal.autoApprove"},
		{`{"chat.tools.terminal.autoApprove": "all"}`, "/chat.tools.terminal.autoApprove"},
		{`{"chat.tools.terminal.autoApprove": {"git": "yes"}}`, "/chat.tools.terminal.autoApprove/git"},
		{`{"chat.tools.edits.autoApprove": {"**": {"approve": "true"}}}`, "/chat.tools.edits.autoApprove/**/approve"},
		{`{"chat.mcp.access": ["all"]}`, "/chat.mcp.access"},
		{`{"mcp": "x"}`, "/mcp"},
		{`[1]`, ""},
	} {
		res := runBytes(t, vscode.KindSettings, "user", tc.body)
		if !hasNote(res, collect.ReasonShape, tc.ptr) {
			t.Errorf("%s: no shape note at %q (%v)", tc.body, tc.ptr, res.Notes)
		}
	}
}

func TestNullSettingsAreAbsent(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"chat.tools.global.autoApprove": null, "chat.tools.terminal.autoApprove": null, "chat.mcp.access": null}`)
	if hasNote(res, collect.ReasonShape, "*") || len(modes(res)) != 0 {
		t.Errorf("null read as a value: %v %v", res.Notes, modes(res))
	}
}

func TestServersInsideSettingsAreRead(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"mcp": {"servers": {"a": {"command": "npx", "args": ["-y", "x@1.0.0"]}}}}`)
	if got := servers(res); len(got) != 1 || got["a"].Pin != model.PinExact {
		t.Errorf("servers %v", got)
	}
}

func TestSettingsSayWhatAnalysisReads(t *testing.T) {
	if !hasNote(run(t, "user-settings.json"), collect.ReasonLimits, "*") {
		t.Error("no limits note")
	}
}

func TestMCPFileOfTheWrongKindIsReported(t *testing.T) {
	for _, tc := range []struct{ kind, body, ptr string }{
		{vscode.KindMCP, `{"servers": [1]}`, "/servers"},
		{vscode.KindMCP, `{"inputs": {"a": 1}, "servers": {}}`, "/inputs"},
		{vscode.KindMCP, `{"servers": {"a": {"command": "npx", "args": "x"}}}`, "/servers/a/args"},
		{vscode.KindCopilotMCP, `{"mcpServers": "x"}`, "/mcpServers"},
		{vscode.KindCopilotMCP, `{"mcpServers": {"a": {"url": ["x"]}}}`, "/mcpServers/a/url"},
	} {
		res := runBytes(t, tc.kind, "user", tc.body)
		if !hasNote(res, collect.ReasonShape, tc.ptr) {
			t.Errorf("%s: no shape note at %q (%v)", tc.body, tc.ptr, res.Notes)
		}
	}
}

func TestUnknownTopLevelKeysAreNamed(t *testing.T) {
	res := runBytes(t, vscode.KindMCP, "user", `{"servers": {}, "futureKey": 1}`)
	if !hasNote(res, collect.ReasonUnknownKeys, "") {
		t.Error("no unknown-keys note")
	}
}

func TestCopilotConfigWithATokenInTheFileIsALiteralCredential(t *testing.T) {
	res := run(t, "copilot-config.json")
	var places []model.Place
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		places = append(places, c.Place)
		if c.Place == model.PlaceConfigLiteral && c.Fingerprint != "9f8e7d6c5b4a" {
			t.Errorf("fingerprint %q", c.Fingerprint)
		}
	}
	if len(places) != 1 || places[0] != model.PlaceConfigLiteral {
		t.Errorf("credentials %v, want one config literal", places)
	}
	if modes(res)["user.trusted_folders"] != "/Users/fixture/shop" {
		t.Errorf("modes %v", modes(res))
	}
}

func TestCopilotLoginWithNoTokenIsKeptByTheKeychain(t *testing.T) {
	res := runBytes(t, vscode.KindCopilotConfig, "user", `{"logged_in_users": [{"host": "https://github.com", "login": "dev"}]}`)
	cs := collecttest.Kinds[*model.Credential](res.Records)
	if len(cs) != 1 || cs[0].Place != model.PlaceKeychainPresumed {
		t.Errorf("credentials %v, want one keychain-presumed", cs)
	}
	res = runBytes(t, vscode.KindCopilotConfig, "user", `{"banner": "never"}`)
	if len(collecttest.Kinds[*model.Credential](res.Records)) != 0 {
		t.Error("a credential for a config with no login")
	}
}

func TestCopilotConfigWrongKinds(t *testing.T) {
	res := runBytes(t, vscode.KindCopilotConfig, "user", `{"trusted_folders": "/x", "logged_in_users": {"a": 1}}`)
	for _, p := range []string{"/trusted_folders", "/logged_in_users"} {
		if !hasNote(res, collect.ReasonShape, p) {
			t.Errorf("no shape note at %s", p)
		}
	}
}

func TestJSONCIsRead(t *testing.T) {
	res := runBytes(t, vscode.KindMCP, "user", "// c\n{\"servers\": {\"a\": {\"command\": \"npx\",},},}")
	if len(servers(res)) != 1 {
		t.Error("JSONC not read")
	}
}

func TestRefusedFileIsListed(t *testing.T) {
	res := runBytes(t, vscode.KindSettings, "user", `{"a": `)
	src := collecttest.Kinds[*model.Source](res.Records)
	if len(src) != 1 || src[0].Parse != model.ParseRefused || len(res.Notes) == 0 {
		t.Errorf("source %v notes %v", src, res.Notes)
	}
}

func TestSecretUsedAsAnAutoApprovePattern(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-" + strings.Repeat("e", 12)
	res := runBytes(t, vscode.KindSettings, "user",
		`{"chat.tools.terminal.autoApprove":{"ls":true,"curl `+ph+`":true}}`)
	if got := modes(res)["user.terminal_auto_approve"]; got != "ls" {
		t.Errorf("patterns %q", got)
	}
	cs := collecttest.Kinds[*model.Credential](res.Records)
	if len(cs) != 1 || cs[0].Place != model.PlaceConfigLiteral || cs[0].Fingerprint != strings.Repeat("e", 12) {
		t.Fatalf("%+v", cs)
	}
	if cs[0].KeyName.Raw() != "key in chat.tools.terminal.autoApprove" {
		t.Errorf("key name %q", cs[0].KeyName.Raw())
	}
}
