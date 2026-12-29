package gemini_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/gemini"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	nested = "../../../testdata/fixtures/gemini/0.x"
	flat   = "../../../testdata/fixtures/gemini/0.x-flat"
	shop   = "~fixture/src/shop"
)

func fixture(t *testing.T, dir, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, dir, nil)
	return collectOne(t, collecttest.Of(t, dir, ins, name))
}

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	res := collect.Run(gemini.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func userInput(t *testing.T, body string) collect.Input {
	t.Helper()
	return collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.gemini/settings.json",
		Kind: gemini.KindSettings, Scope: "user", User: "fixture"}, []byte(body))
}

func user(t *testing.T, body string) collect.Result { return collectOne(t, userInput(t, body)) }

func project(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/src/shop/.gemini/settings.json",
		Kind: gemini.KindSettings, Scope: "project", User: "fixture", Project: "/Users/fixture/src/shop"}, []byte(body)))
}

func agent(t *testing.T, res collect.Result) *model.Agent {
	t.Helper()
	as := collecttest.Kinds[*model.Agent](res.Records)
	if len(as) != 1 {
		t.Fatalf("%d agents", len(as))
	}
	return as[0]
}

func contexts(res collect.Result) map[string]*model.Context {
	out := map[string]*model.Context{}
	for _, c := range collecttest.Kinds[*model.Context](res.Records) {
		out[c.Project.Raw()] = c
	}
	return out
}

// modes keys a context's settings by its project instead of its ID.
func modes(t *testing.T, res collect.Result) map[string]string {
	t.Helper()
	by := map[model.ID]string{}
	for p, c := range contexts(res) {
		by[c.ID] = p
	}
	out := map[string]string{}
	for k, v := range agent(t, res).Modes {
		if i := strings.LastIndexByte(k, '@'); i >= 0 {
			k = k[:i] + "@" + by[model.ID(k[i+1:])]
		}
		out[k] = v.Raw()
	}
	return out
}

func servers(res collect.Result) map[string]*model.McpServer {
	out := map[string]*model.McpServer{}
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		out[s.Name.Raw()] = s
	}
	return out
}

func activeNames(res collect.Result, project string) []string {
	var out []string
	c := contexts(res)[project]
	if c == nil {
		return nil
	}
	for name, s := range servers(res) {
		if slices.Contains(c.ActiveServers, s.ID) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func creds(res collect.Result) map[string]*model.Credential {
	out := map[string]*model.Credential{}
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		out[c.Evidence[0].Pointer.Raw()] = c
	}
	return out
}

func notes(res collect.Result, reason string) []model.Note {
	var out []model.Note
	for _, n := range res.Notes {
		if n.Reason == reason {
			out = append(out, n)
		}
	}
	return out
}

func noteAt(res collect.Result, reason, ptr string) bool {
	return slices.ContainsFunc(notes(res, reason), func(n model.Note) bool { return n.Pointer.Raw() == ptr })
}

func says(res collect.Result, text string) bool {
	return slices.ContainsFunc(res.Notes, func(n model.Note) bool { return strings.Contains(n.Message.Raw(), text) })
}

func rules(res collect.Result) []string {
	var out []string
	for _, p := range collecttest.Kinds[*model.Permission](res.Records) {
		out = append(out, string(p.Decision)+" "+p.Rule.Raw()+" ["+p.ToolPattern.Raw()+"]")
	}
	slices.Sort(out)
	return out
}

func TestClaims(t *testing.T) {
	for kind, want := range map[string]bool{gemini.KindSettings: true, gemini.KindCredentials: true,
		"gemini/instructions": false, "codex/config": false, "": false} {
		if got := (gemini.Collector{}).Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("%s claimed %v", kind, got)
		}
	}
}

func TestUserServers(t *testing.T) {
	res := fixture(t, nested, "user-settings.json")
	got := servers(res)
	if len(got) != 6 {
		t.Fatalf("%d servers, want 6", len(got))
	}
	if a := agent(t, res); a.Tool != "gemini" || a.AgentKind != model.CodingAgent {
		t.Errorf("agent %s %s", a.Tool, a.AgentKind)
	}
	if got["docs"].Pin != model.PinExact || got["docs"].Trust {
		t.Errorf("docs pin %s trust %v", got["docs"].Pin, got["docs"].Trust)
	}
	if !got["build"].Trust {
		t.Error("build is trusted")
	}
	if !got["remote-sse"].Trust {
		t.Error("trust written as a string counts as trusted")
	}
	if !noteAt(res, collect.ReasonShape, "/mcpServers/remote-sse/trust") {
		t.Error("the string trust is not noted")
	}
	if d := got["docs"]; len(d.ToolsAllow) != 2 || len(d.ToolsDeny) != 1 {
		t.Errorf("docs allow %d deny %d", len(d.ToolsAllow), len(d.ToolsDeny))
	}
	if got["old-server"].Trust || len(got["old-server"].ToolsAllow) != 0 {
		t.Error("old-server has no switches")
	}
}

func TestRemoteServers(t *testing.T) {
	got := servers(fixture(t, nested, "user-settings.json"))
	h := got["remote-http"]
	if !h.Transport.Remote() || h.RemoteHost.Raw() != "mcp.example.com" || h.Scheme != "https" || h.Auth != model.AuthHeader {
		t.Errorf("httpUrl server: %s %s %s %s", h.Transport, h.RemoteHost.Raw(), h.Scheme, h.Auth)
	}
	s := got["remote-sse"]
	if !s.Transport.Remote() || s.RemoteHost.Raw() != "192.0.2.10" || s.Scheme != "http" || s.Auth != model.AuthNone {
		t.Errorf("url server: %s %s %s %s", s.Transport, s.RemoteHost.Raw(), s.Scheme, s.Auth)
	}
	if got["no-transport"].Transport != model.TransportUnknown {
		t.Errorf("a server with nothing to run is %s", got["no-transport"].Transport)
	}
}

func TestActiveServersFollowTheFilters(t *testing.T) {
	res := fixture(t, nested, "user-settings.json")
	want := []string{"build", "docs", "no-transport", "remote-http", "remote-sse"}
	if got := activeNames(res, ""); !slices.Equal(got, want) {
		t.Errorf("active %v, want %v", got, want)
	}
	if modes(t, res)["user.mcp_state"] != "known" {
		t.Errorf("modes %v", modes(t, res))
	}
}

func TestFlatLayout(t *testing.T) {
	res := fixture(t, flat, "user-settings.json")
	if got := activeNames(res, ""); !slices.Equal(got, []string{"alpha"}) {
		t.Errorf("active %v: gamma is not allowed and beta is excluded", got)
	}
	if !servers(res)["beta"].Trust {
		t.Error("an excluded server is still read, with its trust")
	}
	want := []string{"allow run_shell_command(git log) [run_shell_command]", "allow run_shell_command(npm test) [run_shell_command]",
		"deny run_shell_command(rm -rf) [run_shell_command]"}
	if got := rules(res); !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
	if c := creds(res)["/mcpServers/alpha/env/ALPHA_API_KEY"]; c == nil || c.Place != model.PlaceEnvReference {
		t.Errorf("alpha key %+v", c)
	}
	if !says(res, "coreTools") {
		t.Error("coreTools is not noted as unapplied")
	}
}

func TestToolRules(t *testing.T) {
	res := fixture(t, nested, "user-settings.json")
	want := []string{
		"allow read_file [read_file]",
		"allow run_shell_command(git status) [run_shell_command]",
		"deny run_shell_command(rm) [run_shell_command]",
		"deny web_fetch [web_fetch]",
	}
	if got := rules(res); !slices.Equal(got, want) {
		t.Errorf("rules %v, want %v", got, want)
	}
	if !says(res, "tools.core") {
		t.Error("tools.core is not noted as unapplied")
	}
}

func TestApprovalMode(t *testing.T) {
	user := modes(t, fixture(t, nested, "user-settings.json"))
	if user["user.permission_mode"] != "auto_edit" {
		t.Errorf("user modes %v", user)
	}
	res := fixture(t, nested, "project-settings.json")
	if got := modes(t, res)["project.permission_mode@"+shop]; got != "yolo" {
		t.Errorf("project modes %v", modes(t, res))
	}
	if !noteAt(res, collect.ReasonUnknownValue, "/general/defaultApprovalMode") {
		t.Error("yolo in a file is not a value the documentation lists, and is noted")
	}
}

func TestApprovalModeReadings(t *testing.T) {
	for _, tc := range []struct{ body, want, note string }{
		{`{"general":{"defaultApprovalMode":"default"}}`, "default", ""},
		{`{"general":{"defaultApprovalMode":"plan"}}`, "plan", ""},
		{`{"general":{"defaultApprovalMode":"auto_edit"}}`, "auto_edit", ""},
		{`{"approvalMode":"auto_edit"}`, "auto_edit", ""},
		{`{"approvalMode":"default","general":{"defaultApprovalMode":"auto_edit"}}`, "auto_edit", ""},
		{`{"general":{"defaultApprovalMode":"default"},"general":{"defaultApprovalMode":"yolo"}}`, "yolo", "/general/defaultApprovalMode"},
		{`{"approvalMode":"yolo","approvalMode":"default"}`, "yolo", "/approvalMode"},
		{`{"general":{"defaultApprovalMode":"always"}}`, "yolo", "/general/defaultApprovalMode"},
		{`{"general":{"defaultApprovalMode":7}}`, "yolo", "/general/defaultApprovalMode"},
		{`{"general":{"defaultApprovalMode":["default"]}}`, "yolo", "/general/defaultApprovalMode"},
		{`{"general":{"defaultApprovalMode":null}}`, "", ""},
		{`{"general":{}}`, "", ""},
		{`{}`, "", ""},
	} {
		res := user(t, tc.body)
		if got := modes(t, res)["user.permission_mode"]; got != tc.want {
			t.Errorf("%s: mode %q, want %q", tc.body, got, tc.want)
		}
		if tc.note != "" && !noteAt(res, collect.ReasonUnknownValue, tc.note) && !noteAt(res, collect.ReasonShape, tc.note) {
			t.Errorf("%s: no note at %s: %+v", tc.body, tc.note, res.Notes)
		}
	}
}

func TestUnreadableAllowedToolsAllowEverything(t *testing.T) {
	for _, body := range []string{
		`{"tools":{"allowed":"run_shell_command"}}`,
		`{"tools":{"allowed":["read_file", 3]}}`,
		`{"allowedTools":{"a":1}}`,
	} {
		res := user(t, body)
		if !slices.Contains(rules(res), "allow * [*]") {
			t.Errorf("%s: rules %v", body, rules(res))
		}
		if len(notes(res, collect.ReasonShape)) == 0 {
			t.Errorf("%s: no shape note", body)
		}
	}
}

func TestUnreadableExcludedToolsAreNoted(t *testing.T) {
	res := user(t, `{"tools":{"exclude":[4,"web_fetch"]},"excludeTools":"x"}`)
	if got := rules(res); !slices.Equal(got, []string{"deny web_fetch [web_fetch]"}) {
		t.Errorf("rules %v", got)
	}
	if !noteAt(res, collect.ReasonShape, "/tools/exclude/0") || !noteAt(res, collect.ReasonShape, "/excludeTools") {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestRuleTextIsNotTrusted(t *testing.T) {
	long := strings.Repeat("a", 5000)
	res := user(t, `{"tools":{"allowed":["`+long+`","run_shell_command(\u202e evil)"]}}`)
	if n := len(rules(res)); n != 2 {
		t.Errorf("%d rules", n)
	}
}

func TestServerSwitchesOfUnreadableKind(t *testing.T) {
	res := user(t, `{"mcpServers":{
	  "a":{"command":"x","includeTools":"one","excludeTools":"two"},
	  "b":{"command":"x","includeTools":["ok",5]},
	  "c":{"command":"x","trust":null},
	  "d":{"command":"x","trust":false},
	  "e":{"command":"x","trust":1}
	}}`)
	got := servers(res)
	if len(got["a"].ToolsAllow) != 0 || len(got["a"].ToolsDeny) != 0 {
		t.Error("an unreadable list narrows nothing")
	}
	if len(got["b"].ToolsAllow) != 0 {
		t.Error("a list with an unreadable item narrows nothing")
	}
	if got["c"].Trust || got["d"].Trust {
		t.Error("null and false are not trust")
	}
	if !got["e"].Trust {
		t.Error("a number cannot say no")
	}
	for _, p := range []string{"/mcpServers/a/includeTools", "/mcpServers/a/excludeTools", "/mcpServers/b/includeTools/1", "/mcpServers/e/trust"} {
		if !noteAt(res, collect.ReasonShape, p) {
			t.Errorf("no shape note at %s", p)
		}
	}
}

func TestFiltersOfUnreadableKindLeaveServersActive(t *testing.T) {
	for _, body := range []string{
		`{"mcp":{"allowed":"a"},"mcpServers":{"a":{"command":"x"},"b":{"command":"y"}}}`,
		`{"mcp":{"excluded":[1]},"mcpServers":{"a":{"command":"x"},"b":{"command":"y"}}}`,
		`{"mcp":"all","mcpServers":{"a":{"command":"x"},"b":{"command":"y"}}}`,
		`{"allowMCPServers":{"a":1},"mcpServers":{"a":{"command":"x"},"b":{"command":"y"}}}`,
	} {
		res := user(t, body)
		if got := activeNames(res, ""); !slices.Equal(got, []string{"a", "b"}) {
			t.Errorf("%s: active %v", body, got)
		}
		if _, ok := modes(t, res)["user.mcp_state"]; ok {
			t.Errorf("%s: the state is not known", body)
		}
		if len(notes(res, collect.ReasonShape)) == 0 {
			t.Errorf("%s: no shape note", body)
		}
	}
}

func TestEmptyAllowListFiltersNothing(t *testing.T) {
	res := user(t, `{"mcp":{"allowed":[]},"mcpServers":{"a":{"command":"x"}}}`)
	if got := activeNames(res, ""); !slices.Equal(got, []string{"a"}) {
		t.Errorf("active %v", got)
	}
}

func TestExcludeWinsOverAllow(t *testing.T) {
	res := user(t, `{"mcp":{"allowed":["a","b"],"excluded":["b"]},"mcpServers":{"a":{"command":"x"},"b":{"command":"y"}}}`)
	if got := activeNames(res, ""); !slices.Equal(got, []string{"a"}) {
		t.Errorf("active %v", got)
	}
}

func TestProjectFile(t *testing.T) {
	res := fixture(t, nested, "project-settings.json")
	c := contexts(res)[shop]
	if c == nil || len(contexts(res)) != 1 {
		t.Fatalf("contexts %v", contexts(res))
	}
	if got := activeNames(res, shop); !slices.Equal(got, []string{"local-db", "shared"}) {
		t.Errorf("active %v", got)
	}
	got := servers(res)
	if !got["local-db"].Trust || got["shared"].Auth != model.AuthOAuth {
		t.Errorf("local-db trust %v, shared auth %s", got["local-db"].Trust, got["shared"].Auth)
	}
	if want := []string{"allow run_shell_command [run_shell_command]"}; !slices.Equal(rules(res), want) {
		t.Errorf("rules %v", rules(res))
	}
	if !says(res, "folder") {
		t.Error("the note about trusted folders is missing")
	}
}

func TestCredentials(t *testing.T) {
	got := creds(fixture(t, nested, "user-settings.json"))
	for ptr, place := range map[string]model.Place{
		"/mcpServers/docs/env/DOCS_TOKEN":               model.PlaceEnvLiteral,
		"/mcpServers/remote-http/headers/Authorization": model.PlaceHeaderLiteral,
	} {
		c := got[ptr]
		if c == nil {
			t.Errorf("no credential at %s", ptr)
		} else if c.Place != place {
			t.Errorf("%s is %s, want %s", ptr, c.Place, place)
		}
	}
	if _, ok := got["/mcpServers/docs/env/REGION"]; ok {
		t.Error("a plain setting is not a credential")
	}
}

func TestSecretAsMapKey(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-0123456789ab"
	res := user(t, `{"mcpServers":{"`+ph+`":{"command":"x"}},"other":{"`+ph+`":1}}`)
	n := 0
	for _, c := range creds(res) {
		if c.Place == model.PlaceConfigLiteral {
			n++
		}
	}
	if n < 2 {
		t.Errorf("%d literal credentials for two secret keys", n)
	}
}

func TestSecretInUnknownPlace(t *testing.T) {
	res := user(t, `{"tools":{"anything":"MUSTER-REDACTED-l16-0123456789ab"}}`)
	if c := creds(res)["/tools/anything"]; c == nil || c.Place != model.PlaceConfigLiteral {
		t.Errorf("credential %+v", c)
	}
}

func TestCredentialFile(t *testing.T) {
	ins := collecttest.Fixture(t, nested, nil)
	var in collect.Input
	for _, i := range ins {
		if i.File.Kind == gemini.KindCredentials && strings.HasSuffix(i.File.Path.Raw(), "oauth_creds.json") {
			in = i
		}
	}
	res := collectOne(t, in)
	cs := collecttest.Kinds[*model.Credential](res.Records)
	if len(cs) != 1 || cs[0].Place != model.PlaceFile || cs[0].FileMode != "0600" {
		t.Fatalf("credentials %+v", cs)
	}
	if cs[0].KeyName.Raw() != "access_token,refresh_token,expiry_date" {
		t.Errorf("keys %q", cs[0].KeyName.Raw())
	}
	srcs := collecttest.Kinds[*model.Source](res.Records)
	if len(srcs) != 1 || srcs[0].Parse != model.ParseNotParsed {
		t.Errorf("sources %+v", srcs)
	}
}

func TestUnknownKeysAreNamedNotCopied(t *testing.T) {
	res := fixture(t, nested, "user-settings.json")
	var keys []string
	for _, n := range notes(res, collect.ReasonUnknownKeys) {
		for _, k := range n.Keys {
			keys = append(keys, k.Raw())
		}
	}
	if !slices.Equal(keys, []string{"futureSection"}) {
		t.Errorf("unknown keys %v", keys)
	}
}

func TestShapesOfTheWholeFile(t *testing.T) {
	for _, tc := range []struct{ body, ptr string }{
		{`{"general":"x"}`, "/general"},
		{`{"tools":[1]}`, "/tools"},
		{`{"mcp":3}`, "/mcp"},
		{`{"mcpServers":[]}`, "/mcpServers"},
		{`{"mcpServers":{"a":"x"}}`, "/mcpServers"},
		{`[1]`, ""},
	} {
		if res := user(t, tc.body); !noteAt(res, collect.ReasonShape, tc.ptr) {
			t.Errorf("%s: no shape note at %q: %+v", tc.body, tc.ptr, res.Notes)
		}
	}
}

func TestLimitsAreSaid(t *testing.T) {
	res := fixture(t, nested, "user-settings.json")
	if !says(res, "extensions") {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	res := user(t, `{"general": `)
	if len(notes(res, "syntax")) == 0 && len(res.Notes) == 0 {
		t.Error("no note")
	}
	srcs := collecttest.Kinds[*model.Source](res.Records)
	if len(srcs) != 1 || srcs[0].Parse != model.ParseRefused {
		t.Errorf("sources %+v", srcs)
	}
	agent(t, res)
}

func TestManyServersAreCounted(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	for i := 0; i < 2100; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"s` + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + strconv.Itoa(i) + `":{"command":"c"}`)
	}
	b.WriteString(`}}`)
	res := user(t, b.String())
	if len(notes(res, collect.ReasonServers)) != 1 {
		t.Errorf("notes %+v", notes(res, collect.ReasonServers))
	}
}

func TestProjectIsTheFolderAboveTheSettingsDirectory(t *testing.T) {
	res := collectOne(t, collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/src/shop/.gemini/settings.json",
		Kind: gemini.KindSettings, Scope: "project", User: "fixture"}, []byte(`{"general":{"defaultApprovalMode":"plan"}}`)))
	if _, ok := contexts(res)[shop]; !ok || len(contexts(res)) != 1 {
		t.Errorf("contexts %v", contexts(res))
	}
}

func TestAServerNamedTwiceTakesTheLooserSwitches(t *testing.T) {
	res := user(t, `{"mcpServers":{"a":{"command":"x","trust":false,"includeTools":["p"],"excludeTools":["q","r"]},
	  "a":{"command":"x","trust":true,"includeTools":["s"],"excludeTools":["q"]}}}`)
	n := 0
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		n++
		if !s.Trust || len(s.ToolsAllow) != 2 || len(s.ToolsDeny) != 1 || s.ToolsDeny[0].Raw() != "q" {
			t.Errorf("trust %v allow %v deny %v", s.Trust, s.ToolsAllow, s.ToolsDeny)
		}
	}
	if n == 0 {
		t.Error("no server")
	}
	res = user(t, `{"mcpServers":{"a":{"command":"x","trust":true},"a":{"command":"x","trust":false}}}`)
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		if !s.Trust {
			t.Error("a later reading that says false does not undo trust")
		}
	}
	res = user(t, `{"mcpServers":{"a":{"command":"x","includeTools":["p"]},"a":{"command":"x"}}}`)
	for _, s := range collecttest.Kinds[*model.McpServer](res.Records) {
		if len(s.ToolsAllow) != 0 {
			t.Errorf("a reading with no include list narrows nothing: %v", s.ToolsAllow)
		}
	}
}

func TestManyRulesAreCountedAndAllowEverything(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"tools":{"allowed":[`)
	for i := 0; i < 1100; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"run_shell_command(c` + strconv.Itoa(i) + `)"`)
	}
	b.WriteString(`]}}`)
	res := user(t, b.String())
	if n := len(rules(res)); n != 1001 {
		t.Errorf("%d rules", n)
	}
	if !slices.Contains(rules(res), "allow * [*]") || !says(res, "100 tool rules past the limit") {
		t.Errorf("rules cut without saying so: %+v", res.Notes)
	}
}

func TestHugeListsAreNotQuadratic(t *testing.T) {
	var list strings.Builder
	for i := 0; i < 40000; i++ {
		if i > 0 {
			list.WriteByte(',')
		}
		list.WriteString(`"t` + strconv.Itoa(i) + `"`)
	}
	body := `{"mcpServers":{"a":{"command":"x","includeTools":[` + list.String() + `],"excludeTools":[` + list.String() + `]},
	  "a":{"command":"x","includeTools":[` + list.String() + `],"excludeTools":[` + list.String() + `]}}}`
	start := time.Now()
	res := user(t, body)
	if len(servers(res)) != 1 {
		t.Errorf("%d servers", len(servers(res)))
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestManyServersAreReadInLinearTime(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"mcpServers":{`)
	for i := 0; i < 90000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"s` + strconv.Itoa(i) + `":{"command":"c","trust":true}`)
	}
	b.WriteString(`}}`)
	start := time.Now()
	user(t, b.String())
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %s", d)
	}
}
