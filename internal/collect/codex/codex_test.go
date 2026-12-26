package codex_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/codex"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixture = "../../../testdata/fixtures/codex/0.x"
	shop    = "~fixture/src/shop"
	scratch = "~fixture/src/scratch"
)

func run(t *testing.T, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, fixture, nil)
	return collectOne(t, collecttest.Of(t, fixture, ins, name))
}

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	res := collect.Run(codex.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func userInput(t *testing.T, body string) collect.Input {
	t.Helper()
	return collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.codex/config.toml",
		Kind: codex.KindConfig, Scope: "user", User: "fixture"}, []byte(body))
}

func projectInput(t *testing.T, project, body string) collect.Input {
	t.Helper()
	return collecttest.Input(t, collecttest.Spec{Path: project + "/.codex/config.toml",
		Kind: codex.KindConfig, Scope: "project", User: "fixture", Project: project}, []byte(body))
}

func user(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, userInput(t, body))
}

// both collects the project file with the user file beside it.
func both(t *testing.T, userBody, project, projectBody string) collect.Result {
	t.Helper()
	ins := []collect.Input{userInput(t, userBody), projectInput(t, project, projectBody)}
	collecttest.Relate(ins)
	return collectOne(t, ins[1])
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

func wantModes(t *testing.T, res collect.Result, want map[string]string) {
	t.Helper()
	got := modes(t, res)
	for k, v := range want {
		if got[k] != v {
			t.Errorf("mode %s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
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

func shapeAt(res collect.Result, ptr string) bool {
	return slices.ContainsFunc(notes(res, collect.ReasonShape), func(n model.Note) bool { return n.Pointer.Raw() == ptr })
}

func says(res collect.Result, text string) bool {
	return slices.ContainsFunc(res.Notes, func(n model.Note) bool { return strings.Contains(n.Message.Raw(), text) })
}

func TestClaims(t *testing.T) {
	for kind, want := range map[string]bool{codex.KindConfig: true, codex.KindCredentials: true, "cursor/mcp": false, "codex/instructions": false} {
		if got := (codex.Collector{}).Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("%s claimed %v", kind, got)
		}
	}
}

func TestUserServers(t *testing.T) {
	res := run(t, "user-config.toml")
	got := servers(res)
	if len(got) != 6 {
		t.Fatalf("%d servers, want 6", len(got))
	}
	if a := agent(t, res); a.Tool != "codex" || a.AgentKind != model.CodingAgent {
		t.Errorf("agent %s %s", a.Tool, a.AgentKind)
	}
	if got["docs"].Pin != model.PinExact {
		t.Errorf("docs pin %s", got["docs"].Pin)
	}
	want := []string{"calendar", "docs", "team", "tickets", "wiki"}
	if a := activeNames(res, ""); !slices.Equal(a, want) {
		t.Errorf("active %v, want %v", a, want)
	}
	tk := got["tickets"]
	if !tk.Trust || len(tk.ToolsAllow) != 2 || len(tk.ToolsDeny) != 1 {
		t.Errorf("tickets trust %v allow %d deny %d", tk.Trust, len(tk.ToolsAllow), len(tk.ToolsDeny))
	}
	if got["docs"].Trust {
		t.Error("docs is not auto-approved")
	}
	wantModes(t, res, map[string]string{"user.mcp_state": "known"})
}

func TestRemoteAndProviderCredentials(t *testing.T) {
	got := creds(run(t, "user-config.toml"))
	for ptr, place := range map[string]model.Place{
		"/mcp_servers/docs/env/DOCS_TOKEN":          model.PlaceEnvLiteral,
		"/mcp_servers/wiki/http_headers/X-Api-Key":  model.PlaceHeaderLiteral,
		"/mcp_servers/team/env_http_headers/X-Team": model.PlaceHeaderReference,
		"/mcp_servers/tickets/bearer_token_env_var": model.PlaceHeaderReference,
		"/model_providers/corp/http_headers/X-Org":  model.PlaceHeaderLiteral,
		"/model_providers/corp/env_key":             model.PlaceEnvReference,
	} {
		c := got[ptr]
		if c == nil {
			t.Errorf("no credential at %s", ptr)
		} else if c.Place != place {
			t.Errorf("%s is %s, want %s", ptr, c.Place, place)
		}
	}
}

func TestOtherProviderSecrets(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-" + strings.Repeat("e", 12)
	res := user(t, "[model_providers.p]\nexperimental_bearer_token = \""+ph+"\"\n[model_providers.p.env_http_headers]\nX-Key = \"KEY_VAR\"\n[model_providers.p.auth]\ncommand = \"/bin/get-token\"\n")
	got := creds(res)
	for ptr, place := range map[string]model.Place{
		"/model_providers/p/experimental_bearer_token": model.PlaceConfigLiteral,
		"/model_providers/p/env_http_headers/X-Key":    model.PlaceHeaderReference,
		"/model_providers/p/auth/command":              model.PlaceHelperCommand,
	} {
		if c := got[ptr]; c == nil || c.Place != place {
			t.Errorf("%s: %+v", ptr, c)
		}
	}
}

func TestDefaultProfileIsTheUserContextAndComesFirst(t *testing.T) {
	res := run(t, "user-config.toml")
	ctx := contexts(res)
	wantModes(t, res, map[string]string{
		"user.approval_policy": "never",
		"user.sandbox_mode":    "danger-full-access",
		"user.network_access":  "false",
		"user.web_search":      "true",

		"user.approval_policy@profile:careful": "untrusted",
		"user.sandbox_mode@profile:careful":    "read-only",
		"user.approval_policy@profile:fast":    "never",
		"user.sandbox_mode@profile:fast":       "danger-full-access",
	})
	for p, want := range map[string]model.Sandbox{"": model.SandboxNone, "profile:fast": model.SandboxNone,
		"profile:careful": model.SandboxReadOnly} {
		if ctx[p] == nil || ctx[p].Sandbox != want {
			t.Fatalf("context %q: %+v, want sandbox %s", p, ctx[p], want)
		}
	}
	order := agent(t, res).Contexts
	if order[0] != ctx[""].ID || order[1] != ctx["profile:fast"].ID {
		t.Errorf("the default profile is not shown first: %v", order)
	}
}

func TestProfileDoesNotInheritTheDefaultProfile(t *testing.T) {
	res := user(t, "profile = \"loose\"\n[profiles.loose]\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n[profiles.plain]\nmodel = \"m\"\n")
	wantModes(t, res, map[string]string{
		"user.approval_policy@profile:plain": "on-request",
		"user.sandbox_mode@profile:plain":    "workspace-write",
		"user.network_access@profile:plain":  "false",
		"user.web_search@profile:plain":      "false",
	})
}

func TestSandboxMapping(t *testing.T) {
	for body, want := range map[string]model.Sandbox{
		"sandbox_mode = \"read-only\"":       model.SandboxReadOnly,
		"sandbox_mode = \"workspace-write\"": model.SandboxWorkspaceWriteNoNetwork,
		"sandbox_mode = \"workspace-write\"\n[sandbox_workspace_write]\nnetwork_access = true": model.SandboxWorkspaceWrite,
		"sandbox_mode = \"danger-full-access\"":                                                model.SandboxNone,
		"sandbox_mode = \"something-new\"":                                                     model.SandboxUnknown,
		"model = \"m\"":                                                                        model.SandboxWorkspaceWriteNoNetwork,
	} {
		if got := contexts(user(t, body))[""].Sandbox; got != want {
			t.Errorf("%q: %s, want %s", body, got, want)
		}
	}
}

func TestListedProjectsAreContextsWithTheirTrust(t *testing.T) {
	res := run(t, "user-config.toml")
	wantModes(t, res, map[string]string{
		"user.trust_level@" + shop:    "trusted",
		"user.trust_level@" + scratch: "untrusted",
	})
	ctx := contexts(res)
	// The trusted project's own file turns the network on; its sandbox is inherited.
	if ctx[shop].Sandbox != model.SandboxNone || ctx[scratch].Sandbox != model.SandboxNone {
		t.Errorf("sandbox %s %s", ctx[shop].Sandbox, ctx[scratch].Sandbox)
	}
}

func TestHooksAndNotify(t *testing.T) {
	res := run(t, "user-config.toml")
	got := map[string]string{}
	for _, h := range collecttest.Kinds[*model.Hook](res.Records) {
		got[h.Event.Raw()] = string(h.Handler) + " " + h.Matcher.Raw() + " " + h.Command.Raw()
	}
	want := map[string]string{
		"PostToolUse": "command shell /Users/fixture/bin/log-tool.sh",
		"notify":      "command  /Users/fixture/bin/notify.sh --quiet",
	}
	if len(got) != len(want) || got["PostToolUse"] != want["PostToolUse"] || got["notify"] != want["notify"] {
		t.Errorf("hooks %v", got)
	}
}

func TestHandlerBesideAMalformedWrapperIsStillRead(t *testing.T) {
	res := user(t, "[[hooks.Stop]]\ncommand = \"a.sh\"\nhooks = \"nope\"\n")
	if len(collecttest.Kinds[*model.Hook](res.Records)) != 1 || !shapeAt(res, "/hooks/Stop/0/hooks") {
		t.Errorf("records %d notes %v", len(res.Records), res.Notes)
	}
}

func TestUnknownKeys(t *testing.T) {
	var keys []string
	for _, n := range notes(run(t, "user-config.toml"), collect.ReasonUnknownKeys) {
		for _, k := range n.Keys {
			keys = append(keys, k.Raw())
		}
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"experimental_resume", "future_knob"}) {
		t.Errorf("unknown keys %v", keys)
	}
}

func TestCredentialFile(t *testing.T) {
	res := run(t, "auth.json")
	cs := collecttest.Kinds[*model.Credential](res.Records)
	if len(cs) != 1 || cs[0].Place != model.PlaceFile || cs[0].FileMode != "0644" ||
		cs[0].KeyName.Raw() != "OPENAI_API_KEY,tokens,last_refresh" {
		t.Fatalf("%+v", cs)
	}
}

func TestTrustedProjectFile(t *testing.T) {
	res := run(t, "project-config.toml")
	wantModes(t, res, map[string]string{
		"project.approval_policy@" + shop: "never",
		"project.network_access@" + shop:  "true",
	})
	if a := activeNames(res, shop); !slices.Equal(a, []string{"shopdb"}) {
		t.Errorf("active %v", a)
	}
}

func TestTrustedProjectSandboxUsesTheUserSettings(t *testing.T) {
	trusted := "[projects.\"/Users/fixture/shop\"]\ntrust_level = \"trusted\"\n"
	res := both(t, "sandbox_mode = \"workspace-write\"\n"+trusted, "/Users/fixture/shop",
		"[sandbox_workspace_write]\nnetwork_access = true\n")
	if got := contexts(res)["~fixture/shop"].Sandbox; got != model.SandboxWorkspaceWrite {
		t.Errorf("sandbox %s", got)
	}
}

func TestIgnoredProjectFiles(t *testing.T) {
	for name, why := range map[string]string{"untrusted-project-config.toml": "untrusted", "unknown-project-config.toml": "not list"} {
		res := run(t, name)
		if len(servers(res)) != 0 || len(contexts(res)) != 0 || len(agent(t, res).Modes) != 0 {
			t.Errorf("%s was applied: %v %v", name, servers(res), agent(t, res).Modes)
		}
		if !says(res, why) || !says(res, "1 server") {
			t.Errorf("%s: no note about what was left out: %v", name, res.Notes)
		}
	}
}

func TestIgnoredProjectFileStillReportsItsSecrets(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-" + strings.Repeat("e", 12)
	res := both(t, "model = \"m\"\n", "/Users/fixture/shop", "[mcp_servers.a.env]\nA_TOKEN = \""+ph+"\"\n")
	if creds(res)["/mcp_servers/a/env/A_TOKEN"] == nil {
		t.Error("the secret on disk was lost")
	}
}

func TestProjectFileAppliesWhenTrustCannotBeRead(t *testing.T) {
	body := "approval_policy = \"never\"\n"
	alone := collectOne(t, projectInput(t, "/Users/fixture/shop", body))
	cases := map[string]collect.Result{
		"no user file":       alone,
		"broken user file":   both(t, "= nonsense", "/Users/fixture/shop", body),
		"projects not a map": both(t, "projects = 3\n", "/Users/fixture/shop", body),
		"entry not a map":    both(t, "[projects]\n\"/Users/fixture/shop\" = 3\n", "/Users/fixture/shop", body),
		"odd trust level":    both(t, "[projects.\"/Users/fixture/shop\"]\ntrust_level = \"maybe\"\n", "/Users/fixture/shop", body),
		"trusted parent":     both(t, "[projects.\"/Users/fixture\"]\ntrust_level = \"trusted\"\n", "/Users/fixture/shop", body),
	}
	for name, res := range cases {
		if got := modes(t, res)["project.approval_policy@~fixture/shop"]; got != "never" {
			t.Errorf("%s: not applied: %v", name, res.Notes)
		}
	}
}

func TestNearestTrustEntryWins(t *testing.T) {
	res := both(t, "[projects.\"/Users/fixture\"]\ntrust_level = \"trusted\"\n[projects.\"/Users/fixture/shop\"]\ntrust_level = \"untrusted\"\n",
		"/Users/fixture/shop", "approval_policy = \"never\"\n")
	if len(modes(t, res)) != 0 {
		t.Errorf("applied: %v", modes(t, res))
	}
}

func TestWrongKindsTakeTheRiskierReading(t *testing.T) {
	res := user(t, "sandbox_mode = 5\nweb_search = 3\nnotify = \"/bin/n.sh\"\n[approval_policy.granular]\nrules = true\n")
	wantModes(t, res, map[string]string{"user.sandbox_mode": "unknown", "user.approval_policy": "unknown", "user.web_search": "true"})
	for _, ptr := range []string{"/sandbox_mode", "/approval_policy", "/web_search", "/notify"} {
		if !shapeAt(res, ptr) {
			t.Errorf("no shape note at %s", ptr)
		}
	}
	if got := contexts(res)[""].Sandbox; got != model.SandboxUnknown {
		t.Errorf("sandbox %s", got)
	}
	if len(collecttest.Kinds[*model.Hook](res.Records)) != 1 {
		t.Error("a notify command written as a string was not read")
	}
	net := user(t, "[sandbox_workspace_write]\nnetwork_access = \"yes\"\n")
	wantModes(t, net, map[string]string{"user.network_access": "true"})
	if !shapeAt(net, "/sandbox_workspace_write/network_access") {
		t.Error("no shape note for network_access")
	}
}

func TestUnreadableServerSwitches(t *testing.T) {
	res := user(t, "[mcp_servers.a]\ncommand = \"x\"\nenabled = \"no\"\nenabled_tools = \"all\"\ndefault_tools_approval_mode = 1\n")
	if a := activeNames(res, ""); !slices.Equal(a, []string{"a"}) {
		t.Errorf("active %v", a)
	}
	if !servers(res)["a"].Trust {
		t.Error("an unreadable approval mode was read as asking")
	}
	for _, k := range []string{"enabled", "enabled_tools", "default_tools_approval_mode"} {
		if !shapeAt(res, "/mcp_servers/a/"+k) {
			t.Errorf("no shape note for %s", k)
		}
	}
	if _, ok := modes(t, res)["user.mcp_state"]; ok {
		t.Error("mcp_state known although a switch could not be read")
	}
	bad := user(t, "mcp_servers = 4\n")
	if _, ok := modes(t, bad)["user.mcp_state"]; ok || !shapeAt(bad, "/mcp_servers") {
		t.Error("an unreadable server table was accepted")
	}
}

func TestPluginSwitchedOff(t *testing.T) {
	res := user(t, "[plugins.\"p@m\"]\nenabled = false\n[plugins.\"p@m\".mcp_servers.c]\ncommand = \"x\"\n")
	if len(servers(res)) != 1 || len(activeNames(res, "")) != 0 {
		t.Errorf("servers %d active %v", len(servers(res)), activeNames(res, ""))
	}
}

func TestSecretAsAMapKey(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-" + strings.Repeat("e", 12)
	other := "MUSTER-REDACTED-l32-" + strings.Repeat("f", 12)
	res := user(t, "[mcp_servers.a]\ncommand = \"x\"\n[mcp_servers.a.env]\n\""+ph+"\" = \""+other+"\"\n")
	var fps []string
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		fps = append(fps, c.Fingerprint)
	}
	slices.Sort(fps)
	if !slices.Equal(fps, []string{strings.Repeat("e", 12), strings.Repeat("f", 12)}) {
		t.Errorf("fingerprints %v", fps)
	}
}

func TestProjectProfileKeepsTheUserProfileOfTheSameName(t *testing.T) {
	res := both(t, "[profiles.x]\nsandbox_mode = \"danger-full-access\"\n[projects.\"/Users/fixture/shop\"]\ntrust_level = \"trusted\"\n",
		"/Users/fixture/shop", "[profiles.x]\nmodel = \"m\"\n")
	c := contexts(res)["~fixture/shop#profile:x"]
	if c == nil || c.Sandbox != model.SandboxNone {
		t.Errorf("%+v", c)
	}
}

func TestSecretWrittenWhereAProviderNamesAVariable(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-" + strings.Repeat("e", 12)
	res := user(t, "[model_providers.p]\nenv_key = \""+ph+"\"\n")
	if c := creds(res)["/model_providers/p/env_key"]; c == nil || c.Place != model.PlaceConfigLiteral {
		t.Errorf("%+v", c)
	}
}

func TestUnreadableToolApprovalsCountAsApproved(t *testing.T) {
	res := user(t, "[mcp_servers.a]\ncommand = \"x\"\ntools = \"all\"\n")
	if !servers(res)["a"].Trust || !shapeAt(res, "/mcp_servers/a/tools") {
		t.Errorf("trust %v notes %v", servers(res)["a"].Trust, res.Notes)
	}
}

func TestAnUnreadableProfileServerTableLeavesTheStateUnknown(t *testing.T) {
	res := user(t, "[mcp_servers.a]\ncommand = \"x\"\n[profiles.p]\nmcp_servers = 4\n")
	if _, ok := modes(t, res)["user.mcp_state"]; ok {
		t.Error("mcp_state known although a profile's servers could not be read")
	}
}

func TestTheSelectedProfileWinsOverTheProjectFile(t *testing.T) {
	res := both(t, "profile = \"p\"\n[profiles.p]\napproval_policy = \"never\"\n[projects.\"/Users/fixture/shop\"]\ntrust_level = \"trusted\"\n",
		"/Users/fixture/shop", "approval_policy = \"on-request\"\n")
	wantModes(t, res, map[string]string{"project.approval_policy@~fixture/shop": "never"})
}
