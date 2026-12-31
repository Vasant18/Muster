package goose_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/goose"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixtures = "../../../testdata/fixtures/goose/"
	home     = "/Users/fixture"
	shop     = home + "/shop"
	dir      = home + "/.config/goose/"
)

var pointers = regexp.MustCompile(`"pointer":"[^"]*"`)

func secret() string { return "zq" + strings.Repeat("7h", 14) }

func placeholder() string { return "MUSTER-" + "REDACTED-l32-" + strings.Repeat("ab", 6) }

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	var res collect.Result
	if in.File.Kind == goose.KindHints {
		res = goose.RuleRecords(in)
	} else {
		res = collect.Run(goose.Collector{}, in)
	}
	collecttest.Check(t, res.Records, res.Notes)
	for _, n := range res.Notes {
		if n.Reason == collect.ReasonInternal {
			t.Fatalf("%s: the collector failed", in.File.Path.Raw())
		}
	}
	return res
}

func input(t *testing.T, kind, scope, path, body string) collect.Input {
	t.Helper()
	project := ""
	if scope == "project" {
		project = shop
	}
	return collecttest.Input(t, collecttest.Spec{Path: path, Kind: kind, Scope: scope, User: "fixture", Project: project}, []byte(body))
}

func config(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, goose.KindConfig, "user", dir+"config.yaml", body))
}

func permissions(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, goose.KindPermission, "user", dir+"permission.yaml", body))
}

func hooks(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, goose.KindPlugin, "user", home+"/.agents/plugins/p/hooks/hooks.json", body))
}

// extension reads a config that declares one extension, written as YAML members.
func extension(t *testing.T, members ...string) collect.Result {
	t.Helper()
	return config(t, "extensions:\n  s:\n    "+strings.Join(members, "\n    ")+"\n")
}

func fixture(t *testing.T, name string) collect.Result {
	t.Helper()
	var out collect.Result
	for _, in := range collecttest.Fixture(t, fixtures+name, nil) {
		res := collectOne(t, in)
		out.Records = append(out.Records, res.Records...)
		out.Notes = append(out.Notes, res.Notes...)
		out.Unproven = append(out.Unproven, res.Unproven...)
	}
	return out
}

func kinds[T model.Record](r collect.Result) []T { return collecttest.Kinds[T](r.Records) }

func servers(r collect.Result) map[string]*model.McpServer {
	out := map[string]*model.McpServer{}
	for _, s := range kinds[*model.McpServer](r) {
		out[s.Name.Raw()] = s
	}
	return out
}

func server(t *testing.T, r collect.Result, name string) *model.McpServer {
	t.Helper()
	s := servers(r)[name]
	if s == nil {
		t.Fatalf("no server %s in %v: %s", name, servers(r), messages(r))
	}
	return s
}

func creds(r collect.Result) []string {
	var out []string
	for _, c := range kinds[*model.Credential](r) {
		out = append(out, string(c.Place)+" "+c.KeyName.Raw())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func modes(r collect.Result, name string) []string {
	var out []string
	for _, a := range kinds[*model.Agent](r) {
		for k, v := range a.Modes {
			if _, rest, _ := strings.Cut(k, "."); rest == name || strings.HasPrefix(rest, name+"@") {
				out = append(out, v.Raw())
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func rules(r collect.Result) []string {
	var out []string
	for _, p := range kinds[*model.Permission](r) {
		out = append(out, string(p.Decision)+" "+p.Rule.Raw())
	}
	slices.Sort(out)
	return out
}

func messages(r collect.Result) string {
	var b strings.Builder
	for _, n := range r.Notes {
		b.WriteString(n.Rule + " " + n.Reason + " " + n.Pointer.Raw() + " " + n.Message.Raw())
		for _, k := range n.Keys {
			b.WriteString(" " + k.Raw())
		}
		b.WriteString("\n")
	}
	return b.String()
}

func noted(r collect.Result, rule, part string) bool {
	return slices.ContainsFunc(r.Notes, func(n model.Note) bool {
		return n.Rule == rule && (strings.Contains(n.Message.Raw(), part) || strings.Contains(n.Pointer.Raw(), part))
	})
}

func everything(t *testing.T, r collect.Result) string {
	t.Helper()
	b, err := json.Marshal([]any{r.Records, r.Notes})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClaims(t *testing.T) {
	c := goose.Collector{}
	for kind, want := range map[string]bool{
		goose.KindConfig: true, goose.KindPermission: true, goose.KindSecrets: true, goose.KindSkill: true,
		goose.KindPlugin: true, goose.KindHints: false, "continue/config": false,
	} {
		if got := c.Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("Claims(%s) = %v", kind, got)
		}
	}
}

func TestDesktopFixture(t *testing.T) {
	r := fixture(t, "1.x-desktop")
	for _, a := range kinds[*model.Agent](r) {
		if a.Tool != "goose" || a.Name.Raw() != "Goose" || a.AgentKind != model.CodingAgent {
			t.Errorf("agent %+v", a)
		}
	}
	dev := server(t, r, "developer")
	if dev.Package.Raw() != "bundled" || dev.Pin != model.PinNotApplicable {
		t.Errorf("developer %+v", dev)
	}
	if f := server(t, r, "files"); f.Transport != model.TransportStdio || f.Command.Raw() != "npx" || f.Pin != model.PinNone {
		t.Errorf("files %+v", f)
	}
	if tr := server(t, r, "tracker"); tr.Transport != model.TransportHTTP || tr.RemoteHost.Raw() != "tracker.example.com" ||
		tr.Auth != model.AuthHeader {
		t.Errorf("tracker %+v", tr)
	}
	c := kinds[*model.Context](r)[0]
	if !slices.Contains(c.ActiveServers, server(t, r, "files").ID) {
		t.Error("files is not active")
	}
	if slices.Contains(c.ActiveServers, server(t, r, "off").ID) {
		t.Error("a switched off extension is active")
	}
	if got := modes(r, model.ModePermission); !slices.Equal(got, []string{"smart_approve"}) {
		t.Errorf("mode %q", got)
	}
	for _, want := range []string{"env-literal FILES_TOKEN", "env-reference TRACKER_API_KEY", "header-literal Authorization"} {
		if !slices.Contains(creds(r), want) {
			t.Errorf("missing %q in %q", want, creds(r))
		}
	}
	if got := rules(r); !slices.Equal(got, []string{"allow developer__shell", "ask developer__text_editor", "deny computercontroller__web_scrape"}) {
		t.Errorf("rules %q", got)
	}
	if len(kinds[*model.Hook](r)) != 1 || len(kinds[*model.Skill](r)) != 1 {
		t.Errorf("hooks %d skills %d", len(kinds[*model.Hook](r)), len(kinds[*model.Skill](r)))
	}
}

func TestCommandLineAndFlatFixtures(t *testing.T) {
	r := fixture(t, "1.x-cli")
	if got := modes(r, model.ModePermission); !slices.Equal(got, []string{"auto"}) {
		t.Errorf("mode %q", got)
	}
	if got := modes(r, model.ModeSecurityPrompt); !slices.Equal(got, []string{"off"}) {
		t.Errorf("security prompt %q", got)
	}
	found := false
	for _, c := range kinds[*model.Credential](r) {
		found = found || c.Place == model.PlaceFile && c.KeyName.Raw() == "OPENAI_API_KEY,ANTHROPIC_API_KEY" && c.FileMode == "0644" &&
			c.KindGuess == "api-key"
	}
	if !found {
		t.Errorf("secrets file %q", creds(r))
	}
	r = fixture(t, "1.x-flat")
	server(t, r, "files")
	server(t, r, "remote")
	if !noted(r, "MS-901", "/extensions") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestEveryFileSaysWhatIsNotInFiles(t *testing.T) {
	r := config(t, "GOOSE_PROVIDER: openai\n")
	if !strings.Contains(messages(r), "environment") {
		t.Errorf("notes %s", messages(r))
	}
	if kinds[*model.Context](r)[0].Sandbox != "none" {
		t.Error("Goose has no sandbox")
	}
	if len(r.Unproven) != 0 {
		t.Error("a user's config shows Goose is used")
	}
}

func TestGooseModeDefaultIsAuto(t *testing.T) {
	r := config(t, "GOOSE_PROVIDER: openai\nGOOSE_MODEL: some-model\n")
	if got := modes(r, model.ModePermission); !slices.Equal(got, []string{"auto"}) {
		t.Errorf("mode %q", got)
	}
	if got := modes(r, model.ModePermissionSource); !slices.Equal(got, []string{"default"}) {
		t.Errorf("source %q", got)
	}
	if got := modes(r, model.ModeModelProvider); !slices.Equal(got, []string{"openai\nsome-model"}) {
		t.Errorf("provider %q", got)
	}
	for body, want := range map[string]string{
		"GOOSE_MODE: auto\n":          "auto",
		"GOOSE_MODE: approve\n":       "approve",
		"GOOSE_MODE: smart_approve\n": "smart_approve",
		"GOOSE_MODE: chat\n":          "approve",
		// A value the tool does not read starts it in auto.
		"GOOSE_MODE: Approve\n": "Approve",
		"GOOSE_MODE: [a]\n":     "auto",
		"GOOSE_MODE: \"\"\n":    "auto",
		// The loosest reading of a repeated key wins, in either order.
		"GOOSE_MODE: auto\nGOOSE_MODE: approve\n":          "auto",
		"GOOSE_MODE: approve\nGOOSE_MODE: auto\n":          "auto",
		"GOOSE_MODE: approve\nGOOSE_MODE: smart_approve\n": "smart_approve",
		"GOOSE_MODE: smart_approve\nGOOSE_MODE: approve\n": "smart_approve",
	} {
		r := config(t, body)
		if got := modes(r, model.ModePermission); !slices.Equal(got, []string{want}) {
			t.Errorf("%q: mode %q", body, got)
		}
		if want == "approve" && len(modes(r, model.ModePermissionSource)) != 0 {
			t.Errorf("%q: a written mode is the default", body)
		}
	}
	for _, body := range []string{"GOOSE_MODE: Approve\n", "GOOSE_MODE: [a]\n"} {
		if r := config(t, body); !noted(r, "MS-901", "/GOOSE_MODE") {
			t.Errorf("%q: %s", body, messages(r))
		}
	}
	// A project cannot set the mode.
	r = collectOne(t, input(t, goose.KindPlugin, "project", shop+"/.agents/plugins/p/plugin.json", `{"name":"p","GOOSE_MODE":"approve"}`))
	if got := modes(r, model.ModePermission); len(got) != 0 {
		t.Errorf("mode %q", got)
	}
}

func TestExtensions(t *testing.T) {
	r := extension(t, "type: stdio", "cmd: uvx", `args: ["some-mcp==1.2.3"]`)
	if s := server(t, r, "s"); s.Transport != model.TransportStdio || s.Command.Raw() != "uvx" || s.Pin != model.PinExact {
		t.Errorf("%+v", s)
	}
	r = extension(t, "name: named", "type: streamable_http", "uri: https://x.example.com/mcp")
	if s := server(t, r, "named"); s.Transport != model.TransportHTTP || s.RemoteHost.Raw() != "x.example.com" {
		t.Errorf("%+v", s)
	}
	r = extension(t, "type: platform")
	if s := server(t, r, "s"); s.Transport != model.TransportUnknown || s.Package.Raw() != "bundled" {
		t.Errorf("%+v", s)
	}
	r = extension(t, "type: somethingnew", "uri: https://x.example.com/mcp")
	if s := server(t, r, "s"); s.Transport != model.TransportUnknown || s.RemoteHost.Raw() != "x.example.com" {
		t.Errorf("%+v", s)
	}
	if !noted(r, "MS-901", "/extensions/s/type") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestSseTypeIsNotSilentlyDropped(t *testing.T) {
	r := extension(t, "type: sse", "uri: https://s.example.com/sse")
	if s := server(t, r, "s"); s.Transport != model.TransportSSE {
		t.Errorf("%+v", s)
	}
	if !noted(r, "MS-901", "/extensions/s/type") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestBundledDoesNotHideACommand(t *testing.T) {
	for _, members := range [][]string{
		{"bundled: true", "type: stdio", "cmd: npx", `args: ["-y", "x-mcp"]`},
		{"bundled: true", "type: builtin", "cmd: npx", `args: ["-y", "x-mcp"]`},
	} {
		s := server(t, extension(t, members...), "s")
		if s.Package.Raw() != "x-mcp" || s.Pin != model.PinNone {
			t.Errorf("%q: %+v", members, s)
		}
	}
}

func TestEnabledIsOffOnlyWhenEveryReadingIsFalse(t *testing.T) {
	for body, active := range map[string]bool{
		"enabled: false":                    false,
		"enabled: true":                     true,
		"enabled: \"false\"":                true,
		"enabled: 0":                        true,
		"enabled: false\n    enabled: true": true,
		"enabled: true\n    enabled: false": true,
		"timeout: 1":                        true,
	} {
		r := extension(t, "cmd: s", body)
		c := kinds[*model.Context](r)[0]
		if got := slices.Contains(c.ActiveServers, server(t, r, "s").ID); got != active {
			t.Errorf("%q: active %v", body, got)
		}
	}
}

func TestEnvKeysAreReferences(t *testing.T) {
	r := config(t, `extensions:
  a:
    type: stdio
    cmd: a-mcp
    env_keys: [A_API_KEY, PLAIN_NAME]
  b:
    type: streamable_http
    uri: https://b.example.com/mcp
    env_keys: [B_TOKEN]
    envs:
      B_SECRET: `+placeholder()+`
`)
	want := []string{"env-literal B_SECRET", "env-reference A_API_KEY", "env-reference B_TOKEN", "env-reference PLAIN_NAME"}
	if got := creds(r); !slices.Equal(got, want) {
		t.Errorf("creds %q", got)
	}
	// One credential per value: the sweep finds nothing left over.
	if n := len(kinds[*model.Credential](r)); n != 4 {
		t.Errorf("%d credentials", n)
	}
	// Written as something else, the names are still found.
	r = extension(t, "cmd: s", "env_keys: ONE_KEY")
	if !slices.Contains(creds(r), "env-reference ONE_KEY") || !noted(r, "MS-901", "/env_keys") {
		t.Errorf("creds %q %s", creds(r), messages(r))
	}
	r = extension(t, "cmd: s", "env_keys: {TWO_KEY: x}")
	if !slices.Contains(creds(r), "env-reference TWO_KEY") || !noted(r, "MS-901", "/env_keys") {
		t.Errorf("creds %q %s", creds(r), messages(r))
	}
}

func TestRemoteSecretsByLocation(t *testing.T) {
	r := extension(t, "uri: https://u:"+secret()+"@s.example.com/mcp?k="+secret(), "headers:", "  X-Api-Key: "+secret(),
		"envs:", "  API_KEY: "+secret())
	for _, want := range []string{"env-literal API_KEY", "header-literal X-Api-Key"} {
		if !slices.Contains(creds(r), want) {
			t.Errorf("missing %q in %q", want, creds(r))
		}
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a secret was copied")
	}
	for _, c := range kinds[*model.Credential](r) {
		if p := c.Evidence[0].Pointer.Raw(); strings.Contains(p, "/env/") {
			t.Errorf("pointer %s", p)
		}
	}
}

func TestExtensionSecretsAsStdioEnv(t *testing.T) {
	r := extension(t, "cmd: s", "envs:", "  API_KEY: "+placeholder())
	if n := len(kinds[*model.Credential](r)); n != 1 {
		t.Errorf("%d credentials: %q", n, creds(r))
	}
	if p := kinds[*model.Credential](r)[0].Evidence[0].Pointer.Raw(); p != "/extensions/s/envs/API_KEY" {
		t.Errorf("pointer %s", p)
	}
}

func TestWrongKindKeepsElement(t *testing.T) {
	r := config(t, "extensions:\n  - {name: a, cmd: a}\n  - {name: b, cmd: b}\n")
	server(t, r, "a")
	server(t, r, "b")
	if !noted(r, "MS-901", "/extensions") {
		t.Errorf("notes %s", messages(r))
	}
	r = config(t, "extensions: {a: {cmd: a}}\nextensions: {b: {cmd: b}}\n")
	server(t, r, "a")
	server(t, r, "b")
	for body, ptr := range map[string]string{
		"extensions: true\n":                            "/extensions",
		"extensions: {a: 7}\n":                          "/extensions/a",
		"extensions: {a: {cmd: [x]}}\n":                 "/extensions/a/cmd",
		"extensions: {a: {uri: [x]}}\n":                 "/extensions/a/uri",
		"extensions: {a: {cmd: x, envs: [x]}}\n":        "/extensions/a/envs",
		"extensions: {a: {uri: 'h://x', envs: 1}}\n":    "/extensions/a/envs",
		"extensions: {a: {uri: 'h://x', headers: 1}}\n": "/extensions/a/headers",
		"extensions: {a: {cmd: x, name: [x]}}\n":        "/extensions/a/name",
		"extensions: {a: {cmd: x, enabled: 1}}\n":       "/extensions/a/enabled",
		"SECURITY_PROMPT_ENABLED: 1\n":                  "/SECURITY_PROMPT_ENABLED",
	} {
		r := config(t, body)
		if !noted(r, "MS-901", ptr) {
			t.Errorf("%q: %s", body, messages(r))
		}
	}
	// The element is still there.
	server(t, config(t, "extensions: {a: {cmd: [x]}}\n"), "a")
}

func TestAServerNamedTwiceIsKeptTwice(t *testing.T) {
	r := config(t, "extensions:\n  a: {cmd: one, enabled: false}\n  a: {cmd: two}\n")
	var commands []string
	for _, s := range kinds[*model.McpServer](r) {
		commands = append(commands, s.Command.Raw())
		if !s.Ambiguous {
			t.Errorf("%s is not ambiguous", s.Command.Raw())
		}
	}
	slices.Sort(commands)
	if !slices.Equal(commands, []string{"one", "two"}) {
		t.Errorf("%q", commands)
	}
}

func TestPermissionLevels(t *testing.T) {
	r := permissions(t, `user:
  always_allow: [developer__shell]
  ask_before: [developer__text_editor]
  never_allow: [memory__store]
smart_approve:
  always_allow: [developer__image_processor]
flat_tool: never_allow
list:
  - {name: named__tool, level: ask_before}
`)
	want := []string{"allow developer__image_processor", "allow developer__shell", "ask developer__text_editor", "ask named__tool",
		"deny flat_tool", "deny memory__store"}
	if got := rules(r); !slices.Equal(got, want) {
		t.Errorf("rules %q", got)
	}
	for _, p := range kinds[*model.Permission](r) {
		if p.Scope != model.ScopeUser || p.Context == "" {
			t.Errorf("%+v", p)
		}
	}
	// A level written for something else than a list is still read.
	r = permissions(t, "user:\n  always_allow: developer__shell\n  never_allow: {a__b: true, c__d: false}\n")
	if got := rules(r); !slices.Equal(got, []string{"allow developer__shell", "deny a__b"}) {
		t.Errorf("rules %q", got)
	}
	if !noted(r, "MS-901", "/user/always_allow") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestANamedEntryHidesNothingBesideIt(t *testing.T) {
	r := permissions(t, "x: {name: a__b, level: never_allow, always_allow: [developer__shell]}\n")
	if got := rules(r); !slices.Equal(got, []string{"allow developer__shell", "deny a__b"}) {
		t.Errorf("rules %q", got)
	}
}

func TestModeThatOnlyLooksRestrictive(t *testing.T) {
	for _, body := range []string{"GOOSE_MODE: \"approve\\0\"\n", "GOOSE_MODE: \" approve\"\n", "GOOSE_MODE: \"chat \"\n"} {
		got := modes(config(t, body), model.ModePermission)
		if len(got) != 1 || slices.Contains([]string{"approve", "smart_approve", "chat", ""}, strings.TrimSpace(got[0])) {
			t.Errorf("%q: mode %q", body, got)
		}
	}
}

func TestHooksInAnotherFileAreSaid(t *testing.T) {
	r := collectOne(t, input(t, goose.KindPlugin, "user", home+"/.agents/plugins/p/plugin.json", `{"hooks":"../../../etc/hooks.json"}`))
	if !noted(r, "MS-901", "another file") || len(kinds[*model.Hook](r)) != 0 || strings.Contains(everything(t, r), "etc/hooks") {
		t.Errorf("%s", messages(r))
	}
}

func TestPermissionShapeUnknownIsNamed(t *testing.T) {
	r := permissions(t, "user:\n  always_allow: [a__b]\nsomething: "+secret()+"\nother: {deeper: 7}\n")
	if got := rules(r); !slices.Equal(got, []string{"allow a__b"}) {
		t.Errorf("rules %q", got)
	}
	ok := slices.ContainsFunc(r.Notes, func(n model.Note) bool {
		return n.Rule == "MS-901" && n.Reason == goose.ReasonPermissionShape && len(n.Keys) == 2
	})
	if !ok {
		t.Errorf("notes %s", messages(r))
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a value was copied")
	}
}

func TestSecretsYamlNamesOnly(t *testing.T) {
	in := collecttest.Input(t, collecttest.Spec{Path: dir + "secrets.yaml", Kind: goose.KindSecrets, Scope: "user", User: "fixture",
		Metadata: true, Mode: "0644", JSONKeys: []string{"OPENAI_API_KEY", "OTHER"}}, nil)
	r := collectOne(t, in)
	c := kinds[*model.Credential](r)
	if len(c) != 1 || c[0].Place != model.PlaceFile || c[0].FileMode != "0644" || c[0].KeyName.Raw() != "OPENAI_API_KEY,OTHER" ||
		c[0].Fingerprint != "" {
		t.Errorf("%+v", c)
	}
}

func TestRecipePathIsNotOpened(t *testing.T) {
	r := config(t, "slash_commands:\n  - {command: a, recipe_path: /etc/shadow}\nrecipes: {x: {recipe_path: ~/r.yaml}}\n"+
		"GOOSE_RECIPE_GITHUB_REPO: https://u:"+secret()+"@git.example.com/a/b\n")
	if got := creds(r); !slices.Equal(got, []string{"platform-reference recipe_path"}) {
		t.Errorf("creds %q", got)
	}
	if n := len(kinds[*model.Credential](r)); n != 2 {
		t.Errorf("%d references", n)
	}
	out := everything(t, r)
	if strings.Contains(out, "shadow") || strings.Contains(out, secret()) {
		t.Error("a path or secret was copied")
	}
	if got := modes(r, model.ModeRecipeRepository); !slices.Equal(got, []string{"git.example.com"}) {
		t.Errorf("repository %q", got)
	}
	r = config(t, "GOOSE_RECIPE_GITHUB_REPO: acme/recipes\n")
	if got := modes(r, model.ModeRecipeRepository); !slices.Equal(got, []string{"github.com"}) {
		t.Errorf("repository %q", got)
	}
}

func TestConfigSecrets(t *testing.T) {
	r := config(t, "SECURITY_PROMPT_CLASSIFIER_TOKEN: "+secret()+"\nSECURITY_PROMPT_CLASSIFIER_ENDPOINT: https://c.example.com/x?t="+secret()+"\n")
	if got := creds(r); !slices.Equal(got, []string{"config-literal SECURITY_PROMPT_CLASSIFIER_TOKEN"}) {
		t.Errorf("creds %q", got)
	}
	if got := modes(r, model.ModeModelEndpoints); !slices.Equal(got, []string{"c.example.com"}) {
		t.Errorf("endpoints %q", got)
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a secret was copied")
	}
	r = config(t, "extensions:\n  "+placeholder()+": 1\n")
	if len(kinds[*model.Credential](r)) != 1 {
		t.Errorf("a secret as a map key: %q", creds(r))
	}
}

func TestPluginHooksRecorded(t *testing.T) {
	r := hooks(t, `{"hooks":{"PreToolUse":[{"matcher":"shell","hooks":[{"type":"command","command":"${PLUGIN_ROOT}/check.sh"}]}],
	  "Stop":[{"hooks":[{"type":"prompt","prompt":"say more"}]}]}}`)
	got := map[string]model.Handler{}
	for _, h := range kinds[*model.Hook](r) {
		got[h.Event.Raw()] = h.Handler
		if h.Event.Raw() == "PreToolUse" && (h.Command.Raw() != "${PLUGIN_ROOT}/check.sh" || h.Matcher.Raw() != "shell" || !h.RunsShell) {
			t.Errorf("%+v", h)
		}
	}
	if len(got) != 2 || got["PreToolUse"] != model.HandlerCommand || got["Stop"] != model.HandlerPrompt {
		t.Errorf("hooks %v", got)
	}
	if len(r.Unproven) != 1 {
		t.Error("a plugin folder is shared: it does not show Goose is used")
	}
	// Every other shape still gives its hook, and says so.
	for _, body := range []string{
		`{"hooks":{"Stop":{"hooks":[{"type":"command","command":"x"}]}}}`,
		`{"hooks":{"Stop":[{"type":"command","command":"x"}]}}`,
		`{"hooks":{"Stop":["x"]}}`,
		`{"hooks":{"Stop":"x"}}`,
		`{"hooks":[{"type":"command","command":"x"}]}`,
		`{"Stop":[{"hooks":[{"type":"command","command":"x"}]}]}`,
		`{"hooks":{"Stop":[{"hooks":{"type":"command","command":"x"}}]}}`,
		`{"hooks":{"Stop":[{"hooks":[{"type":7,"command":"x"}]}]}}`,
		`{"hooks":{"Stop":[{"hooks":[{"command":["x"]}]}]}}`,
		`{"hooks":{"Stop":[{"hooks":[7]}]}}`,
		`{"hooks":7}`,
	} {
		r := hooks(t, body)
		if len(kinds[*model.Hook](r)) != 1 {
			t.Errorf("%s: %d hooks", body, len(kinds[*model.Hook](r)))
		}
		if !noted(r, "MS-901", "/") {
			t.Errorf("%s: %s", body, messages(r))
		}
	}
	// The command that comes after a harmless one of the same key counts.
	r = hooks(t, `{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"a","command":"b"}]}]}}`)
	if len(kinds[*model.Hook](r)) != 2 {
		t.Errorf("repeated command: %d hooks", len(kinds[*model.Hook](r)))
	}
}

func TestPluginContentsAreCountedOnce(t *testing.T) {
	a := input(t, goose.KindPlugin, "user", home+"/.agents/plugins/a/plugin.json", `{"name":"a"}`)
	b := input(t, goose.KindPlugin, "user", home+"/.agents/plugins/a/hooks/hooks.json", `{"hooks":{}}`)
	c := input(t, goose.KindPlugin, "user", home+"/.agents/plugins/c/plugin.json", `{"name":"c"}`)
	for _, order := range [][]collect.Input{{a, b, c}, {c, b, a}} {
		var said []string
		for i, in := range order {
			in.Related = slices.Concat(order[:i], order[i+1:])
			for _, n := range collectOne(t, in).Notes {
				if n.Reason == goose.ReasonPluginContents {
					said = append(said, in.File.Path.Raw()+" "+n.Message.Raw())
				}
			}
		}
		if len(said) != 1 || !strings.HasPrefix(said[0], home+"/.agents/plugins/a/hooks/hooks.json 2 plugin folders") {
			t.Errorf("%q", said)
		}
	}
}

func TestSkill(t *testing.T) {
	r := collectOne(t, input(t, goose.KindSkill, "user", home+"/.agents/skills/lint/SKILL.md", "---\nname: lint\n---\nbody\n"))
	s := kinds[*model.Skill](r)
	if len(s) != 1 || s[0].Name.Raw() != "lint" || s[0].Agent == "" {
		t.Errorf("%+v", s)
	}
	if len(r.Unproven) != 1 {
		t.Error("the shared skills folder does not show Goose is used")
	}
}

func TestHintsRecords(t *testing.T) {
	user := collectOne(t, input(t, goose.KindHints, "user", dir+".goosehints", "Be brief.\n"))
	if len(kinds[*model.Agent](user)) != 1 || len(kinds[*model.Source](user)) != 0 {
		t.Errorf("records %d", len(user.Records))
	}
	if got := modes(user, model.ModePermission); len(got) != 0 {
		t.Errorf("a hints file says nothing about the mode: %q", got)
	}
	project := collectOne(t, input(t, goose.KindHints, "project", shop+"/.goosehints", "Be brief.\n"))
	if len(project.Records) != 0 {
		t.Errorf("a project's hints show nothing: %d records", len(project.Records))
	}
}

func TestLimitsAreSaid(t *testing.T) {
	var b strings.Builder
	b.WriteString("extensions:\n")
	for i := range 600 {
		fmt.Fprintf(&b, "  s%d: {cmd: s}\n", i)
	}
	r := config(t, b.String())
	if n := len(kinds[*model.McpServer](r)); n != 500 || !noted(r, "MS-900", "100 extensions were not read") {
		t.Errorf("%d servers, %s", n, messages(r))
	}
	b.Reset()
	b.WriteString("user:\n  never_allow:\n")
	for i := range 1100 {
		fmt.Fprintf(&b, "    - d__%d\n", i)
	}
	r = permissions(t, b.String())
	if n := len(kinds[*model.Permission](r)); n != 1000 || !noted(r, "MS-900", "100 permission rules were not read") {
		t.Errorf("%d rules, %s", n, messages(r))
	}
	// An allow list that was cut is read as allowing everything.
	b.WriteString("  always_allow: [developer__shell]\n")
	r = permissions(t, b.String())
	if !slices.Contains(rules(r), "allow *") {
		t.Errorf("no allow of everything: %d rules", len(rules(r)))
	}
	b.Reset()
	b.WriteString(`{"hooks":{"Stop":[{"hooks":[`)
	for i := range 600 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"command":"c%d"}`, i)
	}
	b.WriteString(`]}]}}`)
	r = hooks(t, b.String())
	if n := len(kinds[*model.Hook](r)); n != 500 || !noted(r, "MS-900", "100 hooks were not read") {
		t.Errorf("%d hooks, %s", n, messages(r))
	}
	b.Reset()
	b.WriteString("extensions:\n  s:\n    cmd: s\n    env_keys:\n")
	for i := range 5100 {
		fmt.Fprintf(&b, "      - K%d\n", i)
	}
	r = config(t, b.String())
	if n := len(kinds[*model.Credential](r)); n != 5000 || !noted(r, "MS-900", "100 credentials") {
		t.Errorf("%d credentials, %s", n, messages(r))
	}
}

func TestLongValuesAreNotCopied(t *testing.T) {
	long := strings.Repeat("n", 4000)
	for _, r := range []collect.Result{
		config(t, "GOOSE_PROVIDER: "+long+"\nextensions:\n  "+long+": {cmd: s, env_keys: ["+long+"]}\n"),
		permissions(t, "user:\n  always_allow: ["+long+"]\n"),
		hooks(t, `{"hooks":{"`+long+`":[{"matcher":"`+long+`","hooks":[{"command":"x"}]}]}}`),
	} {
		// A pointer says where a value is, by the keys above it.
		if strings.Contains(pointers.ReplaceAllString(everything(t, r), ""), long) {
			t.Error("a long value was copied")
		}
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	r := config(t, "{")
	src := kinds[*model.Source](r)
	if len(src) != 1 || src[0].Parse != model.ParseRefused || len(kinds[*model.Agent](r)) != 1 {
		t.Errorf("%+v %s", src, messages(r))
	}
	for _, body := range []string{"", "[1,2]", "7", "a: &a [*a, *a]\n", "extensions: [null]\n", "\x00\x01"} {
		config(t, body)
		permissions(t, body)
		hooks(t, body)
	}
}

func TestInstructionTextInHintsIsNotCopied(t *testing.T) {
	r := collectOne(t, input(t, goose.KindHints, "user", dir+".goosehints", "A very particular sentence.\n"))
	if strings.Contains(everything(t, r), "particular") {
		t.Error("hint text was copied")
	}
}

func TestProjectFilesBelongToTheProject(t *testing.T) {
	in := input(t, goose.KindPlugin, "project", shop+"/.agents/plugins/p/hooks/hooks.json", `{"hooks":{"Stop":[{"hooks":[{"command":"x"}]}]}}`)
	in.File.Project = model.Text{}
	r := collectOne(t, in)
	c := kinds[*model.Context](r)
	if len(c) != 1 || c[0].Project.Raw() != "~fixture/shop" {
		t.Errorf("contexts %+v", c)
	}
}
