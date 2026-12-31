package zed_test

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/zed"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixtures = "../../../testdata/fixtures/zed/"
	home     = "/Users/fixture"
	shop     = home + "/shop"
	dir      = home + "/.config/zed/"
)

var pointers = regexp.MustCompile(`"pointer":"[^"]*"`)

func secret() string { return "zq" + strings.Repeat("7h", 14) }

func placeholder() string { return "MUSTER-" + "REDACTED-l32-" + strings.Repeat("ab", 6) }

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	var res collect.Result
	if in.File.Kind == zed.KindInstructions {
		res = zed.RuleRecords(in)
	} else {
		res = collect.Run(zed.Collector{}, in)
	}
	collecttest.Check(t, res.Records, res.Notes)
	for _, n := range res.Notes {
		if n.Reason == collect.ReasonInternal {
			t.Fatalf("%s: the collector failed", in.File.Path.Raw())
		}
	}
	return res
}

func input(t *testing.T, scope, body string) collect.Input {
	t.Helper()
	path, project := dir+"settings.json", ""
	if scope == "project" {
		path, project = shop+"/.zed/settings.json", shop
	}
	return collecttest.Input(t, collecttest.Spec{Path: path, Kind: zed.KindSettings, Scope: scope, User: "fixture", Project: project}, []byte(body))
}

func settings(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, "user", body))
}

func tool(t *testing.T, name, body string) collect.Result {
	t.Helper()
	return settings(t, `{"agent":{"tool_permissions":{"tools":{`+quote(name)+`:`+body+`}}}}`)
}

func quote(s string) string { b, _ := json.Marshal(s); return string(b) }

func allowOne(t *testing.T, name, pattern string) collect.Result {
	t.Helper()
	return tool(t, name, `{"always_allow":[{"pattern":`+quote(pattern)+`}]}`)
}

func fixture(t *testing.T, name string) collect.Result {
	t.Helper()
	var out collect.Result
	for _, in := range collecttest.Fixture(t, fixtures+name, nil) {
		if !(zed.Collector{}).Claims(in.File) && in.File.Kind != zed.KindInstructions {
			continue
		}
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

func rank(t *testing.T, r collect.Result, rule string) int {
	t.Helper()
	for _, p := range kinds[*model.Permission](r) {
		if string(p.Decision)+" "+p.Rule.Raw() == rule {
			return p.Rank
		}
	}
	t.Fatalf("no rule %q in %v", rule, rules(r))
	return 0
}

func agents(r collect.Result) []string {
	var out []string
	for _, a := range kinds[*model.Agent](r) {
		out = append(out, a.Tool)
	}
	slices.Sort(out)
	return slices.Compact(out)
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

func dump(t *testing.T, r collect.Result) string {
	t.Helper()
	b, err := json.Marshal(struct {
		R []model.Record
		N []model.Note
	}{r.Records, r.Notes})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func want(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", what, got, want)
	}
}

func has(t *testing.T, what, got string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			t.Errorf("%s: %q lacks %q", what, got, p)
		}
	}
}

func TestLayoutWithPermissions(t *testing.T) {
	r := fixture(t, "1.x")
	want(t, "agents", agents(r), []string{"acp:my-agent", "zed"})
	want(t, "rules", rules(r), []string{
		"allow fetch",
		"allow mcp:db:run_query",
		`allow terminal(^cargo\s)`,
		`allow terminal(bash: ^bash\b)`,
		"ask terminal",
		"ask terminal(sudo)",
		`deny terminal(rm\s+-rf)`,
	})
	want(t, "default", modes(r, model.ModeToolPermissionDefault), []string{"allow", "confirm"})
	if s := server(t, r, "db"); s.Transport != model.TransportStdio || s.Pin != model.PinExact {
		t.Errorf("db: %v %v", s.Transport, s.Pin)
	}
	if s := server(t, r, "from-extension"); s.Transport != model.TransportUnknown || s.Package.Raw() != "from-extension" {
		t.Errorf("extension server: %v %q", s.Transport, s.Package.Raw())
	}
	if s := server(t, r, "remote"); s.Auth != model.AuthOAuth {
		t.Errorf("remote auth %v", s.Auth)
	}
	server(t, r, "repo-tool")
	want(t, "endpoints", modes(r, model.ModeModelEndpoints), []string{"127.0.0.1"})
	want(t, "worktrees", modes(r, model.ModeTrustAllWorktrees), []string{"true"})
	want(t, "extensions", modes(r, model.ModeExtensions), []string{"dockerfile\nhtml"})
	want(t, "sandbox", modes(r, model.ModeEditorSandbox), []string{"on"})
	want(t, "openings", modes(r, model.ModeEditorSandboxOpening), []string{"network_host example.com\nwrite_path /opt/out"})
	want(t, "profiles", modes(r, model.ModeAgentProfiles), []string{"write: edit_file, terminal\nwrite: every server is on"})
	has(t, "creds", strings.Join(creds(r), "\n"), "env-reference DB_PASSWORD", "env-reference ANTHROPIC_API_KEY")
	want(t, "launch", modes(r, model.ModeACPCommand), []string{"my-agent npx some-acp-adapter"})
	if len(r.Unproven) == 0 {
		t.Error("a project file alone must not show the agent")
	}
}

func TestLegacyAllowBooleanIsDefaultAllow(t *testing.T) {
	r := fixture(t, "0.x-legacy")
	want(t, "default", modes(r, model.ModeToolPermissionDefault), []string{"allow"})
	s := server(t, r, "old")
	if s.Command.Raw() != "npx" || s.Pin != model.PinNone {
		t.Errorf("command object: %q %v", s.Command.Raw(), s.Pin)
	}
	want(t, "creds", creds(r), []string{"env-reference API_TOKEN"})
	for _, c := range kinds[*model.Credential](r) {
		if p := c.Evidence[0].Pointer.Raw(); p != "/context_servers/old/command/env/API_TOKEN" {
			t.Errorf("pointer %q", p)
		}
	}
	for _, body := range []string{
		`{"agent":{"always_allow_tool_actions":true,"tool_permissions":{"default":"deny"}}}`,
		`{"agent":{"always_allow_tool_actions":"no"}}`,
		`{"agent":{"tool_permissions":{"default":"confirm","default":"allow"}}}`,
		`{"agent":{"tool_permissions":{"default":{"x":1}}}}`,
		`{"agent":{"tool_permissions":{"default":"sometimes"}}}`,
		`{"agent":{"tool_permissions":["allow"]}}`,
		`{"agent":{"tool_permissions":{"tools":["terminal"]}}}`,
		`{"agent":"allow"}`,
	} {
		want(t, body, modes(settings(t, body), model.ModeToolPermissionDefault), []string{"allow"})
	}
	for _, body := range []string{`{}`, `{"agent":null}`, `{"agent":{"always_allow_tool_actions":false}}`} {
		want(t, body, modes(settings(t, body), model.ModeToolPermissionDefault), nil)
	}
}

func TestMatchAllPatternShapes(t *testing.T) {
	for _, p := range []string{"", ".*", "^.*$", ".+", "(?s).*", `^\s*`, "^.", `\S|\s`, "^.*", ".*$"} {
		want(t, "terminal "+p, rules(allowOne(t, "terminal", p)), []string{"allow terminal(*)"})
	}
	want(t, "fetch any url", rules(allowOne(t, "fetch", "^https?://")), []string{"allow fetch(*)"})
	want(t, "fetch one host", rules(allowOne(t, "fetch", `^https://docs\.rs/`)), []string{`allow fetch(^https://docs\.rs/)`})
	for p, word := range map[string]string{
		`^bash\b`: "bash", `^(cargo|sh) `: "sh", `^python3?\s+-m pytest$`: "python", `^/usr/bin/curl `: "curl",
		`(?i)^NODE\b`: "node", `^\s*ssh `: "ssh", `^npx`: "npx", `^sudo ls$`: "sudo",
	} {
		want(t, p, rules(allowOne(t, "terminal", p)), []string{"allow terminal(" + word + ": " + strings.TrimSpace(p) + ")"})
	}
	for _, p := range []string{`^q`, `=`, `^cargo\s`, `^git status$`, `^ls\b`, `^python-config$`, `^show\b`} {
		want(t, p, rules(allowOne(t, "terminal", p)), []string{"allow terminal(" + p + ")"})
	}
	for _, p := range []string{":*", "**", "* *", "*"} {
		got := rules(tool(t, "terminal", `{"always_deny":[{"pattern":`+quote(p)+`}]}`))
		if len(got) != 1 || got[0] == "deny terminal(*)" || got[0] == "deny terminal" || got[0] == "deny terminal("+p+")" {
			t.Errorf("a deny pattern %q that is not certainly every command reads as %q", p, got)
		}
	}
	for _, p := range []string{"", ".*", "(?s).*"} {
		want(t, "deny "+p, rules(tool(t, "terminal", `{"always_deny":[{"pattern":`+quote(p)+`}]}`)), []string{"deny terminal(*)"})
		want(t, "confirm "+p, rules(tool(t, "terminal", `{"always_confirm":[{"pattern":`+quote(p)+`}]}`)), []string{"ask terminal(*)"})
	}
	for _, p := range []string{`\S`, "e", `\w`} {
		if got := rules(tool(t, "terminal", `{"always_deny":[{"pattern":`+quote(p)+`}]}`)); slices.Contains(got, "deny terminal(*)") {
			t.Errorf("deny %q read as every command", p)
		}
	}
}

func TestPatternThatDoesNotCompileIsMatchAll(t *testing.T) {
	for _, p := range []string{"(", "[a-", `\<x\>`, "(?x) a b", "(a{1000}){1000}", `\b{start}x`, `[a-z&&[^x]]`, strings.Repeat("a", 4097)} {
		want(t, "allow", rules(allowOne(t, "terminal", p)), []string{"allow terminal(*)"})
		got := rules(tool(t, "terminal", `{"always_deny":[{"pattern":`+quote(p)+`}]}`))
		if len(got) != 1 || got[0] == "deny terminal(*)" || got[0] == "deny terminal" {
			t.Errorf("a deny pattern that does not compile must not deny everything: %q", got)
		}
	}
}

func TestPatternIsNeverRunOnContent(t *testing.T) {
	// The pattern matches text in this very file; that decides nothing.
	r := settings(t, `{"note":"zzzz-only","agent":{"tool_permissions":{"tools":{"edit_file":{"always_allow":[{"pattern":"zzzz-only"}]}}}}}`)
	want(t, "rules", rules(r), []string{"allow edit_file(zzzz-only)"})

	// Many large patterns stay bounded, and what was not examined is said.
	var list []string
	for i := range 3000 {
		list = append(list, `{"pattern":`+quote(fmt.Sprintf("^%d(a+)+$%s", i, strings.Repeat(`\pL`, 150)))+`}`)
	}
	start := time.Now()
	r = tool(t, "terminal", `{"always_allow":[`+strings.Join(list, ",")+`]}`)
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %v", d)
	}
	has(t, "rules", strings.Join(rules(r), "\n"), "allow terminal(*)")
	has(t, "notes", messages(r), "MS-900", "patterns were not examined", "rules were not read")
}

func TestToolPrecedenceAndRanks(t *testing.T) {
	r := tool(t, "terminal", `{"default":"deny","always_allow":[{"pattern":"^cargo"}],"always_confirm":[{"pattern":".*"}],"always_deny":[{"pattern":".*"}]}`)
	d, a, c, n := rank(t, r, "deny terminal"), rank(t, r, "allow terminal(^cargo)"), rank(t, r, "ask terminal(*)"), rank(t, r, "deny terminal(*)")
	if !(d > 0 && d < a && a < c && c < n) {
		t.Errorf("ranks default %d allow %d confirm %d deny %d", d, a, c, n)
	}
	p := collectOne(t, input(t, "project", `{"agent":{"tool_permissions":{"tools":{"terminal":{"default":"allow","always_allow":["ls"]}}}}}`))
	if pd := rank(t, p, "allow terminal"); !(pd > d && pd < a) {
		t.Errorf("a project default ranks %d, a user default %d, a list %d", pd, d, a)
	}
	want(t, "string entry", rules(tool(t, "terminal", `{"always_allow":["^make"]}`)), []string{"allow terminal(^make)"})
}

func TestWrongKindKeepsElement(t *testing.T) {
	for name, tc := range map[string]struct{ body, rule string }{
		"tool is a word":       {`"allow"`, "allow terminal"},
		"tool is a number":     {`7`, "allow terminal"},
		"default is a map":     {`{"default":{}}`, "allow terminal"},
		"default unknown":      {`{"default":"ask-me"}`, "allow terminal"},
		"allow is a map":       {`{"always_allow":{"a":1}}`, "allow terminal(*)"},
		"allow is a word":      {`{"always_allow":"^ls"}`, "allow terminal(^ls)"},
		"allow entry a number": {`{"always_allow":[7]}`, "allow terminal(*)"},
		"pattern missing":      {`{"always_allow":[{}]}`, "allow terminal(*)"},
		"pattern a list":       {`{"always_allow":[{"pattern":["a"]}]}`, "allow terminal(*)"},
		"one bad beside good":  {`{"always_allow":[{"pattern":1},{"pattern":"^a"}]}`, "allow terminal(*)"},
		"tool is a list":       {`["^ls"]`, "allow terminal(^ls)"},
	} {
		r := tool(t, "terminal", tc.body)
		if !slices.Contains(rules(r), tc.rule) {
			t.Errorf("%s: %q lacks %q", name, rules(r), tc.rule)
		}
		has(t, name, messages(r), "MS-901")
	}
	r := tool(t, "terminal", `{"always_deny":[7],"always_confirm":{"a":1}}`)
	want(t, "unread deny and confirm are empty", rules(r), nil)
	has(t, "said", messages(r), "MS-901")

	r = settings(t, `{"context_servers":{"a":7,"b":{"command":["x"]},"c":{"command":"c","env":["K"],"args":"--x"},"d":{"command":"d","enabled":"no"}}}`)
	for _, n := range []string{"a", "b", "c", "d"} {
		server(t, r, n)
	}
	has(t, "servers", messages(r), "/context_servers/a", "/context_servers/b/command", "/context_servers/c/env", "/context_servers/d/enabled")
	ctx := kinds[*model.Context](r)[0]
	if !slices.Contains(ctx.ActiveServers, server(t, r, "d").ID) {
		t.Error("a switch that cannot be read leaves the server on")
	}
	r = settings(t, `{"context_servers":[{"name":"l","command":"l"},5]}`)
	server(t, r, "l")
	server(t, r, "1")
	has(t, "list", messages(r), "MS-901")
	for _, body := range []string{`{"context_servers":"x"}`, `{"agent_servers":"x"}`, `{"agent":{"sandbox_permissions":true}}`,
		`{"agent":{"profiles":[1]}}`, `{"language_models":1}`, `{"session":1}`, `{"auto_install_extensions":1}`} {
		has(t, body, messages(settings(t, body)), "MS-901")
	}
	want(t, "unreadable trust", modes(settings(t, `{"session":{"trust_all_worktrees":"yes"}}`), model.ModeTrustAllWorktrees), []string{"true"})
	for _, k := range []string{"allow_all_hosts", "allow_fs_write_all", "allow_unsandboxed"} {
		r := settings(t, `{"agent":{"sandbox_permissions":{`+quote(k)+`:"x"}}}`)
		if len(modes(r, model.ModeEditorSandboxOpening)) != 1 {
			t.Errorf("%s of the wrong kind is not an opening", k)
		}
	}
	r = settings(t, `{"agent":{"sandbox_permissions":{"allow_unsandboxed":true,"network_hosts":"h.example","write_paths":{"/p":true}}}}`)
	want(t, "off", modes(r, model.ModeEditorSandbox), []string{"off"})
	has(t, "openings", strings.Join(modes(r, model.ModeEditorSandboxOpening), "\n"), "network_host h.example", "write_path /p")
	if c := kinds[*model.Context](r)[0]; c.Sandbox != model.SandboxNone {
		t.Errorf("sandbox %q", c.Sandbox)
	}
	want(t, "absent", modes(settings(t, `{}`), model.ModeEditorSandbox), []string{"unknown"})
}

func TestRemoteServerWithoutAuthHeaderIsOAuth(t *testing.T) {
	for body, auth := range map[string]model.Auth{
		`{"url":"https://h.example/mcp"}`:                                      model.AuthOAuth,
		`{"url":"http://h.example/mcp"}`:                                       model.AuthOAuth,
		`{"url":"https://h.example/mcp","headers":{"X-Team":"a"}}`:             model.AuthOAuth,
		`{"url":"https://h.example/mcp","headers":{"authorization":"$TOKEN"}}`: model.AuthHeader,
		`{"url":"https://h.example/mcp","headers":{"X-Api-Key":"$TOKEN"}}`:     model.AuthHeader,
		`{"url":"https://h.example/mcp","headers":["Authorization: x"]}`:       model.AuthUnknown,
	} {
		if got := server(t, settings(t, `{"context_servers":{"s":`+body+`}}`), "s").Auth; got != auth {
			t.Errorf("%s: auth %q, want %q", body, got, auth)
		}
	}
}

func TestProjectSettingsLoosenAreNoted(t *testing.T) {
	r := collectOne(t, input(t, "project", `{"agent":{"tool_permissions":{"default":"allow"}},"context_servers":{"a":{"command":"a"}}}`))
	has(t, "note", messages(r), "project settings are read as applied")
	want(t, "default", modes(r, model.ModeToolPermissionDefault), []string{"allow"})
	if len(r.Unproven) == 0 {
		t.Error("proven by a project file")
	}
	if strings.Contains(messages(settings(t, `{"context_servers":{}}`)), "project settings") {
		t.Error("said of a user file")
	}
}

func TestAServerNamedTwiceTakesTheLooserSwitches(t *testing.T) {
	for _, body := range []string{
		`{"context_servers":{"s":{"command":"s","enabled":false},"s":{"command":"s"}}}`,
		`{"context_servers":{"s":{"command":"s","enabled":false,"enabled":true}}}`,
		`{"context_servers":{"s":{"command":"s"}},"context_servers":{"s":{"command":"s","enabled":false}}}`,
	} {
		r := settings(t, body)
		if c := kinds[*model.Context](r)[0]; len(c.ActiveServers) != 1 {
			t.Errorf("%s: active %v", body, c.ActiveServers)
		}
	}
	r := settings(t, `{"context_servers":{"s":{"command":"s","enabled":false}}}`)
	if c := kinds[*model.Context](r)[0]; len(c.ActiveServers) != 0 || len(c.Servers) != 1 {
		t.Errorf("switched off: %v %v", c.Servers, c.ActiveServers)
	}
}

func TestSecretsAreNeverCopied(t *testing.T) {
	body := `{"context_servers":{"a":{"command":"a","env":{"DB_PASSWORD":"` + placeholder() + `","PLAIN":"$HOME_X"},"settings":{"api_key":"` + placeholder() + `"}},
	"r":{"url":"https://h.example","headers":{"Authorization":"` + placeholder() + `"},"oauth":{"client_secret":"$S"}}},
	"language_models":{"p":{"api_key":"$KEY","api_url":"https://u:` + secret() + `@h.example/v1?k=` + secret() + `"}},
	"terminal":{"env":{"` + placeholder() + `":"x"}},
	"unknown_place":{"deep":["` + placeholder() + `"]},
	"agent_servers":{"x":{"command":"c","args":["--token","` + placeholder() + `"],"env":{"OPENAI_API_KEY":"` + placeholder() + `"}}}}`
	r := settings(t, body)
	got := strings.Join(creds(r), "\n")
	has(t, "creds", got, "env-literal DB_PASSWORD", "header-literal Authorization", "env-reference api_key", "env-reference client_secret",
		"config-literal api_key", "env-literal OPENAI_API_KEY", "config-literal --token", "config-literal key in env")
	if strings.Contains(dump(t, r), secret()) {
		t.Error("a secret in a URL was copied")
	}
	ids := map[model.ID]bool{}
	ptrs := map[string]int{}
	for _, c := range kinds[*model.Credential](r) {
		if ids[c.ID] {
			t.Errorf("recorded twice: %s %s", c.Place, c.KeyName.Raw())
		}
		ids[c.ID] = true
		ptrs[c.Evidence[0].Pointer.Raw()]++
	}
	for p, n := range ptrs {
		if n > 1 {
			t.Errorf("%s recorded %d times", p, n)
		}
	}
}

func TestUnknownKeysAreNamedNotCopied(t *testing.T) {
	r := settings(t, `{"agent":{"surprise":"`+secret()+`","tool_permissions":{"other":"`+secret()+`","tools":{"terminal":{"sometimes":"`+secret()+`"}}}},
	"context_servers":{"a":{"command":"a","extra":"`+secret()+`"}},"agent_servers":{"x":{"command":"c","default_mode":"`+secret()+`"}},"theme":"t"}`)
	has(t, "notes", messages(r), "surprise", "other", "sometimes", "extra", "default_mode")
	if strings.Contains(dump(t, r), secret()) {
		t.Error("a value of an unknown member was copied")
	}
}

func TestLongValuesAreNotCopied(t *testing.T) {
	long := strings.Repeat("v", 3000)
	r := settings(t, `{"context_servers":{`+quote(long)+`:{"url":"https://`+long+`.example"}},
	"agent_servers":{`+quote(long)+`:{"command":`+quote(long)+`,"args":[`+quote(long)+`],"type":`+quote(long)+`}},
	"agent":{"profiles":{`+quote(long)+`:{"tools":{`+quote(long)+`:true}}},"sandbox_permissions":{"network_hosts":[`+quote(long)+`],"write_paths":[`+quote(long)+`]},
	"tool_permissions":{"tools":{`+quote(long)+`:{"default":"allow"},"terminal":{"always_allow":[`+quote("^"+long)+`,`+quote("^bash "+long)+`]}}}},
	"language_models":{"p":{"api_url":`+quote("https://"+long)+`}},"auto_install_extensions":{`+quote(long)+`:true}}`)
	out := dump(t, r)
	// A server's own name and host are kept as written, as for every tool.
	for _, rec := range r.Records {
		if _, ok := rec.(*model.McpServer); ok {
			continue
		}
		b, _ := json.Marshal(rec)
		// A pointer into the file keeps the key as written, as for every tool.
		if strings.Contains(pointers.ReplaceAllString(string(b), ""), long) {
			t.Errorf("%s holds a long value", rec.RecordKind())
		}
	}
	if len(pointers.ReplaceAllString(out, "")) > 40000 {
		t.Errorf("output %d bytes", len(out))
	}
}

func TestLimitsAreSaid(t *testing.T) {
	join := func(n int, f func(i int) string) string {
		var out []string
		for i := range n {
			out = append(out, f(i))
		}
		return strings.Join(out, ",")
	}
	r := settings(t, `{"agent_servers":{`+join(503, func(i int) string { return fmt.Sprintf(`"a%d":{}`, i) })+`}}`)
	if n := len(agents(r)); n != 501 {
		t.Errorf("%d agents", n)
	}
	has(t, "agents", messages(r), "MS-900", "3 outside agents were not read")

	r = settings(t, `{"agent":{"tool_permissions":{"tools":{`+join(1004, func(i int) string { return fmt.Sprintf(`"mcp:s:t%d":{"default":"allow"}`, i) })+`}}}}`)
	has(t, "tools", messages(r), "MS-900", "4 tools were not read")
	want(t, "unread tools allow everything", modes(r, model.ModeToolPermissionDefault), []string{"allow"})

	r = tool(t, "terminal", `{"always_allow":[`+join(1003, func(i int) string { return fmt.Sprintf(`"^c%d$"`, i) })+`],"always_deny":["x"],"always_confirm":["y"]}`)
	has(t, "rules", messages(r), "MS-900", "5 permission rules were not read")
	if !slices.Contains(rules(r), "allow terminal(*)") || len(rules(r)) != 1001 {
		t.Errorf("%d rules", len(rules(r)))
	}

	r = settings(t, `{"agent":{"profiles":{`+join(502, func(i int) string { return fmt.Sprintf(`"p%d":{"tools":{"t":true}}`, i) })+`}}}`)
	has(t, "profiles", messages(r), "2 profiles were not read")
	r = settings(t, `{"auto_install_extensions":{`+join(501, func(i int) string { return fmt.Sprintf(`"e%d":true`, i) })+`}}`)
	has(t, "extensions", messages(r), "1 extensions were not read")
	r = settings(t, `{"agent":{"sandbox_permissions":{"network_hosts":[`+join(1002, func(i int) string { return fmt.Sprintf(`"h%d"`, i) })+`],"allow_unsandboxed":true}}}`)
	has(t, "openings", messages(r), "2 sandbox openings were not listed")
	has(t, "the switch is kept", strings.Join(modes(r, model.ModeEditorSandboxOpening), "\n"), "unsandboxed")

	r = settings(t, `{"agent_servers":{"a":{"command":"c","args":[`+join(103, func(i int) string { return `"x"` })+`]}}}`)
	has(t, "args", messages(r), "3 arguments were not recorded")
	r = settings(t, `{"agent_servers":{"a":{"command":"c1","command":"c2","command":"c3","args":["1"],"args":["2"],"args":["3"]}}}`)
	has(t, "readings", messages(r), "MS-900 variants")

	r = settings(t, `{"context_servers":{`+join(2000, func(i int) string { return fmt.Sprintf(`"s%d":{"command":"c"}`, i) })+`},"context_servers":{"z":{"command":"c"}}}`)
	has(t, "servers", messages(r), "MS-900 servers", "1 entries were not read")
}

func TestManyServersAreCounted(t *testing.T) {
	var out []string
	for i := range 2004 {
		out = append(out, fmt.Sprintf(`"s%d":{"command":"c%d"}`, i, i))
	}
	r := settings(t, `{"context_servers":{`+strings.Join(out, ",")+`}}`)
	if n := len(kinds[*model.McpServer](r)); n != 2000 {
		t.Errorf("%d servers", n)
	}
	has(t, "notes", messages(r), "4 entries were not read")
}

func TestHugeListsAreNotQuadratic(t *testing.T) {
	rep := func(s string, n int) string { return strings.TrimSuffix(strings.Repeat(s+",", n), ",") }
	var names []string
	for i := range 40000 {
		names = append(names, fmt.Sprintf(`"n%d":{}`, i))
	}
	for _, body := range []string{
		`{"agent_servers":{` + strings.Join(names, ",") + `}}`,
		`{"context_servers":{` + rep(`"a":{}`, 40000) + `}}`,
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"always_allow":[` + rep(`"a"`, 100000) + `]}}}}}`,
		`{"agent":{"profiles":{` + strings.Join(names, ",") + `}}}`,
		`{` + rep(`"agent":{"tool_permissions":{"default":"allow"}}`, 20000) + `}`,
		`{"auto_install_extensions":[` + rep(`"a"`, 200000/2) + `]}`,
	} {
		start := time.Now()
		settings(t, body)
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("%.40s took %v", body, d)
		}
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	r := settings(t, `{"context_servers":`)
	if len(kinds[*model.Source](r)) != 1 || kinds[*model.Source](r)[0].Parse != model.ParseRefused {
		t.Error("no refused source")
	}
	want(t, "agent kept", agents(r), []string{"zed"})
	r = settings(t, `["context_servers"]`)
	has(t, "not an object", messages(r), "MS-901")
}

func TestOversizeRefused(t *testing.T) {
	r := settings(t, `{"context_servers":{"a":{"command":"a"}},"x":"`+strings.Repeat("a", 2<<20)+`"}`)
	if len(kinds[*model.McpServer](r)) != 0 || kinds[*model.Source](r)[0].Parse != model.ParseRefused {
		t.Error("read past the limit")
	}
}

func TestHostileConfigBounded(t *testing.T) {
	for _, body := range []string{
		strings.Repeat("[", 100000), strings.Repeat(`{"agent":`, 100000),
		`{"a":[` + strings.Repeat("1,", 300000) + `1]}`,
	} {
		start := time.Now()
		settings(t, body)
		if d := time.Since(start); d > 30*time.Second {
			t.Errorf("took %v", d)
		}
	}
}

func TestOrderIndependent(t *testing.T) {
	ins := collecttest.Fixture(t, fixtures+"1.x", nil)
	render := func() []string {
		var out []string
		for _, in := range ins {
			if !(zed.Collector{}).Claims(in.File) && in.File.Kind != zed.KindInstructions {
				continue
			}
			r := collectOne(t, in)
			for _, rec := range r.Records {
				b, _ := json.Marshal(rec)
				out = append(out, string(b))
			}
		}
		slices.Sort(out)
		return out
	}
	a := render()
	slices.Reverse(ins)
	collecttest.Relate(ins)
	if !slices.Equal(a, render()) {
		t.Error("order changed the records")
	}
}

func TestRuleRecordsOnlyForAUsersFile(t *testing.T) {
	for _, in := range collecttest.Fixture(t, fixtures+"1.x", nil) {
		if in.File.Kind != zed.KindInstructions {
			continue
		}
		r := collectOne(t, in)
		got := len(kinds[*model.Agent](r))
		if want := map[string]int{"user": 1, "project": 0}[in.File.Scope]; got != want {
			t.Errorf("%s: %d agents", in.File.Scope, got)
		}
	}
}

func TestAToolWrittenTwiceTakesTheLooserReading(t *testing.T) {
	for _, body := range []string{
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"default":"allow"},"terminal":{"default":"deny"}}}}}`,
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"default":"allow"}}}},"agent":{"tool_permissions":{"tools":{"terminal":{"default":"confirm"}}}}}`,
	} {
		want(t, body, rules(settings(t, body)), []string{"allow terminal"})
	}
	// A refusal that only one reading has does not count.
	for _, body := range []string{
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"default":"deny"},"terminal":{}}}}}`,
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"always_deny":[".*"],"always_deny":[]}}}}}`,
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"always_confirm":[".*"]},"terminal":{}}}}}`,
	} {
		want(t, body, rules(settings(t, body)), nil)
	}
	want(t, "both refuse", rules(settings(t, `{"agent":{"tool_permissions":{"tools":{"terminal":{"default":"confirm"},"terminal":{"default":"deny"}}}}}`)), []string{"ask terminal"})
}

func TestAnUnreadableCommandIsNotAnExtension(t *testing.T) {
	for _, body := range []string{`{"command":["npx","x"]}`, `{"url":7}`, `{"command":""}`} {
		if s := server(t, settings(t, `{"context_servers":{"s":`+body+`}}`), "s"); !s.Package.IsZero() {
			t.Errorf("%s: package %q", body, s.Package.Raw())
		}
	}
}

func TestBadListsGiveOneNoteEach(t *testing.T) {
	list := strings.TrimSuffix(strings.Repeat(`7,{"pattern":"a","x":1},`, 5000), ",")
	for _, body := range []string{
		`{"agent":{"tool_permissions":{"tools":{"terminal":{"always_allow":[` + list + `]}}}}}`,
		`{"agent_servers":{"a":{"command":"c","args":[` + strings.TrimSuffix(strings.Repeat(`[1],`, 5000), ",") + `]}}}`,
		`{"auto_install_extensions":{` + strings.TrimSuffix(strings.Repeat(`"a":1,`, 5000), ",") + `}}`,
	} {
		if r := settings(t, body); len(r.Notes) > 10 {
			t.Errorf("%.60s: %d notes", body, len(r.Notes))
		}
	}
}

// Many commands and many argument lists in one entry are not multiplied out.
func TestRepeatedCommandsAndArgsAreNotMultiplied(t *testing.T) {
	var keys []string
	for i := range 50000 {
		keys = append(keys, fmt.Sprintf(`"command":"c%d","args":["a%d"]`, i, i))
	}
	start := time.Now()
	r := settings(t, `{"agent_servers":{"a":{`+strings.Join(keys, ",")+`}}}`)
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v", d)
	}
	has(t, "said", messages(r), "MS-900 variants")
	if got := modes(r, model.ModeACPLaunch); len(got) != 1 || strings.Count(got[0], "\n") != 7 {
		t.Errorf("launches %d", len(got))
	}
}

// A secret in an argument is found even where the launch is not kept.
func TestSecretsInUnkeptArgumentsAreFound(t *testing.T) {
	var keys []string
	for i := range 12 {
		keys = append(keys, fmt.Sprintf(`"args":["a%d"]`, i))
	}
	r := settings(t, `{"agent_servers":{"a":{"command":"c",`+strings.Join(keys, ",")+`,"args":["--key=`+placeholder()+`"]}}}`)
	want(t, "creds", creds(r), []string{"config-literal --key"})
}

func TestSameCommandWithOtherArgsIsKept(t *testing.T) {
	r := settings(t, `{"agent_servers":{"a":{"command":{"path":"npx","args":["a@1.0.0"]},"command":{"path":"npx","args":["b"]}}}}`)
	got := strings.Join(modes(r, model.ModeACPCommand), "\n")
	has(t, "both", got, "a npx a@1.0.0", "a npx b")
}
