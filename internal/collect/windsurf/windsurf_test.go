package windsurf_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/windsurf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const (
	fixtures = "../../../testdata/fixtures/windsurf/"
	home     = "/Users/fixture"
	shop     = home + "/shop"
)

// secret builds a value at run time that stands for a real secret.
func secret() string { return "zq" + strings.Repeat("7h", 14) }

func placeholder() string { return "MUSTER-" + "REDACTED-l32-" + strings.Repeat("ab", 6) }

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	var res collect.Result
	if in.File.Kind == windsurf.KindRules {
		res = windsurf.RuleRecords(in)
	} else {
		res = collect.Run(windsurf.Collector{}, in)
	}
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func input(t *testing.T, kind, scope, path, body string) collect.Input {
	t.Helper()
	user, project := "fixture", ""
	switch scope {
	case "managed":
		user = ""
	case "project", "local":
		project = shop
	}
	return collecttest.Input(t, collecttest.Spec{Path: path, Kind: kind, Scope: scope, User: user, Project: project}, []byte(body))
}

func mcp(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, input(t, windsurf.KindMCP, "user", home+"/.config/devin/mcp_config.json", body))
}

func config(t *testing.T, scope, body string) collect.Result {
	t.Helper()
	path := home + "/.config/devin/config.json"
	switch scope {
	case "project":
		path = shop + "/.devin/config.json"
	case "local":
		path = shop + "/.devin/config.local.json"
	}
	return collectOne(t, input(t, windsurf.KindConfig, scope, path, body))
}

func system(t *testing.T, vendor, body string) collect.Input {
	t.Helper()
	return input(t, windsurf.KindPolicy, "managed", "/Library/Application Support/"+vendor+"/system.json", body)
}

func all(t *testing.T, dir string) collect.Result {
	t.Helper()
	var out collect.Result
	for _, in := range collecttest.Fixture(t, fixtures+dir, nil) {
		res := collectOne(t, in)
		out.Records = append(out.Records, res.Records...)
		out.Notes = append(out.Notes, res.Notes...)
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

func active(r collect.Result, name string) bool {
	for _, s := range kinds[*model.McpServer](r) {
		if s.Name.Raw() != name {
			continue
		}
		for _, c := range kinds[*model.Context](r) {
			if slices.Contains(c.ActiveServers, s.ID) {
				return true
			}
		}
	}
	return false
}

// modes are the agents' settings, keyed without the context they are scoped to.
func modes(r collect.Result) map[string]string {
	out := map[string]string{}
	for _, a := range kinds[*model.Agent](r) {
		for k, v := range a.Modes {
			k, _, _ = strings.Cut(k, "@")
			out[k] = v.Raw()
		}
	}
	return out
}

func rules(r collect.Result) []string {
	var out []string
	for _, p := range kinds[*model.Permission](r) {
		out = append(out, fmt.Sprintf("%s %s %s %s %d", p.Scope, p.Decision, p.Rule.Raw(), p.ToolPattern.Raw(), p.Rank))
	}
	slices.Sort(out)
	return out
}

func creds(r collect.Result) []string {
	var out []string
	for _, c := range kinds[*model.Credential](r) {
		out = append(out, string(c.Place)+" "+c.KeyName.Raw())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func hooks(r collect.Result) []string {
	var out []string
	for _, h := range kinds[*model.Hook](r) {
		out = append(out, fmt.Sprintf("%s %s %s %s %s", h.Scope, h.Event.Raw(), h.Matcher.Raw(), h.Handler, h.Command.Raw()))
	}
	slices.Sort(out)
	return out
}

// summary is what a reading found, without the places it was found in.
func summary(r collect.Result) []string {
	var out []string
	for _, s := range kinds[*model.McpServer](r) {
		var deny []string
		for _, d := range s.ToolsDeny {
			deny = append(deny, d.Raw())
		}
		out = append(out, fmt.Sprintf("server %s %s %s %s %s %v %t", s.Name.Raw(), s.Transport, s.Auth, s.RemoteHost.Raw(), s.Command.Raw(), deny, active(r, s.Name.Raw())))
	}
	for k, v := range modes(r) {
		out = append(out, "mode "+k+" "+v)
	}
	out = append(out, rules(r)...)
	out = append(out, creds(r)...)
	out = append(out, hooks(r)...)
	for _, s := range kinds[*model.Skill](r) {
		out = append(out, "skill "+s.Name.Raw())
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func noteText(r collect.Result) string {
	var b strings.Builder
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "%s|%s|%s|%s|", n.Rule, n.Reason, n.Pointer.Raw(), n.Message.Raw())
		for _, k := range n.Keys {
			b.WriteString(k.Raw() + ",")
		}
		b.WriteString("\n")
	}
	return b.String()
}

// dump is everything a reading produced, for looking for copied values.
func dump(t *testing.T, r collect.Result) string {
	t.Helper()
	var b strings.Builder
	for _, x := range r.Records {
		j, err := json.Marshal(x)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(j)
		b.WriteByte('\n')
	}
	j, err := json.Marshal(r.Notes)
	if err != nil {
		t.Fatal(err)
	}
	b.Write(j)
	return b.String()
}

func TestClaims(t *testing.T) {
	for _, k := range []string{"windsurf/mcp", "windsurf/config", "windsurf/hooks", "windsurf/policy", "windsurf/settings", "windsurf/skill"} {
		if !(windsurf.Collector{}).Claims(collect.File{Kind: k}) {
			t.Errorf("does not claim %s", k)
		}
	}
	for _, k := range []string{"windsurf/rules", "cursor/mcp", "claude-code/settings", ""} {
		if (windsurf.Collector{}).Claims(collect.File{Kind: k}) {
			t.Errorf("claims %q", k)
		}
	}
}

func TestDevinLayoutServers(t *testing.T) {
	r := all(t, "devin-1")
	got := servers(r)
	for name, want := range map[string]struct {
		tr     model.Transport
		auth   model.Auth
		active bool
	}{
		"files":   {model.TransportStdio, "", true},
		"tracker": {model.TransportHTTP, model.AuthHeader, true},
		"events":  {model.TransportSSE, model.AuthUnknown, true},
		"sso":     {model.TransportHTTP, model.AuthOAuth, true},
		"off":     {model.TransportStdio, "", false},
		"tools":   {model.TransportStdio, "", true},
		"db":      {model.TransportStdio, "", true},
		"inline":  {model.TransportHTTP, model.AuthUnknown, true},
	} {
		s := got[name]
		if s == nil {
			t.Errorf("no server %s", name)
			continue
		}
		if s.Transport != want.tr || s.Auth != want.auth || active(r, name) != want.active {
			t.Errorf("%s: %s %q active %t, want %s %q %t", name, s.Transport, s.Auth, active(r, name), want.tr, want.auth, want.active)
		}
	}
	if d := got["tools"].ToolsDeny; len(d) != 2 || d[0].Raw() != "delete_repo" {
		t.Errorf("tools deny %v", d)
	}
	var both []string
	for _, s := range kinds[*model.McpServer](r) {
		if s.Name.Raw() == "both" {
			both = append(both, s.Scheme+" "+s.RemoteHost.Raw())
			if !s.Ambiguous {
				t.Error("a server with url and serverUrl is not marked ambiguous")
			}
		}
	}
	slices.Sort(both)
	if !slices.Equal(both, []string{"http two.fixture.example", "https one.fixture.example"}) {
		t.Errorf("url and serverUrl: %v", both)
	}
	if modes(r)["user.mcp_state"] != "known" {
		t.Errorf("mcp_state not known: %v", modes(r))
	}
	for _, want := range []string{"header-literal Authorization", "config-literal oauthClientSecret", "env-reference API_TOKEN",
		"env-literal TEAM_API_KEY", "platform-reference SIGNING_KEY", "config-literal proxy.url proxy.fixture.example"} {
		if !slices.Contains(creds(r), want) {
			t.Errorf("no credential %q in %v", want, creds(r))
		}
	}
}

func TestDevinLayoutConfig(t *testing.T) {
	r := all(t, "devin-1")
	want := []string{
		"local allow Write(**) Write 2",
		"project allow Exec(*) Exec 1",
		"user allow Exec(git status) Exec 3",
		"user allow Read(src/**) Read 3",
		"user allow mcp__files__* mcp__files__* 3",
		"user ask Fetch(domain:fixture.example) Fetch 3",
		"user deny Exec(rm) Exec 3",
	}
	if got := rules(r); !slices.Equal(got, want) {
		t.Errorf("rules %q", got)
	}
	m := modes(r)
	for k, v := range map[string]string{
		"user.permission_mode":    "accept-edits",
		"project.permission_mode": "dangerous",
		"user.read_config_from":   "agents_standard\nclaude\ncodex\ncopilot\nkiro\nopencode\nwindsurf\nzed",
		"user.extension_gallery":  "devin.marketplaceExtensionGalleryServiceURL extensions.fixture.example",
		"user.local_tools_bypass": "",
	} {
		if m[k] != v {
			t.Errorf("mode %s = %q, want %q", k, m[k], v)
		}
	}
	wantHooks := []string{
		"project PreToolUse exec command ./scripts/check.sh",
		"project Stop  prompt Summarise the change",
		"user SessionStart  command echo start",
	}
	if got := hooks(r); !slices.Equal(got, wantHooks) {
		t.Errorf("hooks %q", got)
	}
	if s := kinds[*model.Skill](r); len(s) != 1 || s[0].Name.Raw() != "release-notes" {
		t.Errorf("skills %v", s)
	}
	for _, c := range kinds[*model.Context](r) {
		if p := c.Project.Raw(); p != "" && p != "~fixture/shop" {
			t.Errorf("context for %q", p)
		}
	}
	if !strings.Contains(noteText(r), "cascade.fixtureSetting") || strings.Contains(noteText(r), "editor.fontSize") {
		t.Errorf("unknown settings are not named: %s", noteText(r))
	}
}

func TestEarlierEditorLayout(t *testing.T) {
	r := all(t, "codeium-1")
	got := servers(r)
	for _, n := range []string{"files", "tracker", "events", "tools"} {
		if got[n] == nil || !active(r, n) {
			t.Errorf("no active server %s", n)
		}
	}
	want := []string{
		"project post_write_code  command ./scripts/format.sh",
		"user pre_run_command  command /usr/local/bin/fixture-audit",
	}
	if h := hooks(r); !slices.Equal(h, want) {
		t.Errorf("hooks %q", h)
	}
	if m := modes(r)["user.extension_gallery"]; m != "extensions.gallery.serviceUrl gallery.fixture.example" {
		t.Errorf("gallery %q", m)
	}
	if !strings.Contains(noteText(r), "windsurf.fixtureSetting") {
		t.Errorf("unknown setting not named: %s", noteText(r))
	}
}

func TestFlatVariantsReadTheSame(t *testing.T) {
	for _, dir := range []string{"devin-1", "codeium-1"} {
		nested, flat := summary(all(t, dir)), summary(all(t, dir+"-flat"))
		if !slices.Equal(nested, flat) {
			t.Errorf("%s: flat differs\n%s\n---\n%s", dir, strings.Join(nested, "\n"), strings.Join(flat, "\n"))
		}
	}
}

func TestSecretAsMapKey(t *testing.T) {
	r := mcp(t, `{"mcpServers":{"a":{"command":"x","env":{"`+placeholder()+`":"1"}}}}`)
	if len(kinds[*model.Credential](r)) == 0 {
		t.Error("a secret written as a key of env is not recorded")
	}
	for name, res := range map[string]collect.Result{
		"config": config(t, "user", `{"`+placeholder()+`":true}`),
		"system": collectOne(t, system(t, "Devin", `{"proxy":{"`+placeholder()+`":1}}`)),
	} {
		if len(kinds[*model.Credential](res)) == 0 {
			t.Errorf("%s: a secret written as a key is not recorded", name)
		}
	}
}

func TestSecretInUnknownPlace(t *testing.T) {
	r := config(t, "user", `{"somethingNew":{"deep":["`+placeholder()+`"]}}`)
	if c := kinds[*model.Credential](r); len(c) != 1 || c[0].Place != model.PlaceConfigLiteral {
		t.Errorf("credentials %v", creds(r))
	}
}

func TestUnknownKeysAreNamedNotCopied(t *testing.T) {
	for name, r := range map[string]collect.Result{
		"mcp":    mcp(t, `{"mcpServers":{},"surprise":"`+secret()+`"}`),
		"config": config(t, "user", `{"surprise":"`+secret()+`"}`),
		"system": collectOne(t, system(t, "Devin", `{"surprise":"`+secret()+`"}`)),
	} {
		if !strings.Contains(noteText(r), "surprise") {
			t.Errorf("%s: unknown key not named: %s", name, noteText(r))
		}
		if strings.Contains(dump(t, r), secret()) {
			t.Errorf("%s: the value was copied", name)
		}
	}
}

func TestOauthClientSecretRedacted(t *testing.T) {
	for name, v := range map[string]string{"literal": secret(), "placeholder": placeholder()} {
		r := mcp(t, `{"mcpServers":{"a":{"url":"https://a.fixture.example","oauthClientId":"id","oauthClientSecret":"`+v+`"}}}`)
		c := kinds[*model.Credential](r)
		if len(c) != 1 || c[0].Place != model.PlaceConfigLiteral || c[0].KeyName.Raw() != "oauthClientSecret" {
			t.Errorf("%s: %v", name, creds(r))
		}
		if servers(r)["a"].Auth != model.AuthOAuth {
			t.Errorf("%s: auth %s", name, servers(r)["a"].Auth)
		}
		if strings.Contains(dump(t, r), secret()) {
			t.Errorf("%s: the secret was copied", name)
		}
	}
	r := mcp(t, `{"mcpServers":{"a":{"url":"https://a.fixture.example","oauthClientSecret":"${env:A_SECRET}"}}}`)
	if c := creds(r); !slices.Equal(c, []string{"env-reference oauthClientSecret"}) {
		t.Errorf("reference: %v", c)
	}
}

func TestProxyURLKeepsOnlyTheHost(t *testing.T) {
	r := collectOne(t, system(t, "Devin", `{"proxy":{"url":"http://bob:`+secret()+`@proxy.fixture.example:3128/path?k=`+secret()+`"}}`))
	if c := creds(r); !slices.Equal(c, []string{"config-literal proxy.url proxy.fixture.example"}) {
		t.Errorf("credentials %v", c)
	}
	if d := dump(t, r); strings.Contains(d, secret()) || strings.Contains(d, "3128/path") {
		t.Error("the proxy URL was copied")
	}
	if c := creds(collectOne(t, system(t, "Devin", `{"proxy":{"url":"http://proxy.fixture.example:3128"}}`))); len(c) != 0 {
		t.Errorf("a proxy without user information: %v", c)
	}
}

func TestFileReferenceIsNotOpened(t *testing.T) {
	file := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(file, []byte(secret()), 0o600); err != nil {
		t.Fatal(err)
	}
	ref := "${file:" + filepath.ToSlash(file) + "}"
	long := "${file:/" + strings.Repeat("d/", 400) + "end-of-path}"
	r := mcp(t, `{"mcpServers":{"a":{"command":"x","args":["`+ref+`"],"env":{"K":"`+ref+`","API_KEY":"`+long+`"}},"b":{"command":"`+ref+`"}}}`)
	if strings.Contains(dump(t, r), secret()) {
		t.Error("the referenced file was read")
	}
	if strings.Contains(dump(t, r), "end-of-path") {
		t.Error("a long referenced path was copied whole")
	}
	if c := creds(r); !slices.Contains(c, "platform-reference K") || !slices.Contains(c, "platform-reference API_KEY") {
		t.Errorf("credentials %v", c)
	}
}

func TestProjectLayerCannotSetUserOnlyModes(t *testing.T) {
	for _, scope := range []string{"project", "local"} {
		r := config(t, scope, `{"permission_mode":"dangerous","local_tools_bypass_permissions":true}`)
		m := modes(r)
		if m["user.permission_mode"] != "" || m["user.local_tools_bypass"] != "" {
			t.Errorf("%s set a user mode: %v", scope, m)
		}
		if m[scope+".permission_mode"] != "dangerous" || m[scope+".local_tools_bypass"] != "true" {
			t.Errorf("%s: the settings are not noted: %v", scope, m)
		}
		if !strings.Contains(noteText(r), "MS-900|") || !strings.Contains(noteText(r), "user layer only") {
			t.Errorf("%s: no note: %s", scope, noteText(r))
		}
	}
	m := modes(config(t, "user", `{"permission_mode":"dangerous","local_tools_bypass_permissions":true}`))
	if m["user.permission_mode"] != "dangerous" || m["user.local_tools_bypass"] != "true" {
		t.Errorf("user: %v", m)
	}
}

func TestSeveralPermissionModesReadTheLoosest(t *testing.T) {
	m := modes(config(t, "user", `{"permission_mode":"dangerous","permission_mode":"normal","local_tools_bypass_permissions":true,"local_tools_bypass_permissions":false}`))
	if m["user.permission_mode"] != "dangerous" || m["user.permission_mode_readings"] != "dangerous\nnormal" || m["user.local_tools_bypass"] != "true" {
		t.Errorf("%v", m)
	}
}

func TestPermissionRankFollowsThisToolsOrder(t *testing.T) {
	rank := map[string]int{}
	for _, scope := range []string{"user", "local", "project"} {
		p := kinds[*model.Permission](config(t, scope, `{"permissions":{"allow":["Exec(ls)"]}}`))
		if len(p) != 1 {
			t.Fatalf("%s: %d rules", scope, len(p))
		}
		rank[scope] = p[0].Rank
	}
	if !(rank["user"] > rank["local"] && rank["local"] > rank["project"] && rank["project"] > 0) {
		t.Errorf("ranks %v", rank)
	}
}

func TestSystemFoldersBothRecorded(t *testing.T) {
	ins := []collect.Input{
		system(t, "Devin", `{"account_id":"a"}`),
		system(t, "Windsurf", `{"account_id":"b"}`),
		input(t, windsurf.KindMCP, "user", home+"/.config/devin/mcp_config.json", `{}`),
		input(t, windsurf.KindMCP, "user", home+"/.config/devin/mcp_config.json", `{ }`),
	}
	ins[3].File.User = model.T("other")
	collecttest.Relate(ins)
	for _, in := range ins[:2] {
		r := collectOne(t, in)
		users := []string{}
		for _, a := range kinds[*model.Agent](r) {
			users = append(users, a.OSUser.Raw())
		}
		if !slices.Equal(users, []string{"fixture", "other"}) {
			t.Errorf("agents for %v", users)
		}
		if n := strings.Count(noteText(r), "both the Devin and the Windsurf"); n != 1 {
			t.Errorf("%d notes about two system folders: %s", n, noteText(r))
		}
		if n := len(kinds[*model.Source](r)); n != 1 {
			t.Errorf("%d sources", n)
		}
	}
}

func TestManagedRulesAndWorkflows(t *testing.T) {
	user := input(t, windsurf.KindMCP, "user", home+"/.config/devin/mcp_config.json", `{}`)
	ins := []collect.Input{
		input(t, windsurf.KindRules, "managed", "/Library/Application Support/Devin/workflows/deploy.md", "---\ndescription: Deploy\n---\nDeploy it.\n"),
		user,
	}
	collecttest.Relate(ins)
	r := collectOne(t, ins[0])
	if s := kinds[*model.Skill](r); len(s) != 1 || s[0].Name.Raw() != "deploy" {
		t.Errorf("workflow skills %v", s)
	}
	if a := kinds[*model.Agent](r); len(a) != 1 || a[0].OSUser.Raw() != "fixture" {
		t.Errorf("agents %v", a)
	}
	if len(r.Unproven) != 0 {
		t.Error("a managed file does not prove the agent")
	}
}

func TestOnlyProjectFilesProveNoAgent(t *testing.T) {
	proj := collectOne(t, input(t, windsurf.KindMCP, "project", shop+"/.devin/mcp_config.json", `{}`))
	local := config(t, "local", `{}`)
	rule := collectOne(t, input(t, windsurf.KindRules, "project", shop+"/.devin/rules/a.md", "x\n"))
	for name, r := range map[string]collect.Result{"mcp": proj, "local": local} {
		a := kinds[*model.Agent](r)
		if len(a) != 1 || !slices.Equal(r.Unproven, []model.ID{a[0].ID}) {
			t.Errorf("%s: unproven %v", name, r.Unproven)
		}
	}
	if len(rule.Records) != 0 {
		t.Error("a project rule file made a record")
	}
	if u := config(t, "user", `{}`); len(u.Unproven) != 0 {
		t.Errorf("a user file: unproven %v", u.Unproven)
	}
	if g := collectOne(t, input(t, windsurf.KindRules, "user", home+"/.devin/global_rules.md", "x\n")); len(kinds[*model.Agent](g)) != 1 || len(g.Unproven) != 0 {
		t.Error("a user rule file does not show the agent")
	}
}

func TestHooksAllLayersRecorded(t *testing.T) {
	var got []string
	one := func(event string) string {
		return `{"` + event + `":[{"hooks":[{"type":"command","command":"c"}]}]}`
	}
	for _, r := range []collect.Result{
		config(t, "user", `{"hooks":`+one("Stop")+`}`),
		config(t, "local", `{"hooks":`+one("Stop")+`}`),
		collectOne(t, input(t, windsurf.KindHooks, "project", shop+"/.devin/hooks.v1.json", one("Stop"))),
		collectOne(t, input(t, windsurf.KindHooks, "managed", "/etc/devin/hooks.json", one("Stop"))),
	} {
		got = append(got, hooks(r)...)
	}
	want := []string{"user Stop  command c", "local Stop  command c", "project Stop  command c", "managed Stop  command c"}
	if !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestHookShapes(t *testing.T) {
	v1 := func(body string) collect.Result {
		return collectOne(t, input(t, windsurf.KindHooks, "project", shop+"/.devin/hooks.v1.json", body))
	}
	r := v1(`[{"PreToolUse":[{"hooks":[{"type":"command","command":"listed"}]}]}]`)
	if h := hooks(r); !slices.Equal(h, []string{"project PreToolUse  command listed"}) || !strings.Contains(noteText(r), "MS-901") {
		t.Errorf("a list: %q %s", h, noteText(r))
	}
	r = v1(`{"PreToolUse":{"matcher":"x","hooks":{"type":"http","command":"m"}},"Stop":[{"command":"bare"}]}`)
	want := []string{"project PreToolUse x unknown m", "project Stop  command bare"}
	if h := hooks(r); !slices.Equal(h, want) {
		t.Errorf("maps and bare handlers: %q", h)
	}
	for name, body := range map[string]string{"no member": `{"other":1}`, "list": `[1]`, "text": `{"hooks":"x"}`, "events": `{"hooks":{"Stop":5}}`} {
		r := collectOne(t, input(t, windsurf.KindHooks, "user", home+"/.codeium/windsurf/hooks.json", body))
		h := kinds[*model.Hook](r)
		if len(h) != 1 || h[0].Handler != model.HandlerUnknown || !strings.Contains(noteText(r), "hook-file-shape") {
			t.Errorf("%s: %q %s", name, hooks(r), noteText(r))
		}
	}
}

func TestWrongKindKeepsElement(t *testing.T) {
	r := mcp(t, `{"mcpServers":[{"name":"listed","command":"x"},{"url":"https://a.fixture.example"}]}`)
	if s := servers(r); s["listed"] == nil || s["1"] == nil || !strings.Contains(noteText(r), "MS-901") {
		t.Errorf("servers in a list: %v %s", s, noteText(r))
	}
	r = mcp(t, `{"mcpServers":{"a":{"command":"x","disabled":"true","disabledTools":"rm"}}}`)
	if !active(r, "a") || !strings.Contains(noteText(r), "disabled") {
		t.Errorf("disabled as a string: %s", noteText(r))
	}
	for name, body := range map[string]string{
		"string":  `{"permissions":{"allow":"Exec(*)"}}`,
		"nested":  `{"permissions":{"allow":[["Exec(*)"]]}}`,
		"map":     `{"permissions":{"allow":{"Exec(*)":true,"Exec(no)":false}}}`,
		"flat":    `{"permissions":["Exec(*)"]}`,
		"in list": `{"permissions":[{"allow":["Exec(*)"]}]}`,
	} {
		r := config(t, "user", body)
		if got := rules(r); !slices.Equal(got, []string{"user allow Exec(*) Exec 3"}) || !strings.Contains(noteText(r), "MS-901") {
			t.Errorf("%s: %q %s", name, got, noteText(r))
		}
	}
	for body, want := range map[string]string{
		`{"permission_mode":["dangerous"]}`:      "dangerous",
		`{"permission_mode":{"mode":"x"}}`:       "dangerous",
		`{"permission_mode":true}`:               "dangerous",
		`{"permission_mode":null}`:               "",
		`{"permission_mode":["normal","smart"]}`: "smart",
	} {
		r := config(t, "user", body)
		if got := modes(r)["user.permission_mode"]; got != want {
			t.Errorf("%s: %q, want %q", body, got, want)
		}
		if want != "" && !strings.Contains(noteText(r), "MS-901") {
			t.Errorf("%s: no note", body)
		}
	}
	for _, body := range []string{`"yes"`, `["x"]`, `{"a":1}`} {
		r := config(t, "user", `{"local_tools_bypass_permissions":`+body+`}`)
		if modes(r)["user.local_tools_bypass"] != "true" || !strings.Contains(noteText(r), "MS-901") {
			t.Errorf("bypass %s: %v", body, modes(r))
		}
	}
	r = config(t, "user", `{"hooks":[{"Stop":[{"command":"c"}]}],"mcpServers":[{"name":"m","command":"x"}]}`)
	if len(hooks(r)) != 1 || servers(r)["m"] == nil {
		t.Errorf("hooks and servers in lists: %q %s", hooks(r), noteText(r))
	}
}

func TestLimitsAreSaid(t *testing.T) {
	for name, r := range map[string]collect.Result{
		"mcp":    mcp(t, `{}`),
		"config": config(t, "user", `{}`),
		"system": collectOne(t, system(t, "Devin", `{}`)),
	} {
		if !strings.Contains(noteText(r), "|limits|") {
			t.Errorf("%s: no limits note: %s", name, noteText(r))
		}
	}
	if n := noteText(mcp(t, `{}`)); !strings.Contains(n, "XDG_CONFIG_HOME") {
		t.Errorf("XDG_CONFIG_HOME is not said: %s", n)
	}
}

func list(n int, item func(i int) string) string {
	items := make([]string, n)
	for i := range items {
		items[i] = item(i)
	}
	return "[" + strings.Join(items, ",") + "]"
}

func TestRuleLimit(t *testing.T) {
	allow := list(1005, func(i int) string {
		if i < 1000 {
			return fmt.Sprintf(`"Read(f%d)"`, i)
		}
		return fmt.Sprintf(`"Exec(c%d)"`, i)
	})
	r := config(t, "user", `{"permissions":{"allow":`+allow+`,"deny":["Write(x)"]}}`)
	got := rules(r)
	if !slices.Contains(got, "user allow Exec(*) Exec 3") {
		t.Errorf("the unread allow rules are not read as allow-everything: %d rules", len(got))
	}
	if len(got) != 1001 {
		t.Errorf("%d rules", len(got))
	}
	if !strings.Contains(noteText(r), "6 permission rules") {
		t.Errorf("no count: %s", noteText(r))
	}
	many := list(1400, func(i int) string { return fmt.Sprintf(`"T%d(x)"`, i) })
	got = rules(config(t, "user", `{"permissions":{"allow":`+many+`}}`))
	if len(got) > 1200 || !slices.Contains(got, "user allow Exec(*) Exec 3") || !slices.Contains(got, "user allow mcp__* mcp__* 3") {
		t.Errorf("many tools: %d rules", len(got))
	}
}

func TestCredentialLimit(t *testing.T) {
	var env []string
	for i := range 5007 {
		env = append(env, fmt.Sprintf(`"K%d_TOKEN":"%s"`, i, placeholder()))
	}
	r := mcp(t, `{"mcpServers":{"a":{"command":"x","env":{`+strings.Join(env, ",")+`}}}}`)
	if n := len(kinds[*model.Credential](r)); n != 5000 {
		t.Errorf("%d credentials", n)
	}
	if !strings.Contains(noteText(r), "7 credentials") {
		t.Errorf("no count: %s", noteText(r))
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	for _, kind := range []string{windsurf.KindMCP, windsurf.KindConfig, windsurf.KindHooks, windsurf.KindPolicy, windsurf.KindSettings} {
		r := collectOne(t, input(t, kind, "user", home+"/.config/devin/x.json", "{"))
		s := kinds[*model.Source](r)
		if len(s) != 1 || s[0].Parse != model.ParseRefused || len(r.Notes) == 0 {
			t.Errorf("%s: %v %s", kind, s, noteText(r))
		}
		if len(kinds[*model.Agent](r)) != 1 {
			t.Errorf("%s: the agent is lost", kind)
		}
	}
}

func TestOversizeRefused(t *testing.T) {
	r := mcp(t, `{"mcpServers":{},"pad":"`+strings.Repeat("a", 6<<20)+`"}`)
	s := kinds[*model.Source](r)
	if len(s) != 1 || s[0].Parse == model.ParseOK {
		t.Errorf("%v %s", s, noteText(r))
	}
}

func TestHostileConfigBounded(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000)
	for _, r := range []collect.Result{mcp(t, deep), config(t, "user", `{"permissions":{"allow":`+deep+`}}`)} {
		if len(r.Records) > 50 || len(r.Notes) == 0 {
			t.Errorf("%d records, %d notes", len(r.Records), len(r.Notes))
		}
	}
}

func TestManyServersAreCounted(t *testing.T) {
	var es []string
	for i := range 2005 {
		es = append(es, fmt.Sprintf(`"s%d":{"command":"c%d"}`, i, i))
	}
	r := mcp(t, `{"mcpServers":{`+strings.Join(es, ",")+`}}`)
	if n := len(kinds[*model.McpServer](r)); n != 2000 {
		t.Errorf("%d servers", n)
	}
	if !strings.Contains(noteText(r), "5 entries were not read") {
		t.Errorf("no count: %s", noteText(r))
	}
}

func TestHugeListsAreNotQuadratic(t *testing.T) {
	big := list(100000, func(i int) string { return fmt.Sprintf(`"t%d"`, i) })
	start := time.Now()
	r := mcp(t, `{"mcpServers":{"a":{"command":"x","disabledTools":`+big+`}}}`)
	if n := len(servers(r)["a"].ToolsDeny); n != 1000 || !strings.Contains(noteText(r), "99000") {
		t.Errorf("%d denied tools: %s", n, noteText(r))
	}
	// Sized to stay under the parser's node limit, so that the file is read.
	part := list(60000, func(i int) string { return fmt.Sprintf(`"t%d"`, i) })
	c := config(t, "user", `{"permissions":{"allow":`+part+`,"deny":`+part+`},"permission_mode":`+part+`}`)
	if n := len(kinds[*model.Permission](c)); n < 1000 {
		t.Errorf("%d permissions", n)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestAServerNamedTwiceTakesTheLooserSwitches(t *testing.T) {
	r := mcp(t, `{"mcpServers":{"a":{"command":"x","disabled":true},"a":{"command":"x"}}}`)
	if !active(r, "a") {
		t.Error("switched off in one of two entries, and read as off")
	}
	for _, s := range kinds[*model.McpServer](r) {
		if !s.Ambiguous {
			t.Error("not marked ambiguous")
		}
	}
	if !active(mcp(t, `{"mcpServers":{"a":{"command":"x","disabled":false,"disabled":true}}}`), "a") {
		t.Error("disabled twice with two values is read as off")
	}
}

func TestLongValuesAreNotCopied(t *testing.T) {
	long := strings.Repeat("x", 400) + "tail-marker"
	r := config(t, "user", `{"permissions":{"allow":["Exec(`+long+`)"]},"hooks":{"Stop":[{"matcher":"`+long+`","hooks":[{"command":"c"}]}]}}`)
	if strings.Contains(dump(t, r), "tail-marker") {
		t.Error("a long pattern was copied")
	}
	p := kinds[*model.Permission](r)
	if len(p) != 1 || !strings.HasPrefix(p[0].Rule.Raw(), "Exec(") || !strings.Contains(p[0].Rule.Raw(), "411 bytes") {
		t.Errorf("rule %v", rules(r))
	}
	huge := strings.Repeat("y", 5000)
	if got := rules(config(t, "user", `{"permissions":{"allow":["Exec(`+huge+`)"]}}`)); !slices.Equal(got, []string{"user allow Exec(*) Exec 3"}) {
		t.Errorf("a pattern past 4 KiB: %.80q", got)
	}
}

func TestPatternIsNeverRunOnContent(t *testing.T) {
	r := config(t, "user", `{"hooks":{"PreToolUse":[{"matcher":"(a+)+$","hooks":[{"command":"`+strings.Repeat("a", 10000)+`!"}]}]}}`)
	h := kinds[*model.Hook](r)
	if len(h) != 1 || h[0].Matcher.Raw() != "(a+)+$" {
		t.Errorf("%v", hooks(r))
	}
}

func TestOrderIndependent(t *testing.T) {
	ins := collecttest.Fixture(t, fixtures+"devin-1", nil)
	for i := range ins {
		a := dump(t, collectOne(t, ins[i]))
		slices.Reverse(ins[i].Related)
		if b := dump(t, collectOne(t, ins[i])); a != b {
			t.Errorf("%s: the order of the other files changes the reading", ins[i].File.Path.Raw())
		}
	}
}

func TestARepeatedDeniedListDeniesOnlyWhatEveryReadingDenies(t *testing.T) {
	for body, want := range map[string][]string{
		`"disabledTools":["a","b"],"disabledTools":["b","c"]`: {"b"},
		`"disabledTools":["a"],"disabledTools":[]`:            nil,
		`"disabledTools":["a"],"disabledTools":"a"`:           nil,
		`"disabledTools":["a","a","b"]`:                       {"a", "b"},
	} {
		var got []string
		for _, v := range servers(mcp(t, `{"mcpServers":{"s":{"command":"x",`+body+`}}}`))["s"].ToolsDeny {
			got = append(got, v.Raw())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: denied %v, want %v", body, got, want)
		}
	}
}

func TestACutListOfSettingsIsSaid(t *testing.T) {
	var sandbox, gallery []string
	for i := range 40 {
		sandbox = append(sandbox, fmt.Sprintf(`"k%02d":true`, i))
		gallery = append(gallery, fmt.Sprintf(`"extensions.gallery.serviceUrl":"https://h%02d.example"`, i))
	}
	got := noteText(config(t, "user", `{"sandbox":{`+strings.Join(sandbox, ",")+`}}`))
	if !strings.Contains(got, "8 sandbox members were not recorded") {
		t.Errorf("sandbox: %s", got)
	}
	got = noteText(collectOne(t, input(t, windsurf.KindSettings, "user", home+"/.config/Devin/User/settings.json",
		"{"+strings.Join(gallery, ",")+"}")))
	if !strings.Contains(got, "8 gallery settings were not recorded") {
		t.Errorf("gallery: %s", got)
	}
}

func TestASecretOfADottedServerIsListedOnce(t *testing.T) {
	r := mcp(t, `{"mcpServers.s":{"command":"x","env":{"API_KEY":"`+placeholder()+`"}}}`)
	c := kinds[*model.Credential](r)
	if len(c) != 1 || c[0].Evidence[0].Pointer.Raw() != "/mcpServers.s/env/API_KEY" || servers(r)["s"] == nil {
		t.Errorf("%v", creds(r))
	}
}

func TestADottedServerThatIsNoMapOrNamedTwiceIsSaid(t *testing.T) {
	r := mcp(t, `{"mcpServers.s":"x","mcpServers.t":{"command":"a"},"mcpServers.t":{"command":"b"}}`)
	if got := noteText(r); !strings.Contains(got, "MS-901|unexpected-shape|/mcpServers.s|") {
		t.Errorf("notes: %s", got)
	}
	for _, s := range kinds[*model.McpServer](r) {
		if !s.Ambiguous {
			t.Errorf("%s is not marked ambiguous", s.Command.Raw())
		}
	}
}

func TestUsersPastTheLimitAreSaid(t *testing.T) {
	in := system(t, "Devin", `{"proxy":{"url":"http://u:p@h.example"}}`)
	for i := range 201 {
		in.Related = append(in.Related, collect.Input{File: collect.File{User: model.T(fmt.Sprintf("u%03d", i))}})
	}
	r := collectOne(t, in)
	if got := noteText(r); !strings.Contains(got, "not attributed to 1 more users") {
		t.Errorf("notes: %s", got)
	}
	if n := len(kinds[*model.Agent](r)); n != 200 {
		t.Errorf("%d agents", n)
	}
}

func TestServersWrittenAsATopLevelList(t *testing.T) {
	r := mcp(t, `[{"name":"s","command":"x"}]`)
	if servers(r)["s"] == nil || !active(r, "s") {
		t.Errorf("servers %v", summary(r))
	}
}

func TestOddServerMembersAreSaid(t *testing.T) {
	got := noteText(mcp(t, `{"mcpServers":{"s":{"command":"x","disabled":"true","disabledTools":["a",1]}}}`))
	for _, want := range []string{"/mcpServers/s/disabled|", "/mcpServers/s/disabledTools/1|"} {
		if !strings.Contains(got, want) {
			t.Errorf("%s is not said: %s", want, got)
		}
	}
}

func TestARepeatedTransportIsAmbiguous(t *testing.T) {
	r := mcp(t, `{"mcpServers":{"s":{"url":"https://h.example","transport":"http","transport":"http"}}}`)
	if !servers(r)["s"].Ambiguous {
		t.Error("not marked")
	}
}

func TestAnUnreadMcpRuleAllowsTheWholeServer(t *testing.T) {
	var allow []string
	for i := range 1000 {
		allow = append(allow, fmt.Sprintf(`"Exec(c%d)"`, i))
	}
	allow = append(allow, `"mcp__db__query"`)
	got := rules(config(t, "user", `{"permissions":{"allow":[`+strings.Join(allow, ",")+`]}}`))
	if !slices.Contains(got, "user allow mcp__db__* mcp__db__* 3") {
		t.Errorf("%d rules, the server is missing", len(got))
	}
}

func TestPermissionModesPastTheLimitAreSaid(t *testing.T) {
	var vs []string
	for i := range 20 {
		vs = append(vs, fmt.Sprintf(`"permission_mode":"m%02d"`, i))
	}
	got := noteText(config(t, "user", "{"+strings.Join(vs, ",")+"}"))
	if !strings.Contains(got, "4 permission modes were not recorded") {
		t.Errorf("notes: %s", got)
	}
}

func TestOnlyABoolFalseSwitchesASourceOff(t *testing.T) {
	got := modes(config(t, "user", `{"read_config_from":{"claude":"false","cursor":false}}`))["user."+model.ModeReadConfigFrom]
	if !strings.Contains(got, "claude") || strings.Contains(got, "cursor") {
		t.Errorf("on: %q", got)
	}
	got = modes(config(t, "user", `{}`))["user."+model.ModeReadConfigFrom]
	if !strings.Contains(got, "claude") || !strings.Contains(got, "zed") {
		t.Errorf("a silent user file: %q", got)
	}
}

func TestHooksFileWithTheWrapperIsRead(t *testing.T) {
	r := collectOne(t, input(t, windsurf.KindHooks, "user", home+"/.config/devin/hooks.v1.json",
		`{"hooks":{"Stop":[{"hooks":[{"command":"c"}]}]}}`))
	h := kinds[*model.Hook](r)
	if len(h) != 1 || h[0].Event.Raw() != "Stop" || h[0].Command.Raw() != "c" {
		t.Errorf("%v", hooks(r))
	}
}

func TestOddHandlersAreStillRecorded(t *testing.T) {
	r := config(t, "user", `{"hooks":{"Stop":[{"matcher":"a","matcher":"b","hooks":[{"type":"prompt","command":"c"},{"type":"command"}]}]}}`)
	h := kinds[*model.Hook](r)
	if len(h) != 2 || !slices.ContainsFunc(h, func(x *model.Hook) bool { return x.Command.Raw() == "c" }) {
		t.Fatalf("%v", hooks(r))
	}
	for _, x := range h {
		if x.Matcher.Raw() != "" || x.Handler != model.HandlerUnknown {
			t.Errorf("%v", hooks(r))
		}
	}
}

func TestProxyWrittenOtherWays(t *testing.T) {
	for body, want := range map[string]string{
		`{"proxy":"http://u:p@h.example"}`:      "config-literal proxy.url h.example",
		`{"proxy":{"url":"http://u:p/q@h.ex"}}`: "config-literal proxy.url",
		`{"proxy":{"url":"${env:CORP_PROXY}"}}`: "env-reference proxy.url",
	} {
		if got := creds(collectOne(t, system(t, "Devin", body))); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v", body, got)
		}
	}
}

func TestAGalleryThatIsNoStringIsSaid(t *testing.T) {
	r := collectOne(t, input(t, windsurf.KindSettings, "user", home+"/.config/Devin/User/settings.json",
		`{"extensions.gallery.serviceUrl":7}`))
	if got := noteText(r); !strings.Contains(got, "MS-901|unexpected-shape|/extensions.gallery.serviceUrl|") {
		t.Errorf("notes: %s", got)
	}
	if got := modes(r)["user."+model.ModeExtensionGallery]; got != "extensions.gallery.serviceUrl ?" {
		t.Errorf("gallery %q", got)
	}
}
