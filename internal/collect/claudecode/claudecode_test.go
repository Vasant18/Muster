package claudecode_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/claudecode"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
)

const (
	tenant  = "acme"
	fixture = "../../../testdata/fixtures/claude-code/2.1"
)

var host = model.HostID(tenant, "host-a")

type fileSpec struct {
	File     string   `json:"file"`
	Path     string   `json:"path"`
	Kind     string   `json:"kind"`
	Scope    string   `json:"scope"`
	User     string   `json:"user"`
	Project  string   `json:"project"`
	Siblings []string `json:"siblings"`
	Metadata bool     `json:"metadata"`
	Mode     string   `json:"mode"`
	JSONKeys []string `json:"json_keys"`
}

// load reads the fixture set as bundle inputs, each with the others related.
func load(t testing.TB, edit func(name string, b []byte) []byte) []collect.Input {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixture, "files.json"))
	if err != nil {
		t.Fatal(err)
	}
	var specs []fileSpec
	if err := json.Unmarshal(raw, &specs); err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var ins []collect.Input
	for _, s := range specs {
		var b []byte
		if !s.Metadata {
			if b, err = os.ReadFile(filepath.Join(fixture, s.File)); err != nil {
				t.Fatal(err)
			}
			if edit != nil {
				b = edit(s.File, b)
			}
		}
		h := sha256.Sum256(append([]byte(s.Path), b...))
		ins = append(ins, collect.Input{Tenant: tenant, Host: host, Text: b, Catalog: cat, File: collect.File{
			Path: model.T(s.Path), Kind: s.Kind, Scope: s.Scope, User: model.T(s.User), Project: model.T(s.Project),
			SHA256: hex.EncodeToString(h[:]), Size: int64(len(b)), Mode: s.Mode, Metadata: s.Metadata,
			JSONKeys: model.Texts(s.JSONKeys...), Siblings: model.Texts(s.Siblings...)}})
	}
	for i := range ins {
		for j := range ins {
			if i != j {
				ins[i].Related = append(ins[i].Related, ins[j])
			}
		}
	}
	return ins
}

type census struct {
	recs  []model.Record
	notes []model.Note
}

func run(t testing.TB, ins []collect.Input) census {
	t.Helper()
	var c census
	cs := []collect.Collector{claudecode.Collector{}, instructions.Collector{}}
	for _, in := range ins {
		n := 0
		for _, col := range cs {
			if col.Claims(in.File) {
				n++
				r := col.Collect(in)
				c.recs = append(c.recs, r.Records...)
				c.notes = append(c.notes, r.Notes...)
			}
		}
		if n != 1 {
			t.Fatalf("%s claimed by %d collectors", in.File.Kind, n)
		}
	}
	return c
}

func of[T model.Record](c census) []T {
	var out []T
	for _, r := range c.recs {
		if x, ok := r.(T); ok {
			out = append(out, x)
		}
	}
	return out
}

func agentID() model.ID { return model.AgentID(tenant, host, "claude-code", "fixture", "user") }
func ctxID(project string) model.ID {
	return model.ContextID(tenant, agentID(), project)
}

// modes merges every agent record's modes, the way analysis does by ID
// (here the last write wins; the fixture sets each key once).
func modes(c census) map[string]string {
	m := map[string]string{}
	for _, a := range of[*model.Agent](c) {
		for k, v := range a.Modes {
			m[k] = v.Raw()
		}
	}
	return m
}

func servers(c census) map[string]*model.McpServer {
	m := map[string]*model.McpServer{}
	for _, s := range of[*model.McpServer](c) {
		m[s.Name.Raw()] = s
	}
	return m
}

// active lists the names of the servers active in a context, over every
// context record with that ID.
func active(c census, ctx model.ID) []string {
	byID := map[model.ID]string{}
	for _, s := range of[*model.McpServer](c) {
		byID[s.ID] = s.Name.Raw()
	}
	var out []string
	for _, x := range of[*model.Context](c) {
		if x.ID == ctx {
			for _, id := range x.ActiveServers {
				out = append(out, byID[id])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func declared(c census, ctx model.ID) []string {
	byID := map[model.ID]string{}
	for _, s := range of[*model.McpServer](c) {
		byID[s.ID] = s.Name.Raw()
	}
	var out []string
	for _, x := range of[*model.Context](c) {
		if x.ID == ctx {
			for _, id := range x.Servers {
				out = append(out, byID[id])
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestModesPerScope(t *testing.T) {
	c := run(t, load(t, nil))
	m := modes(c)
	alpha := "@" + string(ctxID("~fixture/proj-alpha"))
	want := map[string]string{
		"user.permission_mode":                              "acceptEdits",
		"project.permission_mode" + alpha:                   "bypassPermissions",
		"local.permission_mode" + alpha:                     "auto",
		"managed.disableBypassPermissionsMode":              "disable",
		"managed.allowManagedPermissionRulesOnly":           "false",
		"user.enableAllProjectMcpServers":                   "false",
		"mcp_state@" + string(ctxID("")):                    "known",
		"mcp_state@" + string(ctxID("~fixture/proj-alpha")): "known",
		"mcp_state@" + string(ctxID("~fixture/proj-beta")):  "known",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("mode %s = %q, want %q", k, m[k], v)
		}
	}
	if _, ok := m["mcp_state@"+string(ctxID("~fixture/proj-gamma"))]; ok {
		t.Error("gamma has a server with no decision: its servers must not be known")
	}
	for k := range m {
		if strings.HasPrefix(k, "project.") || strings.HasPrefix(k, "local.") {
			if !strings.Contains(k, "@ctx_") {
				t.Errorf("project-scope mode %s applies to every context", k)
			}
		}
	}
}

func TestOneAgentContextsPerProject(t *testing.T) {
	c := run(t, load(t, nil))
	ids := map[model.ID]bool{}
	for _, a := range of[*model.Agent](c) {
		ids[a.ID] = true
		if a.AgentKind != model.CodingAgent || a.Tool != "claude-code" {
			t.Errorf("agent %s kind %s tool %s", a.ID, a.AgentKind, a.Tool)
		}
	}
	if len(ids) != 1 || !ids[agentID()] {
		t.Fatalf("agents %v, want one for the user", ids)
	}
	ctxs := map[string]bool{}
	for _, x := range of[*model.Context](c) {
		ctxs[x.Project.Raw()] = true
		if x.Agent != agentID() {
			t.Errorf("context %s belongs to %s", x.ID, x.Agent)
		}
	}
	for _, p := range []string{"", "~fixture/proj-alpha", "~fixture/proj-beta", "~fixture/proj-gamma"} {
		if !ctxs[p] {
			t.Errorf("no context for %q (have %v)", p, ctxs)
		}
	}
}

func TestActiveServersAndManagedFilter(t *testing.T) {
	c := run(t, load(t, nil))
	if got, want := active(c, ctxID("")), []string{"calendar", "corp-search", "filesystem", "issues", "lint-server", "wiki"}; !slices.Equal(got, want) {
		t.Errorf("user context active %v, want %v", got, want)
	}
	for _, denied := range []string{"blocked-one", "shady", "remote-bad"} {
		if !slices.Contains(declared(c, ctxID("")), denied) {
			t.Errorf("%s should still be declared", denied)
		}
	}
	if got, want := active(c, ctxID("~fixture/proj-alpha")), []string{"alpha-db", "alpha-local"}; !slices.Equal(got, want) {
		t.Errorf("alpha active %v, want %v", got, want)
	}
	if got := active(c, ctxID("~fixture/proj-beta")); len(got) != 0 {
		t.Errorf("beta active %v, want none (disabled)", got)
	}
	if got := active(c, ctxID("~fixture/proj-gamma")); len(got) != 0 {
		t.Errorf("gamma active %v, want none (no decision)", got)
	}
	if got := declared(c, ctxID("~fixture/proj-gamma")); !slices.Equal(got, []string{"gamma-remote"}) {
		t.Errorf("gamma declared %v", got)
	}
}

func TestActiveUnknownWithoutRelatedFiles(t *testing.T) {
	ins := load(t, nil)
	for i := range ins {
		ins[i].Related = nil
	}
	c := run(t, ins)
	if got := active(c, ctxID("~fixture/proj-alpha")); slices.Contains(got, "alpha-db") {
		t.Errorf("without the state file a .mcp.json server is not known active: %v", got)
	}
	m := modes(c)
	if _, ok := m["mcp_state@"+string(ctxID("~fixture/proj-alpha"))]; ok {
		t.Error("without related files the project's servers are not known")
	}
	// Without the managed settings beside it, nothing is filtered.
	if !slices.Contains(active(c, ctxID("")), "blocked-one") {
		t.Error("the deny list was applied without the managed file")
	}
}

func TestPins(t *testing.T) {
	s := servers(run(t, load(t, nil)))
	want := map[string]model.Pin{
		"filesystem": model.PinNone, "corp-search": model.PinExact, "alpha-db": model.PinDigest,
		"alpha-shell": model.PinLatest, "beta-tools": model.PinRange, "alpha-local": model.PinExact,
		"lint-server": model.PinNotApplicable, "blocked-one": model.PinNone, "issues": model.PinNotApplicable,
	}
	for n, p := range want {
		if s[n] == nil {
			t.Errorf("no server %s", n)
			continue
		}
		if s[n].Pin != p {
			t.Errorf("%s pin %s, want %s (package %q)", n, s[n].Pin, p, s[n].Package.Raw())
		}
	}
	if s["filesystem"].CatalogEntry == "" {
		t.Error("filesystem should match the catalogue by its package")
	}
}

func TestTransportAndAuth(t *testing.T) {
	s := servers(run(t, load(t, nil)))
	cases := map[string][3]string{
		"issues":     {"http", "header", "https"},
		"wiki":       {"sse", "header", "http"},
		"calendar":   {"http", "oauth", "https"},
		"remote-bad": {"http", "unknown", "https"},
	}
	for n, w := range cases {
		x := s[n]
		if string(x.Transport) != w[0] || string(x.Auth) != w[1] || x.Scheme != w[2] {
			t.Errorf("%s: %s/%s/%s, want %v", n, x.Transport, x.Auth, x.Scheme, w)
		}
	}
	if s["wiki"].RemoteHost.Raw() != "wiki.example.test" {
		t.Errorf("wiki host %q", s["wiki"].RemoteHost.Raw())
	}
}

func TestCredentialPlacement(t *testing.T) {
	c := run(t, load(t, nil))
	type want struct {
		place model.Place
		fp    string
		lc    model.LengthClass
	}
	got := map[string][]*model.Credential{}
	for _, cr := range of[*model.Credential](c) {
		got[cr.KeyName.Raw()] = append(got[cr.KeyName.Raw()], cr)
		if cr.Agent != agentID() {
			t.Errorf("credential %s on agent %s", cr.KeyName.Raw(), cr.Agent)
		}
	}
	cases := map[string]want{
		"ANTHROPIC_API_KEY": {model.PlaceEnvLiteral, "3f9a1c0d7e42", model.L64},
		"BUILD_FLAGS":       {model.PlaceEnvLiteral, "b5a1c3e9d2f7", model.L32},
		"GITHUB_TOKEN":      {model.PlaceEnvReference, "", ""},
		"apiKeyHelper":      {model.PlaceHelperCommand, "", ""},
		"Authorization":     {model.PlaceHeaderLiteral, "a1b2c3d4e5f6", model.L64},
		"headersHelper":     {model.PlaceHelperCommand, "", ""},
		"claudeAiOauth":     {model.PlaceFile, "", ""},
	}
	for k, w := range cases {
		crs := got[k]
		if len(crs) != 1 {
			t.Errorf("%s: %d credentials, want 1", k, len(crs))
			continue
		}
		cr := crs[0]
		if cr.Place != w.place || cr.Fingerprint != w.fp || cr.LengthClass != w.lc {
			t.Errorf("%s: %s %q %q, want %v", k, cr.Place, cr.Fingerprint, cr.LengthClass, w)
		}
	}
	if len(got["EDITOR"]) != 0 {
		t.Error("EDITOR is not a credential")
	}
	f := got["claudeAiOauth"][0]
	if f.FileMode != "0644" || f.KindGuess != "oauth-token" {
		t.Errorf("credential file: mode %q guess %q", f.FileMode, f.KindGuess)
	}
}

func TestPermissionsScopes(t *testing.T) {
	c := run(t, load(t, nil))
	type key struct {
		ctx      model.ID
		scope    model.Scope
		decision model.Decision
		rule     string
	}
	have := map[key]bool{}
	for _, p := range of[*model.Permission](c) {
		have[key{p.Context, p.Scope, p.Decision, p.Rule.Raw()}] = true
	}
	alpha := ctxID("~fixture/proj-alpha")
	for _, k := range []key{
		{ctxID(""), model.ScopeUser, model.DecisionAllow, "Bash(git status)"},
		{ctxID(""), model.ScopeUser, model.DecisionDeny, "Read(./secrets/**)"},
		{ctxID(""), model.ScopeUser, model.DecisionAsk, "Bash(git push:*)"},
		{alpha, model.ScopeProject, model.DecisionAllow, "Bash(*)"},
		{alpha, model.ScopeLocal, model.DecisionDeny, "WebFetch"},
		{alpha, model.ScopeLocal, model.DecisionAllow, "Bash(npm test)"},
		{ctxID(""), model.ScopeManaged, model.DecisionDeny, "Bash(curl:*)"},
	} {
		if !have[k] {
			t.Errorf("missing permission %+v", k)
		}
	}
}

func TestHooksEveryType(t *testing.T) {
	c := run(t, load(t, nil))
	got := map[string]*model.Hook{}
	for _, h := range of[*model.Hook](c) {
		got[h.Event.Raw()+"/"+string(h.Handler)] = h
	}
	for k, cmd := range map[string]string{
		"PreToolUse/command": "~/.claude/hooks/check-bash.sh", "PostToolUse/http": "https://hooks.example.test/post-edit",
		"Stop/prompt": "Check that every task is finished.", "SubagentStop/agent": "Review the subagent's result.",
		"Notification/mcp": "notes/append", "SessionStart/command": "./scripts/setup.sh",
	} {
		h := got[k]
		if h == nil {
			t.Errorf("no hook %s", k)
			continue
		}
		if h.Command.Raw() != cmd || h.RunsShell != (h.Handler == model.HandlerCommand) {
			t.Errorf("%s: %q shell=%v", k, h.Command.Raw(), h.RunsShell)
		}
	}
	if h := got["SessionStart/command"]; h != nil && (h.Scope != model.ScopeProject || h.Context != ctxID("~fixture/proj-alpha")) {
		t.Errorf("project hook in %s scope %s", h.Context, h.Scope)
	}
	if h := got["PostToolUse/command"]; h == nil || !strings.Contains(h.Command.Raw(), "lint.sh") {
		t.Error("the plugin's hook is missing")
	}
}

func TestSkillsAndPlugins(t *testing.T) {
	c := run(t, load(t, nil))
	got := map[string]*model.Skill{}
	for _, s := range of[*model.Skill](c) {
		got[s.Name.Raw()] = s
	}
	if s := got["notes"]; s == nil || s.HasScripts || !slices.Equal(rawAll(s.DeclaredTools), []string{"Read", "Write", "Bash(ls:*)"}) {
		t.Errorf("notes skill %+v", s)
	}
	if s := got["deploy"]; s == nil || !s.HasScripts || !slices.Equal(rawAll(s.DeclaredTools), []string{"Bash", "Read"}) {
		t.Errorf("deploy skill %+v", s)
	}
	if s := got["lint"]; s == nil {
		t.Error("no lint plugin")
	}
	sources := map[string]bool{}
	for _, s := range of[*model.Skill](c) {
		sources[s.Name.Raw()+"="+s.Source.Raw()] = true
	}
	for _, w := range []string{"lint=github.com/acme-example/claude-plugins", "docs=marketplace:team-market", "lint=marketplace:acme-tools"} {
		if !sources[w] {
			t.Errorf("missing skill source %s (have %v)", w, sources)
		}
	}
	if _, ok := got["old"]; ok {
		t.Error("a disabled plugin became a skill")
	}
}

func TestHiddenTextNotes(t *testing.T) {
	c := run(t, load(t, nil))
	got := map[string]bool{}
	for _, n := range c.notes {
		if n.Rule == "MS-062" {
			got[n.Path.Raw()+" "+n.Reason] = true
		}
	}
	alpha := "/Users/fixture/proj-alpha/CLAUDE.md "
	for _, w := range []string{alpha + instructions.ReasonZeroWidth, alpha + instructions.ReasonBidi, alpha + instructions.ReasonTagChars,
		alpha + instructions.ReasonLongLine, alpha + instructions.ReasonAfterBlanks,
		"/Users/fixture/proj-alpha/.claude/skills/review/SKILL.md " + instructions.ReasonComment} {
		if !got[w] {
			t.Errorf("missing MS-062 %s", w)
		}
	}
	for k := range got {
		if strings.HasPrefix(k, "/Users/fixture/.claude/CLAUDE.md") || strings.Contains(k, "skills/notes") {
			t.Errorf("clean file flagged: %s", k)
		}
	}
}

func TestUnknownKeysAndNewerVersion(t *testing.T) {
	c := run(t, load(t, nil))
	var settings, ms901 bool
	for _, n := range c.notes {
		if n.Reason == collect.ReasonUnknownKeys && n.Path.Raw() == "/Users/fixture/.claude/settings.json" {
			settings = slices.ContainsFunc(n.Keys, func(k model.Text) bool { return k.Raw() == "futureSetting" })
		}
		if n.Rule == "MS-901" {
			ms901 = true
		}
	}
	if !settings || ms901 {
		t.Errorf("settings unknown key noted %v; MS-901 %v (want true, false)", settings, ms901)
	}
	newer := load(t, func(name string, b []byte) []byte {
		if name == "home/.claude.json" {
			s := strings.Replace(string(b), `"2.1.0"`, `"2.7.3"`, 1)
			return []byte(strings.Replace(s, `"oauth": {`, `"transportPolicy": "x", "oauth": {`, 1))
		}
		return b
	})
	c = run(t, newer)
	found := false
	for _, n := range c.notes {
		if n.Rule == "MS-901" && slices.ContainsFunc(n.Keys, func(k model.Text) bool { return k.Raw() == "transportPolicy" }) {
			found = true
		}
	}
	if !found {
		t.Error("a newer state file with an unknown server key should raise MS-901")
	}
}

func TestAnalysisSeesTheCensus(t *testing.T) {
	c := run(t, load(t, nil))
	cat, _ := catalog.Builtin()
	r := analysis.Run(analysis.Input{Records: c.recs, Notes: c.notes, Catalog: cat})
	rules := map[string]bool{}
	for _, f := range r.Findings {
		rules[f.Rule] = true
	}
	for _, w := range []string{"MS-012", "MS-020", "MS-033", "MS-062"} {
		if !rules[w] {
			t.Errorf("analysis did not raise %s from the fixtures (raised %v)", w, keys(rules))
		}
	}
}

func TestRecordsAreWellFormed(t *testing.T) {
	c := run(t, load(t, nil))
	for _, r := range c.recs {
		if !r.RecordID().Valid() || r.RecordID().Kind() != r.RecordKind() {
			t.Errorf("bad id %s for %s", r.RecordID(), r.RecordKind())
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := model.DecodeRecord(b); err != nil {
			t.Errorf("%s does not decode: %v", r.RecordID(), err)
		}
	}
}

func rawAll(ts []model.Text) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Raw()
	}
	return out
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
