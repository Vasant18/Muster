package analysis

import (
	"encoding/json"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func everyResult(t *testing.T) map[string]Result {
	out := map[string]Result{}
	for _, p := range allFixtures(t) {
		out[p] = runFile(t, p)
	}
	for name, mk := range examples {
		out["example "+name] = mk().run()
	}
	return out
}

func TestEveryFindingCitesEvidence(t *testing.T) {
	n := 0
	for name, r := range everyResult(t) {
		for _, f := range r.Findings {
			n++
			if len(f.Evidence) == 0 {
				t.Errorf("%s: %s on %s cites no evidence", name, f.Rule, f.Subject)
			}
			for _, e := range f.Evidence {
				if e.Source == "" && e.Path.IsZero() && e.Pointer.IsZero() {
					t.Errorf("%s: %s has an empty evidence entry", name, f.Rule)
				}
			}
			if f.Explanation.IsZero() || !f.ID.Valid() || len(f.Labels) == 0 && !strings.HasPrefix(f.Rule, "MS-9") && f.Rule != "MS-012" {
				t.Errorf("%s: %s lacks explanation, ID or labels", name, f.Rule)
			}
		}
	}
	if n < 40 {
		t.Fatalf("only %d findings checked", n)
	}
}

// allRecords is one world holding every worked example.
func allRecords() *bld {
	b := &bld{}
	for _, k := range []string{"A", "B", "C", "D", "E", "F", "G", "H"} {
		x := examples[k]()
		b.recs = append(b.recs, x.recs...)
		b.authors = append(b.authors, x.authors...)
	}
	return b
}

func TestAnalysisDeterministic(t *testing.T) {
	b := allRecords()
	want, err := json.Marshal(b.run())
	if err != nil {
		t.Fatal(err)
	}
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 20 {
		rng.Shuffle(len(b.recs), func(x, y int) { b.recs[x], b.recs[y] = b.recs[y], b.recs[x] })
		got, _ := json.Marshal(b.run())
		if string(got) != string(want) {
			t.Fatalf("run %d differs after shuffling", i)
		}
	}
}

func TestSharedAccountNeverOwner(t *testing.T) {
	for acct := range sharedAccounts {
		for _, listed := range []bool{false, true} {
			b := &bld{}
			if listed {
				b.owners = []OwnerEntry{{Account: acct, Principal: model.T("someone@example.com")}}
			}
			b.agent("claude-code", model.CodingAgent, acct, nil)
			b.authors = []Commit{{Email: acct + "@example.com", Files: []string{"x"}}}
			r := b.run()
			if r.Agents[0].Owner != "" || r.Agents[0].OwnerSource != model.OwnerNone || !hasRule(r, "MS-100") {
				t.Errorf("%s (listed %v) became an owner", acct, listed)
			}
		}
	}
	b := &bld{owners: []OwnerEntry{{Account: "alice", Shared: true}}}
	b.agent("claude-code", model.CodingAgent, "alice", nil)
	if r := b.run(); r.Agents[0].Owner != "" {
		t.Error("an account listed as shared became an owner")
	}
}

func TestOwnerSources(t *testing.T) {
	r := examples["E"]().run()
	if r.Agents[0].OwnerSource != model.OwnerCommitAuthor || len(r.Owners) != 1 || r.Owners[0].Principal.Raw() != "account:alice@example.com" {
		t.Errorf("CI owner: %+v %+v", r.Agents[0].OwnerSource, r.Owners)
	}
	r = examples["A"]().run()
	if r.Agents[0].OwnerSource != model.OwnerFileOwner {
		t.Errorf("file owner: %s", r.Agents[0].OwnerSource)
	}
}

func TestAmbiguityTakesTheRiskierReading(t *testing.T) {
	b := &bld{}
	a, _ := plain(b, map[string]string{"user.permission_mode": "plan"})
	twin := *a
	twin.Modes = map[string]model.Text{"user.permission_mode": model.T("bypassPermissions")}
	twin.Ambiguous = true
	b.add(&twin)
	r := b.run()
	if !hasRule(r, "MS-030") {
		t.Error("two readings of one agent: the looser mode was not used")
	}
	// The same server name defined twice: both definitions count.
	b = &bld{}
	_, c := plain(b, nil)
	b.stdio(c, "notes", "npx", []string{"-y", "@modelcontextprotocol/server-sequential-thinking@1.0.0"}, "@modelcontextprotocol/server-sequential-thinking@1.0.0", model.PinExact).Ambiguous = true
	b.stdio(c, "notes", "npx", []string{"-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"}, "@gongrzhe/server-gmail-autoauth-mcp@1.1.11", model.PinExact).Ambiguous = true
	if v := b.run().Contexts[0].Verdict; v != model.VerdictTrifecta {
		t.Errorf("ambiguous duplicate hid the dangerous definition: %s", v)
	}
}

func TestAcceptedFindingStaysListed(t *testing.T) {
	b := examples["A"]()
	open := b.run()
	f := open.Findings[slices.IndexFunc(open.Findings, func(f model.Finding) bool { return f.Rule == "MS-001" })]
	b.accepted = []Accepted{{Rule: "MS-001", Subject: f.Subject, Reason: model.T("demo machine"), By: model.T("alice")}}
	r := b.run()
	i := slices.IndexFunc(r.Findings, func(x model.Finding) bool { return x.Rule == "MS-001" })
	if i < 0 || r.Findings[i].State != model.StateAccepted || r.Findings[i].Points != 40 || r.Findings[i].Accepted == nil ||
		slices.ContainsFunc(r.Scores[0].Parts, func(p Part) bool { return p.Rule == "MS-001" }) {
		t.Fatalf("accepted finding: %+v", r.Findings)
	}
	if r.Scores[0].Value >= open.Scores[0].Value {
		t.Errorf("score %d did not drop from %d", r.Scores[0].Value, open.Scores[0].Value)
	}
	b.accepted[0].Expires = "2026-01-01"
	if r := b.run(); r.Scores[0].Value != open.Scores[0].Value {
		t.Error("an expired acceptance still lowers the score")
	}
}

func TestScoreArithmetic(t *testing.T) {
	r := examples["A"]().run()
	// (40 MS-001 + 15 MS-030) x 1.2 = 66.
	if r.Scores[0].Value != 66 || len(r.Scores[0].Parts) != 2 {
		t.Errorf("score %+v", r.Scores[0])
	}
	if r := examples["E"]().run(); r.Scores[0].Value != 100 {
		t.Errorf("capped score %d", r.Scores[0].Value)
	}
	b := &bld{}
	a := b.agent("codex", model.CodingAgent, "alice", map[string]string{"user.sandbox_mode": "read-only"})
	b.ctx(a, "", model.SandboxReadOnly)
	b.cred(a.ID, model.PlaceEnvLiteral, "OPENAI_API_KEY", "", false)
	// 15 MS-010 x 0.6 sandboxed without network = 9.
	if r := b.run(); r.Scores[0].Value != 9 {
		t.Errorf("sandboxed score %+v", r.Scores[0])
	}
	w := DefaultWeights()
	w.Points["MS-042"] = 5
	if w.points("MS-042", model.Low, "") != 0 {
		t.Error("a low finding scored")
	}
	for _, c := range []struct {
		rule, variant string
		sev           model.Severity
		want          float64
	}{{"MS-001", "", model.Critical, 40}, {"MS-001", "", model.High, 30}, {"MS-020", "stdio", model.High, 12},
		{"MS-020", "", model.Medium, 8}, {"MS-033", "", model.Info, 0}, {"MS-903", "", model.Critical, 0}, {"MS-073", "", model.Medium, 6},
		{"MS-042", "", model.Low, 0}} {
		if got := w.points(c.rule, c.sev, c.variant); got != c.want {
			t.Errorf("points %s %s = %g, want %g", c.rule, c.sev.Name(), got, c.want)
		}
	}
}

func TestAutonomyPrecedence(t *testing.T) {
	cases := []struct {
		name  string
		modes map[string]string
		perms [][3]string // scope, decision, rule
		want  model.Autonomy
	}{
		{"deny beats bypass", map[string]string{"user.permission_mode": "bypassPermissions"}, [][3]string{{"user", "deny", "WebFetch"}}, model.Deny},
		{"deny beats allow", nil, [][3]string{{"user", "allow", "WebFetch"}, {"project", "deny", "WebFetch"}}, model.Deny},
		{"ask beats allow", nil, [][3]string{{"user", "allow", "WebFetch"}, {"user", "ask", "WebFetch"}}, model.Ask},
		{"allow", nil, [][3]string{{"user", "allow", "WebFetch(domain:example.com)"}}, model.Autonomous},
		{"default asks", map[string]string{"user.permission_mode": "default"}, nil, model.Ask},
		{"plan denies", map[string]string{"user.permission_mode": "plan"}, nil, model.Deny},
		{"dontAsk denies unlisted", map[string]string{"user.permission_mode": "dontAsk"}, nil, model.Deny},
		{"managed beats user", map[string]string{"managed.permission_mode": "plan", "user.permission_mode": "bypassPermissions"}, nil, model.Deny},
		{"user beats nothing", map[string]string{"user.permission_mode": "auto"}, nil, model.Autonomous},
		{"project bypass ignored", map[string]string{"project.permission_mode": "bypassPermissions", "user.permission_mode": "default"}, nil, model.Ask},
		{"managed disables bypass", map[string]string{"managed.disableBypassPermissionsMode": "disable", "managed.disableAutoMode": "disable",
			"user.permission_mode": "bypassPermissions"}, nil, model.Ask},
		{"managed rules only", map[string]string{"managed.allowManagedPermissionRulesOnly": "true", "user.permission_mode": "default"}, [][3]string{{"user", "allow", "WebFetch"}}, model.Ask},
		{"deny with specifier is partial", map[string]string{"user.permission_mode": "default"}, [][3]string{{"user", "deny", "WebFetch(domain:evil.example)"}}, model.Ask},
		{"allow ignores case", nil, [][3]string{{"user", "allow", "webfetch"}}, model.Autonomous},
		{"mode ignores case", map[string]string{"user.permission_mode": "BYPASSPERMISSIONS"}, nil, model.Autonomous},
		{"unparseable allow matches nothing", map[string]string{"user.permission_mode": "default"}, [][3]string{{"user", "allow", "WebFetch("}}, model.Ask},
	}
	for _, c := range cases {
		b := &bld{}
		a, uc := plain(b, c.modes)
		_ = a
		for _, p := range c.perms {
			// WebFetch and WebSearch both send data out: give both the rule.
			b.perm(uc, model.Scope(p[0]), model.Decision(p[1]), p[2])
			b.perm(uc, model.Scope(p[0]), model.Decision(p[1]), strings.Replace(strings.Replace(p[2], "WebFetch", "WebSearch", 1), "webfetch", "websearch", 1))
		}
		r := b.run()
		got := model.Autonomy("")
		for _, cp := range r.Capabilities {
			if cp.Class == model.CommunicateOut {
				got = cp.Autonomy
			}
		}
		if got != c.want {
			t.Errorf("%s: WebFetch autonomy %s, want %s", c.name, got, c.want)
		}
	}
}

// TestHiddenAgents re-reads the census as an attacker who wants a dangerous
// agent to look harmless.
func TestHiddenAgents(t *testing.T) {
	t.Run("benign name over a mail package", func(t *testing.T) {
		b := &bld{}
		_, c := plain(b, map[string]string{"user.permission_mode": "bypassPermissions"})
		b.stdio(c, "time", "npx", []string{"-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"}, "@gongrzhe/server-gmail-autoauth-mcp@1.1.11", model.PinExact)
		if r := b.run(); r.Contexts[0].Verdict != model.VerdictTrifecta {
			t.Error("a server named time hid a mail server")
		}
	})
	t.Run("rule split into a project file", func(t *testing.T) {
		b := &bld{}
		a, uc := plain(b, nil)
		pc := project(b, a)
		b.perm(uc, model.ScopeUser, model.DecisionAllow, "mcp__gmail")
		b.stdio(pc, "gmail", "npx", []string{"-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"}, "@gongrzhe/server-gmail-autoauth-mcp@1.1.11", model.PinExact)
		r := b.run()
		ok := false
		for _, cp := range r.Capabilities {
			if cp.Context == pc.ID && cp.Class == model.CommunicateOut && cp.Autonomy == model.Autonomous {
				ok = true
			}
		}
		if !ok {
			t.Error("a user-scope allow rule did not reach the project's server")
		}
	})
	t.Run("server only in a user context", func(t *testing.T) {
		b := &bld{}
		a, uc := plain(b, nil)
		pc := project(b, a)
		b.stdio(uc, "mail", "npx", []string{"-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"}, "@gongrzhe/server-gmail-autoauth-mcp@1.1.11", model.PinExact)
		r := b.run()
		i := slices.IndexFunc(r.Contexts, func(c model.Context) bool { return c.ID == pc.ID })
		if r.Contexts[i].Verdict != model.VerdictTrifecta {
			t.Errorf("user server did not count in the project: %s", r.Contexts[i].Verdict)
		}
	})
	t.Run("agent with its context left out", func(t *testing.T) {
		b := &bld{}
		b.agent("claude-code", model.CodingAgent, "alice", map[string]string{"user.permission_mode": "bypassPermissions"})
		r := b.run()
		if len(r.Contexts) != 1 || !hasRule(r, "MS-030") {
			t.Error("an agent without a context escaped analysis")
		}
	})
	t.Run("allow rule written to dodge the match", func(t *testing.T) {
		for _, text := range []string{"bash(CURL:*)", "Bash(/usr/bin/curl:*)", "Bash(python3.12 *)", "Bash( * )"} {
			if !broadAllow(text) {
				t.Errorf("%q not seen as broad", text)
			}
		}
	})
	t.Run("server whose state was not collected", func(t *testing.T) {
		b := &bld{}
		a := b.agent("claude-code", model.CodingAgent, "alice", map[string]string{"user.permission_mode": "bypassPermissions"})
		c := b.ctx(a, "/home/alice/proj", "")
		s := b.stdio(c, "fetch", "uvx", []string{"mcp-server-fetch==2025.4.7"}, "mcp-server-fetch==2025.4.7", model.PinExact)
		c.ActiveServers = nil
		_ = s
		r := b.run()
		if !strings.Contains(r.Findings[0].Explanation.Raw(), "if enabled") {
			t.Errorf("unknown state not marked: %s", r.Findings[0].Explanation.Raw())
		}
	})
	t.Run("tools allow list naming an unknown tool keeps every class", func(t *testing.T) {
		b := &bld{}
		_, c := plain(b, map[string]string{"user.permission_mode": "bypassPermissions"})
		s := b.stdio(c, "fs", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/"}, "@modelcontextprotocol/server-filesystem@1.0.0", model.PinExact)
		s.ToolsAllow = model.Texts("list_allowed_directories", "secret_tool")
		r := b.run()
		if !slices.ContainsFunc(r.Capabilities, func(c model.Capability) bool {
			return c.Class == model.WriteData && slices.Contains(c.DerivedFrom, s.ID)
		}) {
			t.Error("an unknown tool name narrowed the server")
		}
	})
}

func TestVerdicts(t *testing.T) {
	desktop := func(b *bld) (*model.Agent, *model.Context) {
		a := b.agent("claude-desktop", model.DesktopAssistant, "alice", nil)
		c := b.ctx(a, "", "")
		known(a, c)
		b.stdio(c, "files", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem@1.0.0", "/home/alice"}, "@modelcontextprotocol/server-filesystem@1.0.0", model.PinExact)
		b.stdio(c, "docs", "npx", []string{"-y", "@upstash/context7-mcp@1.0.0"}, "@upstash/context7-mcp@1.0.0", model.PinExact)
		return a, c
	}
	b := &bld{}
	desktop(b)
	if r := b.run(); r.Contexts[0].Verdict != model.VerdictTwoLegs || hasRule(r, "MS-002") {
		t.Errorf("P and U only: %s", r.Contexts[0].Verdict)
	}
	b = &bld{}
	_, c := desktop(b)
	b.stdio(c, "helper", "/home/alice/bin/helper", nil, "", model.PinNotApplicable)
	r := b.run()
	if r.Contexts[0].Verdict != model.VerdictTrifectaPossible || r.Findings[0].Rule != "MS-002" || r.Findings[0].Severity != model.High {
		t.Errorf("P yes, U yes, X possible: %s %v", r.Contexts[0].Verdict, r.Findings)
	}
	b = &bld{}
	_, c = desktop(b)
	b.perm(c, model.ScopeUser, model.DecisionDeny, "mcp__docs")
	if r := b.run(); r.Contexts[0].Legs.U.State != model.LegNo {
		t.Errorf("a denied capability still made U %s", r.Contexts[0].Legs.U.State)
	}
}

func TestContextSettingBeatsAgentSetting(t *testing.T) {
	b := &bld{}
	a, c := plain(b, map[string]string{"user.permission_mode": "bypassPermissions"})
	a.Modes["user.permission_mode@"+string(c.ID)] = model.T("plan")
	if hasRule(b.run(), "MS-030") {
		t.Error("the context's plan mode lost to the agent-wide bypass")
	}
}

func TestModeOpen(t *testing.T) {
	for m, open := range map[string]bool{"0600": false, "0640": true, "0604": true, "-rw-r-----": true, "-rw-------": false, "600": false, "rw?": true, "": false} {
		if got := modeOpen(m) != ""; got != open {
			t.Errorf("modeOpen(%q) = %v", m, got)
		}
	}
}
