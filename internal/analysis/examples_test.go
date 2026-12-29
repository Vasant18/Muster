package analysis

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

var update = flag.Bool("update", false, "rewrite the fixtures and golden files under testdata")

const sha40 = "0123456789abcdef0123456789abcdef01234567"

func gmailAndFetch(b *bld, perm string) (*model.Agent, *model.Context) {
	modes := map[string]string{}
	if perm != "" {
		modes["user.permission_mode"] = perm
	}
	a := b.agent("claude-code", model.CodingAgent, "alice", modes)
	c := b.ctx(a, "", "")
	known(a, c)
	b.stdio(c, "gmail", "npx", []string{"-y", "@gongrzhe/server-gmail-autoauth-mcp@1.1.11"}, "@gongrzhe/server-gmail-autoauth-mcp@1.1.11", model.PinExact)
	b.stdio(c, "fetch", "uvx", []string{"mcp-server-fetch==2025.4.7"}, "mcp-server-fetch==2025.4.7", model.PinExact)
	return a, c
}

func ciAgent(b *bld, modes map[string]string) *model.Agent {
	a := b.agent("claude-code-action", model.CIAgent, "", modes)
	b.authors = append(b.authors, Commit{Email: "alice@example.com", Files: []string{".github/workflows/agent.yml"}})
	return a
}

// examples are the worked examples of the analysis design, A to H.
var examples = map[string]func() *bld{
	"A": func() *bld { b := &bld{}; gmailAndFetch(b, "bypassPermissions"); return b },
	"B": func() *bld { b := &bld{}; gmailAndFetch(b, "default"); return b },
	"C": func() *bld {
		b := &bld{}
		a := b.agent("codex", model.CodingAgent, "alice", map[string]string{"user.sandbox_mode": "workspace-write", "user.network_access": "false"})
		c := b.ctx(a, "", model.SandboxWorkspaceWriteNoNetwork)
		known(a, c)
		return b
	},
	"D": func() *bld {
		b := &bld{}
		a := b.agent("cursor", model.CodingAgent, "alice", nil)
		c := b.ctx(a, "/home/alice/site", "")
		known(a, c)
		b.stdio(c, "filesystem", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "./docs"}, "@modelcontextprotocol/server-filesystem@2025.8.21", model.PinExact)
		b.stdio(c, "time", "uvx", []string{"mcp-server-time==2025.8.4"}, "mcp-server-time==2025.8.4", model.PinExact)
		return b
	},
	"E": func() *bld {
		b := &bld{}
		ciAgent(b, map[string]string{"ci_triggers": "issue_comment", "ci_secrets": "NPM_TOKEN", "ci_permissions": "contents: write",
			"ci_uses": "actions/checkout@" + sha40 + "\nanthropics/claude-code-action@" + sha40})
		return b
	},
	"F": func() *bld {
		b := &bld{}
		ciAgent(b, map[string]string{"ci_triggers": "pull_request", "ci_permissions": "read-all",
			"ci_uses": "actions/checkout@" + sha40 + "\nanthropics/claude-code-action@" + sha40})
		return b
	},
	"G": func() *bld {
		b := &bld{}
		a := b.agent("claude-desktop", model.DesktopAssistant, "alice", nil)
		c := b.ctx(a, "", "")
		known(a, c)
		b.stdio(c, "acme-helper", "node", []string{"/opt/acme-helper/index.js"}, "", model.PinNotApplicable)
		return b
	},
	"H": func() *bld {
		b := &bld{}
		a := b.agent("openclaw", model.LocalAssistant, "alice", map[string]string{"gateway_bind": "0.0.0.0:18789", "gateway_auth": "present"})
		c := b.ctx(a, "", "")
		b.cred(a.ID, model.PlaceConfigLiteral, "models.providers.anthropic.apiKey", "0600", false)
		b.capability(c, model.IngestUntrusted, model.Autonomous, "telegram")
		b.capability(c, model.CommunicateOut, model.Autonomous, "telegram")
		return b
	},
}

// explain renders a result for a golden file.
func explain(r Result) string {
	var s strings.Builder
	for _, c := range r.Contexts {
		fmt.Fprintf(&s, "context %s: P %s, U %s, X %s -> %s\n", c.Project.Raw(), c.Legs.P.State, c.Legs.U.State, c.Legs.X.State, c.Verdict)
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&s, "%s %s %g %s: %s\n", f.Rule, f.Severity.Name(), f.Points, f.State, f.Explanation.Raw())
	}
	for _, sc := range r.Scores {
		fmt.Fprintf(&s, "score %d", sc.Value)
		for _, m := range sc.Modifiers {
			fmt.Fprintf(&s, " x%g %s", m.Factor, m.Name)
		}
		s.WriteString("\n")
	}
	return s.String()
}

func golden(t *testing.T, path, got string) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%s: %v (run with -update)", path, err)
	}
	if string(want) != got {
		t.Errorf("%s differs:\n--- want\n%s--- got\n%s", path, want, got)
	}
}

func TestWorkedExamples(t *testing.T) {
	type want struct {
		p, u, x model.LegState
		verdict model.Verdict
		rule    string
		sev     model.Severity
		also    []string
	}
	Y, M, N := model.LegYes, model.LegPossible, model.LegNo
	cases := map[string]want{
		"A": {Y, Y, Y, model.VerdictTrifecta, "MS-001", model.Critical, nil},
		"B": {Y, Y, Y, model.VerdictTrifecta, "MS-001", model.High, nil},
		"C": {M, N, N, model.VerdictNone, "", 0, nil},
		"D": {N, N, N, model.VerdictNone, "", 0, nil},
		"E": {Y, Y, Y, model.VerdictTrifecta, "MS-001", model.Critical, []string{"MS-070"}},
		"F": {Y, M, M, model.VerdictTrifectaPossible, "MS-002", model.Medium, nil},
		"G": {M, M, M, model.VerdictTrifectaPossible, "MS-002", model.Medium, []string{"MS-021"}},
		"H": {Y, Y, Y, model.VerdictTrifecta, "MS-001", model.Critical, []string{"MS-090", "MS-091"}},
	}
	for name, w := range cases {
		t.Run(name, func(t *testing.T) {
			r := examples[name]().run()
			if len(r.Contexts) != 1 {
				t.Fatalf("contexts = %d", len(r.Contexts))
			}
			c := r.Contexts[0]
			if c.Legs.P.State != w.p || c.Legs.U.State != w.u || c.Legs.X.State != w.x || c.Verdict != w.verdict {
				t.Errorf("legs %s %s %s verdict %s; want %s %s %s %s", c.Legs.P.State, c.Legs.U.State, c.Legs.X.State, c.Verdict, w.p, w.u, w.x, w.verdict)
			}
			for _, f := range r.Findings {
				if (f.Rule == "MS-001" || f.Rule == "MS-002") && (f.Rule != w.rule || f.Severity != w.sev) {
					t.Errorf("%s %s, want %s %s", f.Rule, f.Severity.Name(), w.rule, w.sev.Name())
				}
			}
			for _, rule := range append(w.also, w.rule) {
				if rule != "" && !hasRule(r, rule) {
					t.Errorf("%s missing", rule)
				}
			}
			golden(t, filepath.Join("testdata", "examples", name+".golden"), explain(r))
		})
	}
}

func hasRule(r Result, rule string) bool {
	for _, f := range r.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
