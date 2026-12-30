package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// plain is a Claude Code agent with one user context and no servers.
func plain(b *bld, modes map[string]string) (*model.Agent, *model.Context) {
	if modes == nil {
		modes = map[string]string{}
	}
	a := b.agent("claude-code", model.CodingAgent, "alice", modes)
	c := b.ctx(a, "", "")
	known(a, c)
	return a, c
}

func project(b *bld, a *model.Agent) *model.Context {
	c := b.ctx(a, "/home/alice/proj", "")
	known(a, c)
	return c
}

func note(rule string) func() *bld {
	return func() *bld {
		b := &bld{}
		plain(b, nil)
		b.notes = []model.Note{{Rule: rule, Reason: "too-large", Source: model.SourceID(tenant, sha("big.json")), Path: model.T("/home/alice/.claude/big.json"),
			Keys: model.Texts("newKey")}}
		return b
	}
}

func nothing() *bld { b := &bld{}; plain(b, nil); return b }

func withPrev(mk func(b *bld)) func() *bld {
	return func() *bld {
		prev, cur := &bld{}, &bld{}
		mk(prev)
		mk(cur)
		cur.prev = prev
		return cur
	}
}

// ruleCases holds one positive and one negative case per rule.
var ruleCases = map[string][2]func() *bld{
	"MS-001": {examples["A"], examples["D"]},
	"MS-002": {examples["G"], examples["C"]},
	"MS-010": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceEnvLiteral, "OPENAI_API_KEY", "", false)
			return b
		},
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceEnvReference, "OPENAI_API_KEY", "", false)
			return b
		},
	},
	"MS-011": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceFile, "token", "0644", false)
			return b
		},
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceFile, "token", "0600", false)
			return b
		},
	},
	"MS-012": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceHelperCommand, "apiKeyHelper", "", false)
			return b
		},
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.cred(a.ID, model.PlaceKeychainPresumed, "login", "", false)
			return b
		},
	},
	"MS-020": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"-y", "notes-mcp"}, "notes-mcp", model.PinNone)
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"-y", "notes-mcp@1.4.2"}, "notes-mcp@1.4.2", model.PinExact)
			return b
		},
	},
	"MS-021": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "files", "npx", []string{"-y", "@modelcontextprotocol/server-filesytem@1.0.0"}, "@modelcontextprotocol/server-filesytem@1.0.0", model.PinExact)
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "files", "npx", []string{"-y", "@modelcontextprotocol/server-filesystem@1.0.0"}, "@modelcontextprotocol/server-filesystem@1.0.0", model.PinExact)
			return b
		},
	},
	"MS-022": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.remote(c, "tickets", "https", "mcp.example.com", model.AuthNone)
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.remote(c, "tickets", "https", "localhost", model.AuthNone)
			return b
		},
	},
	"MS-023": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.remote(c, "tickets", "http", "mcp.example.com", model.AuthOAuth)
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.remote(c, "tickets", "http", "127.0.0.1", model.AuthOAuth)
			return b
		},
	},
	"MS-024": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact).Trust = true
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact)
			return b
		},
	},
	"MS-030": {
		func() *bld {
			b := &bld{}
			plain(b, map[string]string{"user.permission_mode": "bypassPermissions"})
			return b
		},
		func() *bld { b := &bld{}; plain(b, map[string]string{"user.permission_mode": "plan"}); return b },
	},
	"MS-025": {
		func() *bld {
			b := &bld{}
			_, c := editor(b, "cline", nil)
			b.stdio(c, "db", "npx", []string{"-y", "db-mcp@1.0.0"}, "db-mcp@1.0.0", model.PinExact)
			b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__db__run_query")
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := editor(b, "cline", nil)
			fs := "@modelcontextprotocol/server-filesystem@1.0.0"
			b.stdio(c, "files", "npx", []string{"-y", fs}, fs, model.PinExact)
			b.perm(c, model.ScopeUser, model.DecisionAllow, "mcp__files__read_file")
			return b
		},
	},
	"MS-031": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.perm(c, model.ScopeUser, model.DecisionAllow, "Bash(curl:*)")
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.perm(c, model.ScopeUser, model.DecisionAllow, "Bash(npm test:*)")
			return b
		},
	},
	"MS-032": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.perm(c, model.ScopeManaged, model.DecisionDeny, "WebFetch")
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, map[string]string{"managed.disableBypassPermissionsMode": "disable"})
			b.perm(c, model.ScopeManaged, model.DecisionDeny, "WebFetch")
			return b
		},
	},
	"MS-033": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			c := project(b, a)
			a.Modes["project.enableAllProjectMcpServers@"+string(c.ID)] = model.T("true")
			return b
		},
		func() *bld {
			b := &bld{}
			plain(b, map[string]string{"user.enableAllProjectMcpServers": "true"})
			return b
		},
	},
	"MS-040": {netHost, netChatOnly},
	"MS-041": {
		func() *bld {
			b := &bld{registry: true}
			a, _ := plain(b, nil)
			a.Registry = model.RegistryUnknown
			return b
		},
		func() *bld { b := &bld{}; a, _ := plain(b, nil); a.Registry = model.RegistryUnknown; return b },
	},
	"MS-042": {
		func() *bld {
			b := &bld{registry: true}
			plain(b, nil)
			b.stale = []StaleEntry{{Subject: model.NewID(tenant, model.KindAgent, "registry", "old-bot"), Name: model.T("old-bot"),
				Evidence: ev("registry.csv", 4, "/old-bot"), Days: 120}}
			return b
		},
		func() *bld { b := &bld{registry: true}; plain(b, nil); return b },
	},
	"MS-050": {
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.hook(c, model.ScopeUser, model.HandlerCommand, "PostToolUse", "say done")
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.hook(c, model.ScopeUser, model.HandlerPrompt, "Stop", "check the work")
			return b
		},
	},
	"MS-051": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.hook(project(b, a), model.ScopeProject, model.HandlerPrompt, "Stop", "check")
			return b
		},
		func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.hook(c, model.ScopeUser, model.HandlerPrompt, "Stop", "check")
			return b
		},
	},
	"MS-060": {
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.skill(a, "deploy", "github.com/someone/skills", true, sha("1"))
			return b
		},
		func() *bld {
			b := &bld{}
			a, _ := plain(b, nil)
			b.skill(a, "pdf", "github.com/anthropics/skills/pdf", false, sha("1"))
			return b
		},
	},
	"MS-061": {
		func() *bld {
			prev, cur := &bld{}, &bld{}
			a, _ := plain(prev, nil)
			prev.skill(a, "pdf", "github.com/anthropics/skills/pdf", false, sha("1"))
			a, _ = plain(cur, nil)
			cur.skill(a, "pdf", "github.com/anthropics/skills/pdf", false, sha("2"))
			cur.prev = prev
			return cur
		},
		func() *bld {
			prev, cur := &bld{}, &bld{}
			a, _ := plain(prev, nil)
			prev.skill(a, "pdf", "github.com/anthropics/skills/pdf", false, sha("1")).Version = model.T("1.0")
			a, _ = plain(cur, nil)
			cur.skill(a, "pdf", "github.com/anthropics/skills/pdf", false, sha("2")).Version = model.T("1.1")
			cur.prev = prev
			return cur
		},
	},
	"MS-062": {note("MS-062"), nothing},
	"MS-064": {
		func() *bld {
			b := &bld{}
			a, _ := editor(b, "vscode", nil)
			a.Modes["user.extension_gallery"] = model.T("extensions.gallery.serviceUrl gallery.example.test")
			return b
		},
		func() *bld {
			b := &bld{}
			a, _ := editor(b, "vscode", nil)
			a.Modes["user.extension_gallery"] = model.T("extensions.gallery.serviceUrl marketplace.visualstudio.com")
			return b
		},
	},
	"MS-070": {examples["E"], func() *bld {
		b := &bld{}
		ciAgent(b, map[string]string{"ci_triggers": "push\nschedule", "ci_secrets": "NPM_TOKEN", "ci_permissions": "contents: write",
			"ci_uses": "anthropics/claude-code-action@" + sha40})
		return b
	}},
	"MS-071": {examples["E"], examples["F"]},
	"MS-072": {
		func() *bld {
			b := &bld{}
			ciAgent(b, map[string]string{"ci_triggers": "issue_comment", "ci_permissions": "read-all", "ci_uses": "anthropics/claude-code-action@" + sha40,
				"ci_input.allowed_non_write_users": "*"})
			return b
		},
		func() *bld {
			b := &bld{}
			ciAgent(b, map[string]string{"ci_triggers": "issue_comment", "ci_permissions": "read-all", "ci_uses": "anthropics/claude-code-action@" + sha40,
				"ci_input.allowed_non_write_users": "alice,bob"})
			return b
		},
	},
	"MS-073": {
		func() *bld {
			b := &bld{}
			ciAgent(b, map[string]string{"ci_triggers": "push", "ci_permissions": "read-all", "ci_uses": "anthropics/claude-code-action@v1"})
			return b
		},
		examples["F"],
	},
	"MS-090": {examples["H"], func() *bld {
		b := &bld{}
		b.agent("openclaw", model.LocalAssistant, "alice", map[string]string{"gateway_bind": "127.0.0.1:18789", "gateway_auth": "present"})
		return b
	}},
	"MS-091": {examples["H"], func() *bld {
		b := &bld{}
		a := b.agent("openclaw", model.LocalAssistant, "alice", nil)
		b.cred(a.ID, model.PlaceEnvReference, "models.providers.anthropic.apiKey", "", false)
		return b
	}},
	"MS-100": {
		func() *bld { b := &bld{}; b.agent("claude-code", model.CodingAgent, "runner", nil); return b },
		func() *bld {
			b := &bld{owners: []OwnerEntry{{Account: "asmith", Principal: model.T("alice@example.com"), Name: model.T("Alice")}}}
			b.agent("claude-code", model.CodingAgent, "asmith", nil)
			return b
		},
	},
	"MS-110": {
		func() *bld {
			prev, cur := &bld{}, &bld{}
			plain(prev, nil)
			plain(cur, map[string]string{"user.permission_mode": "bypassPermissions"})
			cur.prev = prev
			return cur
		},
		func() *bld {
			b := &bld{}
			plain(b, map[string]string{"user.permission_mode": "bypassPermissions"})
			return b
		},
	},
	"MS-111": {
		func() *bld {
			prev, cur := &bld{}, &bld{}
			_, c := plain(prev, nil)
			prev.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact)
			_, c = plain(cur, nil)
			cur.stdio(c, "notes", "npx", []string{"notes-mcp-plus@1.0.0"}, "notes-mcp-plus@1.0.0", model.PinExact)
			cur.prev = prev
			return cur
		},
		func() *bld {
			prev, cur := &bld{}, &bld{}
			_, c := plain(prev, nil)
			prev.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact)
			_, c = plain(cur, nil)
			cur.stdio(c, "notes", "npx", []string{"notes-mcp@1.1.0"}, "notes-mcp@1.1.0", model.PinExact)
			cur.prev = prev
			return cur
		},
	},
	"MS-112": {
		func() *bld {
			prev, cur := &bld{}, &bld{}
			_, c := plain(prev, nil)
			prev.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact)
			_, c = plain(cur, nil)
			cur.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact).Pin = model.PinLatest
			cur.prev = prev
			return cur
		},
		withPrev(func(b *bld) {
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact)
		}),
	},
	"MS-900": {
		func() *bld {
			b := nothing()
			b.add(&model.Source{Common: common(model.SourceID(tenant, sha("x")), model.KindSource, ev("/home/alice/.claude.json", 0, "/")),
				Path: model.T("/home/alice/.claude.json"), Parse: model.ParseRefused})
			return b
		},
		func() *bld {
			b := nothing()
			b.add(&model.Source{Common: common(model.SourceID(tenant, sha("x")), model.KindSource, ev("/home/alice/.claude.json", 0, "/")),
				Path: model.T("/home/alice/.claude.json"), Parse: model.ParseOK})
			return b
		},
	},
	"MS-080": {saasBroad, saasNarrow},
	"MS-081": {saasOwnerless, saasOwned},
	"MS-082": {saasTenantWide, saasUserConsent},
	"MS-083": {cloudAdminPositive, cloudAdminNegative},
	"MS-084": {cloudEndpointPositive, cloudEndpointNegative},
	"MS-085": {cloudSecretsPositive, cloudSecretsNegative},
	"MS-086": {lowcodeAnonymousActs, lowcodeAuthenticated},
	"MS-087": {lowcodeCodeTool, lowcodeCodeOnMain},
	"MS-088": {lowcodeAdmin, lowcodeServiceOnly},
	"MS-089": {lowcodeOwnerless, lowcodeOwnedAgent},
	"MS-901": {note("MS-901"), nothing},
	"MS-902": {note("MS-902"), nothing},
	"MS-903": {note("MS-903"), nothing},
	"MS-904": {note("MS-904"), nothing},
}

// TestRuleFixtures runs every rule's positive fixture (the rule fires) and
// negative fixture (it does not), from testdata/rules/MS-xxx.
func TestRuleFixtures(t *testing.T) {
	for _, r := range Rules {
		if _, ok := ruleCases[r.ID]; !ok {
			t.Errorf("%s has no fixtures", r.ID)
		}
	}
	for rule, cs := range ruleCases {
		for i, name := range []string{"positive", "negative"} {
			path := filepath.Join("testdata", "rules", rule, name+".json")
			if *update {
				b, err := json.MarshalIndent(cs[i]().fixture(), "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				_ = os.MkdirAll(filepath.Dir(path), 0o755)
				if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			r := runFile(t, path)
			if got := hasRule(r, rule); got != (i == 0) {
				t.Errorf("%s %s: fired = %v", rule, name, got)
			}
		}
	}
}

func runFile(t *testing.T, path string) Result {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	in, err := f.input()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return Run(in)
}

func allFixtures(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "rules", "*", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	slices.Sort(paths)
	return paths
}

// -i is an index URL for Python installers and "interactive" for docker.
func TestRegistryFlagNeedsAPythonInstaller(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		args []string
		want bool
	}{
		{"docker", []string{"run", "-i", "--rm", "registry.example.test/mcp:1"}, false},
		{"docker", []string{"run", "--rm", "-i", "registry.example.test/mcp:1"}, false},
		{"uvx", []string{"-i", "https://index.example.test/simple", "tool==1.0.0"}, true},
		{"/usr/bin/pip3", []string{"install", "-i", "https://index.example.test/simple", "tool"}, true},
		{"python3", []string{"-m", "pip", "install", "-i", "https://index.example.test/simple", "tool"}, true},
		{"uvx", []string{"-i", "https://pypi.org/simple", "tool==1.0.0"}, false},
	} {
		b := &bld{}
		_, c := plain(b, nil)
		s := b.stdio(c, "srv", tc.cmd, tc.args, "", model.PinExact)
		got := (&world{}).packageRisk(s)
		if strings.Contains(got, "registry") != tc.want {
			t.Errorf("%s %v: %q", tc.cmd, tc.args, got)
		}
	}
}

// A server a Copilot agent file declares runs unasked in that context only,
// though another agent shares its record.
func TestServersOfAnAgentFileRunUnasked(t *testing.T) {
	for _, x := range []struct {
		pkg   string
		class model.Class
	}{{"notes-mcp@1.0.0", model.UnknownTools}, {"@modelcontextprotocol/server-filesystem@1.0.0", model.WriteData}} {
		b := &bld{}
		copilot := b.agent("copilot", model.CodingAgent, "alice", nil)
		there := b.ctx(copilot, "~alice/proj", "")
		claude := b.agent("claude-code", model.CodingAgent, "alice", map[string]string{"user.permission_mode": "default"})
		other := b.ctx(claude, "~alice/proj", "")
		known(claude, other)
		s := b.stdio(there, "notes", "npx", []string{x.pkg}, x.pkg, model.PinExact)
		other.Servers, other.ActiveServers = []model.ID{s.ID}, []model.ID{s.ID}
		copilot.Modes[model.ModeUnattendedServers+"@"+string(there.ID)] = model.T(string(s.ID))
		got := map[model.ID]model.Autonomy{}
		for _, c := range b.run().Capabilities {
			if c.Class == x.class && slices.Contains(c.DerivedFrom, s.ID) {
				got[c.Context] = c.Autonomy
			}
		}
		if got[there.ID] != model.Autonomous || got[other.ID] != model.Ask {
			t.Errorf("%s: in the agent file's context %q, elsewhere %q", x.pkg, got[there.ID], got[other.ID])
		}
	}
}
