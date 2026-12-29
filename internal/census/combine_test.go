package census

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

// Each file of a bundle makes its own reading of the agent, its context and its
// servers; none of them may replace another.
func TestReadingsFromOneBundleCombine(t *testing.T) {
	const tenant = "acme"
	at := time.Date(2027, 1, 8, 10, 0, 0, 0, time.UTC)
	host := model.HostID(tenant, "host-a")
	common := func(k model.Kind, id model.ID, n string) model.Common {
		src := model.SourceID(tenant, n)
		return model.Common{ID: id, Kind: k, Tenant: tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: src, Path: model.T("~alice/" + n)}}}
	}
	agentID := model.AgentID(tenant, host, "claude-code", "alice", "user")
	ctx1 := model.ContextID(tenant, agentID, "")
	ctx2 := model.ContextID(tenant, agentID, "~alice/shop")
	one, two := model.McpStdioID(tenant, "one"), model.McpStdioID(tenant, "two")
	shared := model.McpStdioID(tenant, "shared")

	server := func(command, n string, edit func(*model.McpServer)) *model.McpServer {
		s := &model.McpServer{Common: common(model.KindMcpServer, model.McpStdioID(tenant, command), n),
			Transport: model.TransportStdio, Command: model.T(command)}
		if edit != nil {
			edit(s)
		}
		return s
	}
	agent := func(n string, contexts []model.ID, modes map[string]model.Text) *model.Agent {
		return &model.Agent{Common: common(model.KindAgent, agentID, n), Name: model.T("Claude Code"),
			AgentKind: model.CodingAgent, Tool: "claude-code", Host: host, OSUser: model.T("alice"),
			Contexts: contexts, Modes: modes}
	}
	context := func(n string, servers []model.ID, sandbox model.Sandbox) *model.Context {
		return &model.Context{Common: common(model.KindContext, ctx1, n), Agent: agentID, Servers: servers, Sandbox: sandbox}
	}

	loose := []model.Record{
		agent("a.json", []model.ID{ctx1}, map[string]model.Text{"permission_mode": model.T("bypassPermissions")}),
		context("a.json", []model.ID{one, shared}, model.SandboxNone),
		server("one", "a.json", nil),
		server("shared", "a.json", func(s *model.McpServer) {
			s.Trust, s.Pin, s.ToolsDeny = true, model.PinLatest, model.Texts("send", "drop")
		}),
	}
	strict := []model.Record{
		agent("b.json", []model.ID{ctx2}, map[string]model.Text{"permission_mode": model.T("plan")}),
		context("b.json", []model.ID{two, shared}, ""),
		&model.Context{Common: common(model.KindContext, ctx2, "b.json"), Agent: agentID, Project: model.T("~alice/shop")},
		server("two", "b.json", nil),
		server("shared", "b.json", func(s *model.McpServer) {
			s.Pin, s.ToolsAllow, s.ToolsDeny = model.PinExact, model.Texts("read"), model.Texts("drop")
		}),
	}

	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for name, recs := range map[string][]model.Record{
		"loose first":  slices.Concat(loose, strict),
		"strict first": slices.Concat(strict, loose),
	} {
		t.Run(name, func(t *testing.T) {
			recs := append([]model.Record{&model.Host{Common: common(model.KindHost, host, "manifest.json"),
				OS: model.Darwin, CollectedAt: at}}, recs...)
			snap, err := Take(Options{Tenant: tenant, Clock: clock.Fixed{T: at}, Catalog: cat,
				CatalogVersion: cat.Version, Weights: analysis.DefaultWeights()},
				[]Bundle{{Name: "a.tar.gz", SHA256: strings.Repeat("a", 64), Host: host, CollectedAt: at, Records: recs}}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if n := refusedCount(snap); n != 0 {
				t.Fatalf("refused %d records", n)
			}
			var a *model.Agent
			var c *model.Context
			var s *model.McpServer
			for _, r := range snap.Records {
				switch x := r.(type) {
				case *model.Agent:
					a = x
				case *model.Context:
					if x.ID == ctx1 {
						c = x
					}
				case *model.McpServer:
					if x.ID == shared {
						s = x
					}
				}
			}
			if a == nil || c == nil || s == nil {
				t.Fatal("records missing")
			}
			if got := a.Modes["permission_mode"].Raw(); got != "bypassPermissions" {
				t.Errorf("permission mode %q", got)
			}
			if !slices.Contains(a.Contexts, ctx1) || !slices.Contains(a.Contexts, ctx2) {
				t.Errorf("contexts %v", a.Contexts)
			}
			for _, want := range []model.ID{one, two, shared} {
				if !slices.Contains(c.Servers, want) {
					t.Errorf("context lost server %s", want)
				}
			}
			if c.Sandbox != model.SandboxNone {
				t.Errorf("sandbox %q", c.Sandbox)
			}
			if !s.Trust || s.Pin != model.PinLatest {
				t.Errorf("server trust %v pin %q", s.Trust, s.Pin)
			}
			if len(s.ToolsAllow) != 0 {
				t.Errorf("an unrestricted reading must leave every tool allowed: %d", len(s.ToolsAllow))
			}
			if len(s.ToolsDeny) != 1 || s.ToolsDeny[0].Raw() != "drop" {
				t.Errorf("deny keeps only what every reading denies: %d", len(s.ToolsDeny))
			}
		})
	}
}

func TestTheLooserSandboxStands(t *testing.T) {
	for _, pair := range [][2]model.Sandbox{
		{model.SandboxReadOnly, model.SandboxNone},
		{model.SandboxNone, model.SandboxReadOnly},
		{model.SandboxWorkspaceWrite, model.SandboxNone},
		{"", model.SandboxNone},
		{model.SandboxNone, ""},
	} {
		c := &model.Context{Sandbox: pair[0]}
		combine(c, &model.Context{Sandbox: pair[1]})
		if c.Sandbox != model.SandboxNone {
			t.Errorf("%q with %q gave %q", pair[0], pair[1], c.Sandbox)
		}
	}
}

func TestTwoReadingsOfAVersionCountAsNone(t *testing.T) {
	for _, x := range []struct{ a, b, want string }{{"1.0", "1.0", "1.0"}, {"1.0", "2.0", ""}, {"1.0", "", ""}, {"", "2.0", ""}} {
		s := &model.Skill{Version: model.T(x.a)}
		combine(s, &model.Skill{Version: model.T(x.b)})
		if s.Version.Raw() != x.want {
			t.Errorf("%q with %q gave %q", x.a, x.b, s.Version.Raw())
		}
	}
}
