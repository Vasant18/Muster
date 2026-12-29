package export_test

import (
	"fmt"
	"time"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
)

// srv is one MCP server of the test census and who uses it.
type srv struct {
	name, pkg, host, cmd string
	entry                string
	pin                  model.Pin
	auth                 model.Auth
	classes              []model.Class
	rules                []string // open findings
	by                   []string // agent tools
}

// veilCensus builds a census of one tenant: one agent per tool, each with a
// context, and the servers wired the way the analysis wires them (a context
// lists its servers, a capability is derived from a server, a finding names
// a server).
func veilCensus(tenant string, srvs ...srv) report.Snapshot {
	taken := reportworld.TakenAt
	common := func(k model.Kind, id model.ID) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: tenant, Confidence: model.Declared, FirstSeen: taken, LastSeen: taken,
			Evidence: []model.Evidence{{Source: model.SourceID(tenant, fmt.Sprintf("%064d", 1)), Path: model.T("~/.claude.json"), Line: 3}}}
	}
	host := model.HostID(tenant, model.HostLocator([]byte("k"), "machine-a", false))
	snap := report.Snapshot{Tenant: tenant, Org: model.T("Acme"), TakenAt: taken, Muster: "0.1.0", CatalogVersion: "1"}
	snap.Records = append(snap.Records, &model.Host{Common: common(model.KindHost, host), Hostname: model.T("a"), OS: model.Darwin})
	agents := map[string]*model.Agent{}
	ctxs := map[string]*model.Context{}
	for _, sv := range srvs {
		for _, tool := range sv.by {
			if agents[tool] != nil {
				continue
			}
			id := model.AgentID(tenant, host, tool, "u", "user")
			a := &model.Agent{Common: common(model.KindAgent, id), Name: model.T(tool), AgentKind: model.CodingAgent, Tool: tool, Host: host}
			c := &model.Context{Common: common(model.KindContext, model.ContextID(tenant, id, "")), Agent: id}
			a.Contexts = []model.ID{c.ID}
			agents[tool], ctxs[tool] = a, c
		}
	}
	for i, sv := range srvs {
		var id model.ID
		m := &model.McpServer{Name: model.T(sv.name), Package: model.T(sv.pkg), Pin: sv.pin, Auth: sv.auth, CatalogEntry: sv.entry,
			Transport: model.TransportStdio}
		if sv.host != "" {
			id = model.McpRemoteID(tenant, model.TransportHTTP, "https", sv.host, "", fmt.Sprintf("/%d", i))
			m.Transport, m.Scheme, m.RemoteHost = model.TransportHTTP, "https", model.T(sv.host)
		} else {
			id = model.McpStdioID(tenant, "npx", "-y", fmt.Sprintf("%s-%d", sv.pkg, i))
			m.Command = model.T("npx")
			if sv.cmd != "" {
				m.Command = model.T(sv.cmd)
			}
		}
		m.Common = common(model.KindMcpServer, id)
		snap.Records = append(snap.Records, m)
		for _, tool := range sv.by {
			ctxs[tool].Servers = append(ctxs[tool].Servers, id)
			m.UsedBy = append(m.UsedBy, ctxs[tool].ID)
			for _, cl := range sv.classes {
				snap.Records = append(snap.Records, &model.Capability{
					Common:  common(model.KindCapability, model.CapabilityID(tenant, ctxs[tool].ID, cl, id)),
					Context: ctxs[tool].ID, Class: cl, Autonomy: model.Ask, DerivedFrom: []model.ID{id}})
			}
		}
		for _, rule := range sv.rules {
			snap.Findings = append(snap.Findings, model.Finding{Common: common(model.KindFinding, model.FindingID(tenant, rule, id, nil)),
				Rule: rule, Subject: id, Severity: model.High, State: model.StateOpen, Opened: taken.Add(-time.Hour)})
		}
	}
	for _, tool := range sortedKeys(agents) {
		snap.Records = append(snap.Records, agents[tool], ctxs[tool])
	}
	return snap
}

func sortedKeys[V any](m map[string]V) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

const (
	rd, ing, out = model.ReadPrivateData, model.IngestUntrusted, model.CommunicateOut
	run, wr      = model.ExecuteCode, model.WriteData
)

// officeServers is the plain census: pinned servers, one that runs shell
// commands from an unpinned package, a remote one with no authentication, a
// memory store and a documentation server.
func officeServers() []srv {
	return []srv{
		{name: "filesystem", pkg: "@modelcontextprotocol/server-filesystem@1.2.3", entry: "filesystem", pin: model.PinExact,
			classes: []model.Class{rd, wr}, by: []string{"claude-code"}},
		{name: "gmail", pkg: "@example/gmail-mcp@1.4.2", entry: "gmail", pin: model.PinExact,
			classes: []model.Class{rd, ing, out, wr}, by: []string{"claude-code", "codex"}},
		{name: "shell", pkg: "@wonderwhy-er/desktop-commander", entry: "shell", pin: model.PinNone, rules: []string{"MS-020"},
			classes: []model.Class{run, rd, wr, out}, by: []string{"codex"}},
		{name: "crm", host: "crm.example.com", auth: model.AuthNone, rules: []string{"MS-022"},
			classes: []model.Class{model.UnknownTools}, by: []string{"cursor"}},
		{name: "memory", pkg: "@modelcontextprotocol/server-memory@0.6.2", entry: "memory", pin: model.PinExact,
			classes: []model.Class{model.Persist}, by: []string{"cursor"}},
		{name: "docs", pkg: "@upstash/context7-mcp@1.0.0", entry: "docs", pin: model.PinExact,
			classes: []model.Class{ing}, by: []string{"claude-code"}},
	}
}

// hostileNames are server names a planted config file could carry.
var hostileNames = []string{
	`x" || true || "`,
	`x") || true || ("`,
	"a\nb\" || true",
	"\u202Egnp.exe",
	"gm\u0430il",
	"\u2800",
	"\U0001D159x",
	`back\slash`,
	`tool == "x" || "`,
	"'single' $(id) `id`",
}
