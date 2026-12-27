package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// One server record stands for the same server on every host, so its evidence
// names files of all of them.
func TestSharedServerEvidenceStaysWithItsHost(t *testing.T) {
	b := &bld{}
	at := func(content, path string) model.Evidence {
		return model.Evidence{Source: model.SourceID(tenant, sha(content)), Path: model.T(path), Line: 3}
	}
	// Hosts one and two share the user name and differ in content; hosts two
	// and three share the content and differ in the user name.
	files := []struct{ host, user, content string }{
		{"one", "sam", "a"}, {"two", "sam", "b"}, {"three", "kim", "b"},
	}
	server := &model.McpServer{Common: common(model.McpRemoteID(tenant, model.TransportHTTP, "https", "mcp.example.test", "", "/mcp"), model.KindMcpServer),
		Name: model.T("files"), Transport: model.TransportHTTP, RemoteHost: model.T("mcp.example.test"), Scheme: "https"}
	sources := map[model.ID]map[model.ID]bool{}
	want := map[model.ID]model.Evidence{}
	for _, f := range files {
		host := model.HostID(tenant, f.host)
		e := at(f.content, "~"+f.user+"/.claude.json")
		a := &model.Agent{Common: common(model.AgentID(tenant, host, "claude-code", f.user, ""), model.KindAgent, e),
			AgentKind: model.CodingAgent, Tool: "claude-code", Host: host, OSUser: model.T(f.user)}
		c := &model.Context{Common: common(model.ContextID(tenant, a.ID, ""), model.KindContext, e),
			Agent: a.ID, Servers: []model.ID{server.ID}, ActiveServers: []model.ID{server.ID}}
		a.Contexts = []model.ID{c.ID}
		server.UsedBy = append(server.UsedBy, c.ID)
		server.Evidence = append(server.Evidence, e)
		sources[host] = map[model.ID]bool{e.Source: true}
		want[c.ID] = e
		b.add(a)
		b.add(c)
	}
	b.add(server)

	in := b.input()
	in.HostSources = sources
	seen := 0
	for _, cp := range Run(in).Capabilities {
		if cp.DerivedFrom[0] != server.ID {
			continue
		}
		seen++
		if len(cp.Evidence) != 1 || cp.Evidence[0] != want[cp.Context] {
			t.Errorf("%s of %s: %d pieces of evidence: %v", cp.Class, cp.Context, len(cp.Evidence), cp.Evidence)
		}
	}
	if seen < len(files) {
		t.Fatalf("%d server capabilities", seen)
	}

	// With nothing to tell the files apart, the evidence is all kept.
	in.HostSources = map[model.ID]map[model.ID]bool{model.HostID(tenant, "one"): {}}
	for _, cp := range Run(in).Capabilities {
		if len(cp.Evidence) == 0 {
			t.Errorf("%s of %s: no evidence", cp.Class, cp.Context)
		}
	}
}
