package census

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestSharedServerEvidenceStaysWithItsHost(t *testing.T) {
	const url = "mcp.example.test"
	id := model.McpRemoteID(tn, model.TransportHTTP, "https", url, "", "/mcp")
	var bs []Bundle
	own := map[model.ID]model.ID{} // context to the source of its host's settings
	for _, host := range []string{"one", "two", "three"} {
		b := machine(host, base(), t0, host)
		ids := idsOf(host, base())
		src := addSource(&b, "~sam/.claude.json", host)
		for _, r := range b.Records {
			switch x := r.(type) {
			case *model.McpServer:
				x.Common.ID, x.Transport, x.Scheme, x.RemoteHost = id, model.TransportHTTP, "https", model.T(url)
				x.Command, x.Args, x.Package = model.Text{}, nil, model.Text{}
				x.Evidence = []model.Evidence{{Source: src, Path: model.T("~sam/.claude.json"), Line: 3}}
			case *model.Context:
				x.Servers, x.ActiveServers = []model.ID{id}, []model.ID{id}
			}
		}
		own[ids.ctx] = src
		bs = append(bs, b)
	}
	first := take(t, opts(t0), bs, nil)
	// The second census reads the first as its previous snapshot.
	for _, s := range []*Snapshot{first, take(t, opts(t0), bs, first)} {
		seen := 0
		for _, r := range s.Records {
			cp, ok := r.(*model.Capability)
			if !ok || cp.DerivedFrom[0] != id {
				continue
			}
			seen++
			if len(cp.Evidence) != 1 || cp.Evidence[0].Source != own[cp.Context] {
				t.Errorf("%s: %d pieces of evidence", cp.Class, len(cp.Evidence))
			}
		}
		if seen < len(bs) {
			t.Fatalf("%d server capabilities", seen)
		}
	}
}
