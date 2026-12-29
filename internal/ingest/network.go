package ingest

import (
	"fmt"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/network"
)

// NetworkSettings are the tenant settings the join uses.
type NetworkSettings struct {
	Scope         network.Scope
	WindowDays    int
	AddressDays   int
	HostStaleDays int
	Map           []network.MapRow
}

// Network joins the stored imports of the tenant to the hosts of this run and
// returns one bundle for each network source. It changes the host bundles in
// one way only: the agents that explain traffic gain evidence of it and, when
// the traffic shows the program ran, seen_running. Nothing is ever taken away.
func Network(opt Options, set NetworkSettings, stored []network.StoredImport, hosts []census.Bundle) ([]census.Bundle, error) {
	for _, s := range stored {
		if s.Imp == nil || s.Imp.Tenant != opt.Tenant {
			return nil, fmt.Errorf("%w: imported for another tenant", ErrRefused)
		}
	}
	var facts []network.HostFacts
	for _, hb := range hosts {
		f := network.HostFacts{ID: hb.Host, CollectedAt: hb.CollectedAt}
		for _, r := range hb.Records {
			switch x := r.(type) {
			case *model.Host:
				if x.ID == hb.Host {
					f.Hostname = x.Hostname.Raw()
				}
			case *model.Agent:
				if x.Host == hb.Host {
					f.Agents = append(f.Agents, network.AgentFact{ID: x.ID, Tool: x.Tool, Kind: x.AgentKind})
				}
			}
		}
		facts = append(facts, f)
	}
	res := network.Join(network.Params{Tenant: opt.Tenant, Now: opt.Clock.Now(), WindowDays: set.WindowDays, AddressDays: set.AddressDays,
		HostStaleDays: set.HostStaleDays, Scope: set.Scope, List: opt.Catalog.AIList, Hosts: facts, Map: set.Map}, stored)
	for _, hb := range hosts {
		for _, r := range hb.Records {
			a, ok := r.(*model.Agent)
			if !ok {
				continue
			}
			if at := res.Attached[a.ID]; at != nil {
				a.Evidence = append(a.Evidence, at.Evidence...)
				a.SeenRunning = a.SeenRunning || at.Running
			}
		}
	}
	var out []census.Bundle
	for _, s := range res.Sources {
		cb := census.Bundle{Name: s.Name, SHA256: s.SHA256, Network: s.Source, CollectedAt: s.CollectedAt, FilesRead: s.FilesRead,
			Collectors: map[string]string{"import-network": network.Schema}}
		if !s.Stale {
			cb.Records = s.Records
		}
		for _, n := range s.Notices {
			cn := census.Notice{Reason: n.Reason, Count: n.Count, Message: n.Message}
			if n.Source != "" {
				cn.Name = model.T(n.Source)
			}
			cb.Notices = append(cb.Notices, cn)
		}
		out = append(out, cb)
	}
	return out, nil
}
