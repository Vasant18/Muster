package ingest

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/network"
)

func TestNetworkRefusesAnotherTenantsImport(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	imp := &network.Import{Tenant: "other", Source: "proxy:p"}
	opt := Options{Tenant: "acme", Catalog: cat, Clock: clock.Fixed{T: time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)}}
	_, err = Network(opt, NetworkSettings{}, []network.StoredImport{{Name: "x", SHA256: "y", Imp: imp}}, nil)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
}

func TestNetworkTrafficAttachesToTheAgentThatExplainsIt(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)
	scope, err := network.NewScope([]string{"10.20.0.0/16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csv := "time,cip,devicehostname,host,action\n2027-01-07T10:00:00Z,10.20.1.5,alice-mbp,api.anthropic.com,allowed\n"
	file := network.File{Name: "p.csv", Kind: network.ProxyCSV, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(csv)), nil }}
	imp, _, err := network.Read([]network.File{file}, network.Options{Tenant: "acme", Source: "proxy:p", Now: now, TZ: time.UTC, Scope: scope, List: cat.AIList})
	if err != nil {
		t.Fatal(err)
	}
	host := model.HostID("acme", "laptop-a")
	agent := &model.Agent{Common: model.Common{ID: model.AgentID("acme", host, "claude-code", "alice", "user"), Kind: model.KindAgent, Tenant: "acme"},
		Tool: "claude-code", AgentKind: model.CodingAgent, Host: host}
	hb := census.Bundle{Host: host, CollectedAt: now.Add(-time.Hour), Records: []model.Record{
		&model.Host{Common: model.Common{ID: host, Kind: model.KindHost, Tenant: "acme"}, Hostname: model.T("alice-mbp")}, agent}}
	opt := Options{Tenant: "acme", Catalog: cat, Clock: clock.Fixed{T: now}}
	out, err := Network(opt, NetworkSettings{Scope: scope, WindowDays: 30, AddressDays: 1, HostStaleDays: 30},
		[]network.StoredImport{{Name: "a.json.gz", SHA256: strings.Repeat("a", 64), Imp: imp}}, []census.Bundle{hb})
	if err != nil {
		t.Fatal(err)
	}
	if !agent.SeenRunning || len(agent.Evidence) == 0 {
		t.Errorf("the agent that explains the traffic: running %v, evidence %d", agent.SeenRunning, len(agent.Evidence))
	}
	if len(out) != 1 || out[0].Network != "proxy:p" {
		t.Errorf("bundles %+v", out)
	}
}
