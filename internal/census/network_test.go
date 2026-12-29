package census

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/network"
)

// networkBundle reads one proxy export and joins it, as the census command does.
func networkBundle(t *testing.T, at time.Time) Bundle {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	scope, err := network.NewScope([]string{"10.20.0.0/16"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	csv := "time,cip,host,action\n" + at.Add(-time.Hour).Format(time.RFC3339) + ",10.20.4.4,api.deepseek.com,allowed\n"
	file := network.File{Name: "p.csv", Kind: network.ProxyCSV, Open: func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(csv)), nil }}
	imp, _, err := network.Read([]network.File{file}, network.Options{Tenant: tn, Source: "proxy:p", Now: at, TZ: time.UTC, Scope: scope, List: cat.AIList})
	if err != nil {
		t.Fatal(err)
	}
	res := network.Join(network.Params{Tenant: tn, Now: at, WindowDays: 30, AddressDays: 1, HostStaleDays: 30, Scope: scope, List: cat.AIList},
		[]network.StoredImport{{Name: "a.json.gz", SHA256: strings.Repeat("a", 64), Imp: imp}})
	if len(res.Sources) != 1 {
		t.Fatalf("sources %+v", res.Sources)
	}
	s := res.Sources[0]
	return Bundle{Name: s.Name, SHA256: s.SHA256, Network: s.Source, CollectedAt: s.CollectedAt, Records: s.Records}
}

func networkAgents(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.AgentKind == model.ObservedClient {
			out = append(out, a)
		}
	}
	return out
}

func TestNetworkScopeIsNotAHost(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	snap := take(t, opts(at), []Bundle{networkBundle(t, at)}, nil)
	if as := networkAgents(snap); len(as) != 1 || as[0].Host != "" {
		t.Fatalf("agents %+v", as)
	}
	c := snap.Coverage
	if c.NetworkSources != 1 || c.HostsCollected != 0 || c.SaaSAccounts != 0 || c.ReposScanned != 0 {
		t.Errorf("a network source is not a host: %+v", c)
	}
	if in := snap.Inputs[0]; in.Network != "proxy:p" || in.Host != NetworkScope(tn, "proxy:p") {
		t.Errorf("input %+v", in)
	}
}

func TestNetworkBundleNamesOnlyItsSource(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	for name, mut := range map[string]func(*Bundle){
		"a host":             func(b *Bundle) { b.Host = model.HostID(tn, "host-1") },
		"a low-code account": func(b *Bundle) { b.LowCode = "n8n:acme.example" },
		"a SaaS account":     func(b *Bundle) { b.SaaS = "microsoft:" + dirID },
		"a repository":       func(b *Bundle) { b.Repo = "acme/app" },
		"a bad source":       func(b *Bundle) { b.Network = "ftp:x" },
	} {
		b := networkBundle(t, at)
		mut(&b)
		if _, err := Take(opts(at), []Bundle{b}, nil); !errors.Is(err, ErrInput) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNetworkRecordsCannotClaimMoreThanTheirSource(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	good := networkBundle(t, at)
	mk := func(mut func(a *model.Agent)) int {
		b := good
		b.Records = slices.Clone(good.Records)
		for i, r := range b.Records {
			b.Records[i] = clone(r)
			if a, ok := b.Records[i].(*model.Agent); ok {
				mut(a)
			}
		}
		s := take(t, opts(at), []Bundle{b}, nil)
		n := 0
		for _, in := range s.Inputs {
			n += in.Refused
		}
		return n
	}
	if n := mk(func(*model.Agent) {}); n != 0 {
		t.Fatalf("a good import had %d records refused", n)
	}
	for name, mut := range map[string]func(a *model.Agent){
		"an OS user":         func(a *model.Agent) { a.OSUser = model.T("alice") },
		"a setting not its":  func(a *model.Agent) { a.Modes["managed.permission_mode"] = model.T("bypassPermissions") },
		"another kind":       func(a *model.Agent) { a.AgentKind = model.CodingAgent },
		"another client key": func(a *model.Agent) { a.Name = model.T("10.20.9.9") },
	} {
		if mk(mut) == 0 {
			t.Errorf("%s: nothing was refused", name)
		}
	}
}

func TestNetworkSourceGoesStale(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	first := take(t, opts(t0), []Bundle{networkBundle(t, t0)}, nil)
	snap := take(t, opts(t0.Add(40*24*time.Hour)), nil, first)
	if len(snap.Coverage.StaleNetwork) != 1 || snap.Coverage.StaleNetwork[0] != "proxy:p" || snap.Coverage.NetworkSources != 0 {
		t.Errorf("a source older than host_stale_days is stale: %+v", snap.Coverage)
	}
	if len(networkAgents(snap)) != 0 {
		t.Error("a stale source kept its observed clients")
	}
}
