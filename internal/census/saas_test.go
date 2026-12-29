package census

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/saas"
)

const dirID = "8d1f2c3a-0000-4000-8000-000000000000"

func saasBundle(t *testing.T, account string, at time.Time, csv string) Bundle {
	t.Helper()
	imp, _, err := saas.Read([]saas.File{{Name: "u.json", Kind: saas.EntraServicePrincipals, Data: []byte(csv), ModTime: at}},
		saas.Options{Tenant: tn, Vendor: saas.Microsoft, Account: account, Now: at})
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	res := saas.Records(imp, cat)
	sum := sha256.Sum256([]byte(account + csv))
	return Bundle{Name: "microsoft-" + account, SHA256: hex.EncodeToString(sum[:]), SaaS: "microsoft:" + account, CollectedAt: at, Records: res.Records, Notes: res.Notes}
}

const copilotRow = `[{"id":"sp-1","appId":"app-1","displayName":"Contoso Copilot","accountEnabled":true}]`

func saasAgents(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.AgentKind == model.SaaSAgent {
			out = append(out, a)
		}
	}
	return out
}

func TestSaasScopeIsNotAHost(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	snap, err := Take(opts(at), []Bundle{saasBundle(t, dirID, at, copilotRow)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	as := saasAgents(snap)
	if len(as) != 1 || as[0].Host != "" {
		t.Fatalf("agents %+v", as)
	}
	if snap.Coverage.SaaSAccounts != 1 || snap.Coverage.HostsCollected != 0 || snap.Coverage.ReposScanned != 0 {
		t.Errorf("a SaaS account is not a host: %+v", snap.Coverage)
	}
	in := snap.Inputs[0]
	if in.SaaS != "microsoft:"+dirID || in.Host != SaaSScope(tn, "microsoft", dirID) || in.Repo != "" {
		t.Errorf("input %+v", in)
	}
	if snap.Schema != "muster.snapshot/1.2" {
		t.Errorf("schema %s", snap.Schema)
	}
	found := false
	for _, f := range snap.Findings {
		if f.Rule == "MS-081" && f.Subject == as[0].ID {
			found = true
		}
	}
	if !found {
		t.Error("an app with no owner raises MS-081 in the census")
	}
}

func TestSaasTenantIsolation(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	b := saasBundle(t, dirID, at, copilotRow)
	other := opts(at)
	other.Tenant = "other"
	if _, err := Take(other, []Bundle{b}, nil); err == nil {
		t.Error("a SaaS import of one tenant entered another tenant's census")
	}
	// The same app under another account is another agent.
	b2 := saasBundle(t, "11111111-0000-4000-8000-000000000000", at, copilotRow)
	snap, err := Take(opts(at), []Bundle{b, b2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(saasAgents(snap)) != 2 {
		t.Errorf("two accounts gave %d agents", len(saasAgents(snap)))
	}
}

func TestSaasBundleCannotClaimMoreThanItsAccount(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	good := saasBundle(t, dirID, at, copilotRow)
	mk := func(mut func(b *Bundle)) *Snapshot {
		b := good
		b.Records = slices.Clone(good.Records)
		for i, r := range b.Records {
			b.Records[i] = clone(r)
		}
		mut(&b)
		snap, err := Take(opts(at), []Bundle{b}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	refusedCount := func(s *Snapshot) int {
		n := 0
		for _, in := range s.Inputs {
			n += in.Refused
		}
		return n
	}
	if n := refusedCount(mk(func(*Bundle) {})); n != 0 {
		t.Fatalf("a good import had %d records refused", n)
	}
	cases := map[string]func(b *Bundle){
		"another account's agent": func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					a.Modes[model.ModeSaaSAppID] = model.T("someone-elses-app")
				}
			}
		},
		"an agent with a host": func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					a.Host = model.HostID(tn, "host-1")
				}
			}
		},
		"a setting the importer never writes": func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					a.Modes["managed.permission_mode"] = model.T("bypassPermissions")
				}
			}
		},
		"a coding agent": func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					a.AgentKind = model.CodingAgent
				}
			}
		},
		"a host record": func(b *Bundle) {
			h := &model.Host{Common: model.Common{ID: SaaSScope(tn, "microsoft", dirID), Kind: model.KindHost, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Pointer: model.T("x")}}}}
			b.Records = append(b.Records, h)
		},
		"a permission that is not a SaaS one": func(b *Bundle) {
			var ctx model.ID
			for _, r := range b.Records {
				if c, ok := r.(*model.Context); ok {
					ctx = c.ID
				}
			}
			p := &model.Permission{Context: ctx, Scope: model.ScopeManaged, Decision: model.DecisionAllow, Rule: model.T("Bash")}
			p.Common = model.Common{ID: model.PermissionID(tn, ctx, "managed", model.DecisionAllow, "Bash"), Kind: model.KindPermission, Tenant: tn,
				Confidence: model.Declared, Evidence: []model.Evidence{{Pointer: model.T("x")}}}
			b.Records = append(b.Records, p)
		},
	}
	for name, mut := range cases {
		if s := mk(mut); refusedCount(s) == 0 {
			t.Errorf("%s: nothing was refused", name)
		}
	}
	snap := mk(cases["another account's agent"])
	if len(saasAgents(snap)) != 0 {
		t.Errorf("a refused agent is in the census")
	}
}

func TestSaasOlderImportRefusedAndStale(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	first, err := Take(opts(t0), []Bundle{saasBundle(t, dirID, t0, copilotRow)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	later := t0.Add(40 * 24 * time.Hour)
	snap, err := Take(opts(later), nil, first)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Coverage.StaleSaaS) != 1 || !strings.HasPrefix(snap.Coverage.StaleSaaS[0], "microsoft:") || snap.Coverage.SaaSAccounts != 0 {
		t.Errorf("a scope older than host_stale_days is stale: %+v", snap.Coverage)
	}
	if len(saasAgents(snap)) != 0 {
		t.Error("stale scope kept its agents")
	}
}

func TestSaasOlderImportRefused(t *testing.T) {
	t1 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	first, err := Take(opts(t1), []Bundle{saasBundle(t, dirID, t1, copilotRow)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	older := t1.Add(-48 * time.Hour)
	if _, err := Take(opts(t1.Add(time.Hour)), []Bundle{saasBundle(t, dirID, older, copilotRow)}, first); err == nil {
		t.Error("an older import replaced a newer one")
	}
}
