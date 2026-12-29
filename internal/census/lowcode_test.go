package census

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
)

const lcAccount = "automation.acme.example"

const lcWorkflows = `[{"id":"wf-1","name":"Support intake","active":true,"nodes":[` +
	`{"id":"a","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent","typeVersion":1}],"connections":{}}]`

func lowcodeBundle(t *testing.T, account string, at time.Time, body string) Bundle {
	t.Helper()
	key, err := redact.NewKey(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	imp, _, err := lowcode.Read([]lowcode.File{{Name: "wf.json", Kind: lowcode.N8nWorkflows, Data: []byte(body), ModTime: at}},
		lowcode.Options{Tenant: tn, Platform: "n8n", Account: account, Now: at, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	res := lowcode.Records(imp, cat)
	sum := sha256.Sum256([]byte(account + body))
	return Bundle{Name: "n8n-" + account, SHA256: hex.EncodeToString(sum[:]), LowCode: "n8n:" + account, CollectedAt: at, Records: res.Records, Notes: res.Notes}
}

func lowcodeAgents(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.AgentKind == model.WorkflowAgent {
			out = append(out, a)
		}
	}
	return out
}

func TestLowcodeScopeIsNotAHost(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	snap, err := Take(opts(at), []Bundle{lowcodeBundle(t, lcAccount, at, lcWorkflows)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	as := lowcodeAgents(snap)
	if len(as) != 1 || as[0].Host != "" {
		t.Fatalf("agents %+v", as)
	}
	if snap.Coverage.LowCodeAccounts != 1 || snap.Coverage.HostsCollected != 0 || snap.Coverage.ReposScanned != 0 || snap.Coverage.SaaSAccounts != 0 {
		t.Errorf("a low-code account is not a host: %+v", snap.Coverage)
	}
	in := snap.Inputs[0]
	if in.LowCode != "n8n:"+lcAccount || in.Host != LowCodeScope(tn, "n8n", lcAccount) || in.Repo != "" || in.SaaS != "" {
		t.Errorf("input %+v", in)
	}
	found := false
	for _, f := range snap.Findings {
		if f.Rule == "MS-089" && f.Subject == as[0].ID {
			found = true
		}
		if f.Rule == "MS-100" && f.Subject == as[0].ID {
			t.Error("MS-089 takes the place of MS-100")
		}
	}
	if !found {
		t.Error("a workflow with no owner raises MS-089 in the census")
	}
}

func TestLowcodeTenantIsolation(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	b := lowcodeBundle(t, lcAccount, at, lcWorkflows)
	other := opts(at)
	other.Tenant = "other"
	if _, err := Take(other, []Bundle{b}, nil); err == nil {
		t.Error("a low-code import of one tenant entered another tenant's census")
	}
	b2 := lowcodeBundle(t, "second.acme.example", at, lcWorkflows)
	snap, err := Take(opts(at), []Bundle{b, b2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(lowcodeAgents(snap)) != 2 {
		t.Errorf("two accounts gave %d agents", len(lowcodeAgents(snap)))
	}
}

func TestLowcodeBundleCannotClaimMoreThanItsAccount(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	good := lowcodeBundle(t, lcAccount, at, lcWorkflows)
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
	agentMut := func(f func(a *model.Agent)) func(b *Bundle) {
		return func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					f(a)
				}
			}
		}
	}
	cases := map[string]func(b *Bundle){
		"another account's agent":   agentMut(func(a *model.Agent) { a.Modes[model.ModeLowcodeAccount] = model.T("someone-else") }),
		"an agent with a host":      agentMut(func(a *model.Agent) { a.Host = model.HostID(tn, "host-1") }),
		"a setting never written":   agentMut(func(a *model.Agent) { a.Modes["managed.permission_mode"] = model.T("bypassPermissions") }),
		"a coding agent":            agentMut(func(a *model.Agent) { a.AgentKind = model.CodingAgent }),
		"an agent with a forged ID": agentMut(func(a *model.Agent) { a.ID = model.AgentID(tn, "", a.Tool, "", lcAccount+":forged") }),
		"another platform's agent":  agentMut(func(a *model.Agent) { a.Tool = "zapier" }),
		"a host record": func(b *Bundle) {
			h := &model.Host{Common: model.Common{ID: LowCodeScope(tn, "n8n", lcAccount), Kind: model.KindHost, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Pointer: model.T("x")}}}}
			b.Records = append(b.Records, h)
		},
		"a permission that is not a low-code one": func(b *Bundle) {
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
	if snap := mk(cases["another account's agent"]); len(lowcodeAgents(snap)) != 0 {
		t.Error("a refused agent is in the census")
	}
}

func TestLowcodeStaleAndOlderImport(t *testing.T) {
	t0 := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	first, err := Take(opts(t0), []Bundle{lowcodeBundle(t, lcAccount, t0, lcWorkflows)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	later := t0.Add(40 * 24 * time.Hour)
	snap, err := Take(opts(later), nil, first)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Coverage.StaleLowCode) != 1 || !strings.HasPrefix(snap.Coverage.StaleLowCode[0], "n8n:") || snap.Coverage.LowCodeAccounts != 0 {
		t.Errorf("a scope older than host_stale_days is stale: %+v", snap.Coverage)
	}
	if len(lowcodeAgents(snap)) != 0 {
		t.Error("stale scope kept its agents")
	}
	older := t0.Add(-48 * time.Hour)
	if _, err := Take(opts(t0.Add(time.Hour)), []Bundle{lowcodeBundle(t, lcAccount, older, lcWorkflows)}, first); err == nil {
		t.Error("an older import replaced a newer one")
	}
}
