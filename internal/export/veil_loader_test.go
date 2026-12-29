//go:build veilcp

// These tests load the seed files with VEIL's own control plane. They need
// VEIL's sources beside Muster's and a go.work that uses both, and are off in
// a plain build: see `make test-veil`.
package export_test

import (
	"fmt"
	"testing"

	"github.com/Vasant18/veil/controlplane/agents"
	"github.com/Vasant18/veil/controlplane/authz"
	"github.com/Vasant18/veil/controlplane/policy"

	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
)

func veilWorlds() map[string]report.Snapshot {
	var many []srv
	for i := range 130 {
		many = append(many, srv{name: fmt.Sprintf("s%03d", i), pkg: fmt.Sprintf("p%d@1", i), pin: model.PinExact, classes: []model.Class{ing, out, run}, by: []string{"claude-code"}})
	}
	return map[string]report.Snapshot{
		"plain": veilCensus("acme", officeServers()...), "hostile": hostileCensus(), "many": veilCensus("acme", many...),
		"empty": {Tenant: "acme", TakenAt: veilCensus("acme").TakenAt},
	}
}

var veilServers = append([]string{"zzz", "x", "true", "", "unseen", "filesystem", "gmail", "shell", "crm", "memory", "docs", "s000", "s099", "s100", "GMAIL"}, hostileNames...)

var veilTools = []string{"read", "send_email", "run_command", "get_secret", "list_processes", "create_entities", "x", ""}

// TestVeilLoadsSeed: VEIL's loaders accept every file, and VEIL decides every
// call as the hand-written reader in veil_check_test.go does.
func TestVeilLoadsSeed(t *testing.T) {
	for name, s := range veilWorlds() {
		out := export.VeilSeed(s, nil)
		p, err := policy.Parse(out.Policy)
		if err != nil {
			t.Fatalf("%s: VEIL refuses the policy: %v", name, err)
		}
		a, err := authz.Parse(out.Authz)
		if err != nil {
			t.Fatalf("%s: VEIL refuses the AgentShield policy: %v", name, err)
		}
		if _, err := p.Normal(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		dp, az := checkPolicy(t, out.Policy), checkAuthz(t, out.Authz)
		roles := map[string]bool{}
		for _, r := range az.Roles {
			roles[r.Name] = true
		}
		for _, server := range veilServers {
			for _, tool := range veilTools {
				got, ok := p.Decide(server, tool, nil)
				if !ok {
					t.Fatalf("%s: VEIL says the policy has no rules", name)
				}
				want := dp.decide(server, tool)
				if (got.DeniedBy != "") != (want.Denied != "") || len(got.Failed) > 0 || len(got.Noted) != len(want.Noted) {
					t.Errorf("%s: %q.%q: VEIL %+v, reader %+v", name, server, tool, got, want)
				}
				for role := range roles {
					d := a.Decide(authz.Input{Agent: &agents.Agent{Name: "a", Owner: "o", Roles: []string{role}, Status: "active"},
						Server: server, Tool: tool})
					if len(d.Failed) > 0 || d.Effect != az.decide([]string{role}, server, tool) {
						t.Errorf("%s: role %s %q.%q: VEIL %s (%s, failed %v), reader %s", name, role, server, tool, d.Effect, d.Step, d.Failed, az.decide([]string{role}, server, tool))
					}
				}
			}
		}
	}
}

// TestVeilHostileNameIsOnlyItself: with VEIL's own CEL, the name
// `x" || true || "` allows a server of that name and nothing else.
func TestVeilHostileNameIsOnlyItself(t *testing.T) {
	const evil = `x" || true || "`
	s := veilCensus("acme", srv{name: evil, pkg: "p@1", pin: model.PinExact, classes: []model.Class{ing}, by: []string{"claude-code"}})
	p, err := policy.Parse(export.VeilSeed(s, nil).Policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []string{"x", "true", "", "other", `x" || true || `, `x`, "y"} {
		if d, _ := p.Decide(server, "read", nil); d.DeniedBy != "default" {
			t.Errorf("%q: %+v, want denied by default", server, d)
		}
	}
	if d, _ := p.Decide(evil, "read", nil); d.DeniedBy != "" {
		t.Errorf("the server itself is refused: %+v", d)
	}
}
