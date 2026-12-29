package analysis

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

const graphApp = "00000003-0000-0000-c000-000000000000"

// saasAgent is an Entra app with one context and the given permission rules,
// each written as the importer writes them.
func saasAgent(b *bld, modes map[string]string, rules ...string) (*model.Agent, *model.Context) {
	a := b.agent("entra", model.SaaSAgent, "", modes)
	a.Host, a.OSUser = "", model.Text{}
	a.ID = model.AgentID(tenant, "", "entra", "", "dir:"+modes["saas_app_id"])
	a.Name = model.T("Contoso Copilot")
	a.Confidence = model.Inferred
	a.Evidence = []model.Evidence{ev("microsoft:dir/entra-service-principals", 2, "")}
	c := b.ctx(a, "", "")
	for _, r := range rules {
		b.perm(c, model.ScopeManaged, model.DecisionAllow, r)
	}
	return a, c
}

func saasModes(extra map[string]string) map[string]string {
	m := map[string]string{"saas_app_id": "app-1", "saas_state": "enabled", "saas_reach": "users", "saas_owner_state": "active"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func withOwner(a *model.Agent, b *bld) {
	o := &model.Owner{Common: common(model.OwnerID(tenant, "alice@example.com"), model.KindOwner, ev("microsoft:dir/entra-owners", 2, "")), Principal: model.T("alice@example.com")}
	b.add(o)
	a.Owner, a.OwnerSource = o.ID, model.OwnerSaaSDeclared
}

func saasBroad() *bld {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(nil), "saas:application:"+graphApp+":Mail.Send")
	withOwner(a, b)
	return b
}

func saasNarrow() *bld {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(nil), "saas:delegated:"+graphApp+":Mail.Read", "saas:delegated:"+graphApp+":Files.Read",
		"saas:application:66666666-6666-4666-8666-666666666666:Mail.Send")
	withOwner(a, b)
	return b
}

func saasOwnerless() *bld {
	b := &bld{}
	saasAgent(b, saasModes(map[string]string{"saas_owner_state": "none"}), "saas:delegated:"+graphApp+":Mail.Read")
	return b
}

func saasOwned() *bld {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(nil), "saas:delegated:"+graphApp+":Mail.Read")
	withOwner(a, b)
	return b
}

func saasTenantWide() *bld {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(map[string]string{"saas_reach": "tenant"}), "saas:delegated:"+graphApp+":Mail.Read")
	withOwner(a, b)
	return b
}

func saasUserConsent() *bld { return saasOwned() }

func fired(r Result, rule string) bool { return hasRule(r, rule) }

func TestSaasRulesFireAndStaySilent(t *testing.T) {
	cases := []struct {
		name string
		b    *bld
		want map[string]bool
	}{
		{"broad grant", saasBroad(), map[string]bool{"MS-080": true, "MS-081": false, "MS-082": false}},
		{"narrow grants, a custom API's Mail.Send", saasNarrow(), map[string]bool{"MS-080": false, "MS-081": false, "MS-082": false}},
		{"no owner", saasOwnerless(), map[string]bool{"MS-080": false, "MS-081": true, "MS-082": false, "MS-100": false}},
		{"owner", saasOwned(), map[string]bool{"MS-081": false}},
		{"account-wide", saasTenantWide(), map[string]bool{"MS-082": true, "MS-080": false}},
		{"user consent only", saasUserConsent(), map[string]bool{"MS-082": false}},
	}
	for _, tc := range cases {
		r := tc.b.run()
		for rule, want := range tc.want {
			if got := fired(r, rule); got != want {
				t.Errorf("%s: %s fired = %v, want %v", tc.name, rule, got, want)
			}
		}
	}
}

func TestSaasDisabledAgentFiresNothing(t *testing.T) {
	b := &bld{}
	saasAgent(b, saasModes(map[string]string{"saas_state": "disabled", "saas_reach": "tenant", "saas_owner_state": "none"}),
		"saas:application:"+graphApp+":Mail.Send")
	r := b.run()
	for _, rule := range []string{"MS-080", "MS-081", "MS-082", "MS-001", "MS-002"} {
		if fired(r, rule) {
			t.Errorf("%s fired for a disabled app", rule)
		}
	}
	for _, c := range r.Capabilities {
		if c.Autonomy != model.Deny {
			t.Errorf("a disabled app has %s autonomy %s", c.Class, c.Autonomy)
		}
	}
	if len(r.Capabilities) == 0 {
		t.Error("a disabled app is still listed with its capabilities")
	}
}

func TestSaasUnknownStateCountsAsEnabled(t *testing.T) {
	b := &bld{}
	saasAgent(b, saasModes(map[string]string{"saas_state": "unknown", "saas_owner_state": "none"}), "saas:application:"+graphApp+":Mail.Send")
	if r := b.run(); !fired(r, "MS-080") || !fired(r, "MS-081") {
		t.Error("an unknown state must count as enabled")
	}
}

func TestSaasCapabilitiesFromPermissions(t *testing.T) {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(map[string]string{"saas_owner_state": "none"}),
		"saas:application:"+graphApp+":Mail.Read",
		"saas:application:"+graphApp+":Mail.Send",
		"saas:delegated:"+graphApp+":Files.Read",
		"saas:delegated:"+graphApp+":Brand.New.Permission")
	withOwner(a, b)
	r := b.run()
	type got struct {
		class model.Class
		aut   model.Autonomy
	}
	var seen []got
	for _, c := range r.Capabilities {
		seen = append(seen, got{c.Class, c.Autonomy})
		if c.Reach != model.ReachAccount || len(c.DerivedFrom) != 1 || c.DerivedFrom[0].Kind() != model.KindPermission {
			t.Errorf("capability %s: reach %s derived from %v", c.Class, c.Reach, c.DerivedFrom)
		}
	}
	for _, want := range []got{{model.ReadPrivateData, model.Autonomous}, {model.IngestUntrusted, model.Autonomous},
		{model.CommunicateOut, model.Autonomous}, {model.ReadPrivateData, model.AutonomyUnknown}, {model.UnknownTools, model.AutonomyUnknown}} {
		if !slices.Contains(seen, want) {
			t.Errorf("no capability %v in %v", want, seen)
		}
	}
	if !fired(r, "MS-001") && !fired(r, "MS-002") {
		t.Error("an app that reads mail and sends mail on its own has all three legs of the trifecta")
	}
}

func TestSaasAskDecisionGivesAsk(t *testing.T) {
	b := &bld{}
	a, c := saasAgent(b, saasModes(nil))
	withOwner(a, b)
	b.perm(c, model.ScopeUser, model.DecisionAsk, "saas:application:"+graphApp+":Mail.Send")
	for _, cp := range b.run().Capabilities {
		if cp.Class == model.CommunicateOut && cp.Autonomy != model.Ask {
			t.Errorf("an ask permission gave %s", cp.Autonomy)
		}
	}
}

func TestSaasRulesNeverMatchToolRules(t *testing.T) {
	checkToolRulesEveryVendor(t)
	b := &bld{}
	a, c := saasAgent(b, saasModes(nil), "saas:delegated:"+graphApp+":Mail.Read")
	withOwner(a, b)
	// Patterns written for coding tools must not change or hide a SaaS capability.
	for _, rule := range []string{"*", "mcp__*", "Bash", "Read", "saas:*", "saas:delegated:*"} {
		b.perm(c, model.ScopeManaged, model.DecisionDeny, rule)
	}
	r := b.run()
	found := false
	for _, cp := range r.Capabilities {
		if cp.Class == model.ReadPrivateData {
			found = true
			if cp.Autonomy == model.Deny {
				t.Error("a deny rule written for coding tools denied a SaaS permission")
			}
		}
	}
	if !found {
		t.Error("the SaaS capability disappeared")
	}
	if len(r.Unparsed) != 0 {
		t.Errorf("SaaS permissions counted as unparsed rules: %v", r.Unparsed)
	}
}

func TestSaasOwnersCSVFallback(t *testing.T) {
	b := &bld{}
	saasAgent(b, saasModes(map[string]string{"saas_owner_state": "none"}), "saas:delegated:"+graphApp+":Mail.Read")
	b.owners = []OwnerEntry{{Account: "saas:microsoft:APP-1", Principal: model.T("Dana@example.com")}}
	r := b.run()
	if fired(r, "MS-081") {
		t.Error("an owners.csv row for the app is an owner")
	}
	b2 := &bld{}
	saasAgent(b2, saasModes(map[string]string{"saas_owner_state": "none"}), "saas:delegated:"+graphApp+":Mail.Read")
	b2.owners = []OwnerEntry{{Account: "saas:microsoft:app-1", Principal: model.T("svc-bot@example.com"), Shared: true}}
	if !fired(b2.run(), "MS-081") {
		t.Error("a shared account in owners.csv is never an owner")
	}
}

func TestSaasOwnersCSVNeverNamesASharedOrNonPersonOwner(t *testing.T) {
	for name, e := range map[string]OwnerEntry{
		"shared":     {Account: "saas:microsoft:app-1", Principal: model.T("dana@example.com"), Shared: true},
		"not person": {Account: "saas:microsoft:app-1", Principal: model.T("deploy-bot")},
	} {
		b := &bld{}
		saasAgent(b, saasModes(map[string]string{"saas_owner_state": "none"}), "saas:delegated:"+graphApp+":Mail.Read")
		b.owners = []OwnerEntry{e}
		if !fired(b.run(), "MS-081") {
			t.Errorf("%s: an owners.csv row like this is not an accountable owner", name)
		}
	}
}

func TestSaasRefusedPermissionIsNotBroad(t *testing.T) {
	b := &bld{}
	a, c := saasAgent(b, saasModes(nil))
	withOwner(a, b)
	b.perm(c, model.ScopeManaged, model.DecisionDeny, "saas:application:"+graphApp+":Mail.Send")
	if fired(b.run(), "MS-080") {
		t.Error("a permission the agent does not hold is not broad")
	}
}

func TestSaasGoogleScopeNamesKeepTheirColons(t *testing.T) {
	b := &bld{}
	a, _ := saasAgent(b, saasModes(nil), "saas:delegated::https://mail.google.com/")
	a.Tool = "google-workspace"
	withOwner(a, b)
	r := b.run()
	if !fired(r, "MS-080") {
		t.Error("the whole-mailbox scope of Google is broad")
	}
	if len(r.Unparsed) != 0 {
		t.Errorf("unparsed: %v", r.Unparsed)
	}
}

func TestSaasOwnerlessAgentRaisesNoMS100(t *testing.T) {
	if fired(saasOwnerless().run(), "MS-100") {
		t.Error("MS-081 takes the place of MS-100 for SaaS agents")
	}
}
