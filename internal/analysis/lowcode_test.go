package analysis

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

const (
	lcWebhook = "lowcode:step:n8n-nodes-base.webhook"
	lcHTTP    = "lowcode:step:n8n-nodes-base.httpRequest"
	lcSet     = "lowcode:step:n8n-nodes-base.set"
	lcCodeTol = "lowcode:tool:@n8n/n8n-nodes-langchain.toolCode"
	lcCodeStp = "lowcode:step:n8n-nodes-base.code"
)

// lowcodeAgent is a workflow with one context and the given permission rules,
// each written as the importer writes them.
func lowcodeAgent(b *bld, platform string, modes map[string]string, rules ...string) (*model.Agent, *model.Context) {
	a := b.agent(platform, model.WorkflowAgent, "", modes)
	a.Host, a.OSUser = "", model.Text{}
	a.ID = model.AgentID(tenant, "", platform, "", "acct:"+modes["lowcode_id"])
	a.Name = model.T("Support intake")
	a.Confidence = model.Observed
	a.Evidence = []model.Evidence{ev("n8n/workflows.json", 2, "")}
	c := b.ctx(a, "", "")
	for _, r := range rules {
		b.perm(c, model.ScopeManaged, model.DecisionAllow, r)
	}
	return a, c
}

func lowcodeModes(extra map[string]string) map[string]string {
	m := map[string]string{"lowcode_id": "wf-1", "lowcode_account": "acct", "lowcode_state": "enabled", "lowcode_exposure": "internal",
		"lowcode_starts": "unattended", "lowcode_owner_state": "active"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func lowcodeOwned(a *model.Agent, b *bld) {
	o := &model.Owner{Common: common(model.OwnerID(tenant, "alice@example.com"), model.KindOwner, ev("n8n/users.json", 2, "")), Principal: model.T("alice@example.com")}
	b.add(o)
	a.Owner, a.OwnerSource = o.ID, model.OwnerLowcodeDeclared
}

func lowcodeRef(b *bld, a *model.Agent) {
	c := &model.Credential{Common: common(model.CredentialID(tenant, a.ID, model.PlaceReference, "", "gmailOAuth2 / Support mail"), model.KindCredential, ev("n8n/workflows.json", 9, "")),
		Agent: a.ID, Place: model.PlaceReference, KeyName: model.T("gmailOAuth2 / Support mail")}
	b.add(c)
}

func lowcodeAnonymousActs() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": "anonymous"}), lcWebhook, lcHTTP)
	lowcodeOwned(a, b)
	return b
}

func lowcodeAuthenticated() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": "authenticated"}), lcWebhook, lcHTTP)
	lowcodeOwned(a, b)
	return b
}

func lowcodeOwnerless() *bld {
	b := &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_owner_state": "none"}), lcSet)
	return b
}

func lowcodeOwnedAgent() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(nil), lcSet)
	lowcodeOwned(a, b)
	return b
}

func lowcodeCodeTool() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(nil), lcCodeTol)
	lowcodeOwned(a, b)
	return b
}

func lowcodeCodeOnMain() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(nil), lcCodeStp)
	lowcodeOwned(a, b)
	return b
}

func lowcodeAdmin() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "agentforce", lowcodeModes(map[string]string{"lowcode_run_as": "agent-user"}), "lowcode:identity:ModifyAllData")
	lowcodeOwned(a, b)
	return b
}

func lowcodeServiceOnly() *bld {
	b := &bld{}
	a, _ := lowcodeAgent(b, "agentforce", lowcodeModes(map[string]string{"lowcode_run_as": "agent-user"}), "lowcode:identity:AgentforceServiceAgentUser")
	lowcodeOwned(a, b)
	return b
}

func fireds(r Result, rules ...string) map[string]bool {
	out := map[string]bool{}
	for _, rule := range rules {
		out[rule] = hasRule(r, rule)
	}
	return out
}

func TestLowcodeRulesFireAndStaySilent(t *testing.T) {
	cases := []struct {
		name string
		b    *bld
		want map[string]bool
	}{
		{"anonymous webhook that sends", lowcodeAnonymousActs(), map[string]bool{"MS-086": true, "MS-087": false, "MS-089": false}},
		{"webhook with authentication", lowcodeAuthenticated(), map[string]bool{"MS-086": false}},
		{"no owner", lowcodeOwnerless(), map[string]bool{"MS-089": true, "MS-100": false, "MS-086": false}},
		{"owner", lowcodeOwnedAgent(), map[string]bool{"MS-089": false, "MS-100": false}},
		{"code tool", lowcodeCodeTool(), map[string]bool{"MS-087": true}},
		{"code node on the main path", lowcodeCodeOnMain(), map[string]bool{"MS-087": false}},
		{"administering run-as", lowcodeAdmin(), map[string]bool{"MS-088": true}},
		{"service permission only", lowcodeServiceOnly(), map[string]bool{"MS-088": false}},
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

func TestLowcodeAnonymousSeverityAndUrlSecret(t *testing.T) {
	sev := func(exposure string) (model.Severity, bool) {
		b := &bld{}
		a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": exposure}), lcWebhook, lcHTTP)
		lowcodeOwned(a, b)
		for _, f := range b.run().Findings {
			if f.Rule == "MS-086" {
				return f.Severity, true
			}
		}
		return 0, false
	}
	if s, ok := sev("anonymous"); !ok || s != model.High {
		t.Errorf("anonymous: %v %v", s, ok)
	}
	if s, ok := sev("url-secret"); !ok || s != model.Medium {
		t.Errorf("url-secret: %v %v", s, ok)
	}
	for _, e := range []string{"authenticated", "internal", ""} {
		if _, ok := sev(e); ok {
			t.Errorf("%q fired MS-086", e)
		}
	}
}

func TestLowcodeAnonymousWithoutActionIsQuiet(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": "anonymous"}), lcWebhook, lcSet)
	lowcodeOwned(a, b)
	if fired(b.run(), "MS-086") {
		t.Error("a webhook that only sets fields has nothing to act with")
	}
}

func TestLowcodeCredentialReferenceMakesAnonymousExposureFire(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": "anonymous"}), lcWebhook, lcSet)
	lowcodeOwned(a, b)
	lowcodeRef(b, a)
	if !fired(b.run(), "MS-086") {
		t.Error("an anonymous workflow that holds a credential reference must fire")
	}
}

func TestLowcodeUnresolvedWorkflowIsUnknownTools(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_exposure": "anonymous"}), lcWebhook, "lowcode:step:(unresolved-workflow)")
	lowcodeOwned(a, b)
	r := b.run()
	if !fired(r, "MS-086") {
		t.Error("a call that cannot be followed counts as unknown-tools and must fire")
	}
	if !slices.ContainsFunc(r.Capabilities, func(c model.Capability) bool { return c.Class == model.UnknownTools }) {
		t.Error("no unknown-tools capability")
	}
}

func TestLowcodeDisabledAgentFiresNothing(t *testing.T) {
	b := &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_state": "disabled", "lowcode_exposure": "anonymous", "lowcode_owner_state": "none"}),
		lcWebhook, lcHTTP, lcCodeTol)
	r := b.run()
	for _, rule := range []string{"MS-086", "MS-087", "MS-088", "MS-089", "MS-001", "MS-002"} {
		if fired(r, rule) {
			t.Errorf("%s fired for a disabled workflow", rule)
		}
	}
	if len(r.Capabilities) == 0 {
		t.Error("a disabled workflow is still listed with its capabilities")
	}
	for _, c := range r.Capabilities {
		if c.Autonomy != model.Deny {
			t.Errorf("a disabled workflow has %s autonomy %s", c.Class, c.Autonomy)
		}
	}
}

func TestLowcodeUnknownStateCountsAsEnabled(t *testing.T) {
	b := &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_state": "unknown", "lowcode_owner_state": "none"}), lcSet)
	if !fired(b.run(), "MS-089") {
		t.Error("an unknown state must count as enabled")
	}
}

func TestLowcodeCodeToolAskIsQuiet(t *testing.T) {
	b := &bld{}
	a, c := lowcodeAgent(b, "n8n", lowcodeModes(nil))
	lowcodeOwned(a, b)
	b.perm(c, model.ScopeManaged, model.DecisionAsk, lcCodeTol)
	if fired(b.run(), "MS-087") {
		t.Error("a code tool that asks first must not fire")
	}
}

func TestLowcodeZapierCodeToolFiresFromSyntheticRecords(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "zapier", lowcodeModes(nil), "lowcode:tool:Code by Zapier")
	lowcodeOwned(a, b)
	if !fired(b.run(), "MS-087") {
		t.Error("a Code by Zapier tool of an AI step must fire")
	}
}

func TestLowcodeSystemModeFlowIsPrivileged(t *testing.T) {
	for _, tc := range []struct {
		mode string
		want bool
	}{{"system-without-sharing", true}, {"user-mode", false}, {"", false}} {
		b := &bld{}
		a, _ := lowcodeAgent(b, "agentforce", lowcodeModes(map[string]string{"lowcode_run_as": "invoking-user"}), "lowcode:action:flow:"+tc.mode)
		if tc.mode == "" {
			b = &bld{}
			a, _ = lowcodeAgent(b, "agentforce", lowcodeModes(nil), "lowcode:action:flow")
		}
		lowcodeOwned(a, b)
		if got := fired(b.run(), "MS-088"); got != tc.want {
			t.Errorf("flow in %q: MS-088 fired = %v", tc.mode, got)
		}
	}
}

func TestLowcodeAdminNodeWithCredential(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "n8n", lowcodeModes(nil), "lowcode:step:n8n-nodes-base.n8n", "lowcode:identity:n8n-nodes-base.n8n")
	lowcodeOwned(a, b)
	if !fired(b.run(), "MS-088") {
		t.Error("a node that administers n8n and holds a credential must fire")
	}
	b = &bld{}
	a, _ = lowcodeAgent(b, "n8n", lowcodeModes(nil), "lowcode:step:n8n-nodes-base.n8n")
	lowcodeOwned(a, b)
	if fired(b.run(), "MS-088") {
		t.Error("an administering node without a credential holds no identity")
	}
}

func TestLowcodeUnresolvedGroupIsUnknownNotAdmin(t *testing.T) {
	b := &bld{}
	a, _ := lowcodeAgent(b, "agentforce", lowcodeModes(map[string]string{"lowcode_run_as": "agent-user"}), "lowcode:identity:"+unresolvedGroup)
	lowcodeOwned(a, b)
	r := b.run()
	if fired(r, "MS-088") {
		t.Error("a group that cannot be resolved is not shown to be privileged")
	}
	if !slices.ContainsFunc(r.Capabilities, func(c model.Capability) bool { return c.Class == model.UnknownTools }) {
		t.Error("the unresolved group must count as unknown-tools")
	}
}

func TestLowcodeOwnerFromOwnersFile(t *testing.T) {
	b := &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_owner_state": "none"}), lcSet)
	b.owners = []OwnerEntry{{Account: "lowcode:n8n:acct:wf-1", Principal: model.T("bob@example.com")}}
	r := b.run()
	if fired(r, "MS-089") {
		t.Error("an owners.csv row names the owner")
	}
	if len(r.Agents) != 1 || r.Agents[0].OwnerSource != model.OwnerFileOwner {
		t.Errorf("owner source: %+v", r.Agents)
	}
	b = &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_owner_state": "none"}), lcSet)
	b.owners = []OwnerEntry{{Account: "lowcode:n8n:acct:wf-1", Principal: model.T("ops-team"), Shared: true}}
	if !fired(b.run(), "MS-089") {
		t.Error("a shared account is never an owner")
	}
}

func TestLowcodeOwnerStatesNamedInFinding(t *testing.T) {
	b := &bld{}
	lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_owner_state": "departed", "lowcode_owner_detail": "1 of 1 owners left"}), lcSet)
	for _, f := range b.run().Findings {
		if f.Rule == "MS-089" {
			if got := f.Explanation.Raw(); !(strings.Contains(got, "disabled, gone or not a person") && strings.Contains(got, "1 of 1 owners left")) {
				t.Errorf("explanation: %s", got)
			}
			return
		}
	}
	t.Error("MS-089 did not fire")
}

func TestLowcodeRulesNeverMatchToolRules(t *testing.T) {
	b := &bld{}
	a, c := lowcodeAgent(b, "n8n", lowcodeModes(nil), lcHTTP)
	lowcodeOwned(a, b)
	for _, rule := range []string{"*", "mcp__*", "Bash", "Read", "lowcode:*", "lowcode:step:*"} {
		b.perm(c, model.ScopeManaged, model.DecisionDeny, rule)
	}
	r := b.run()
	found := false
	for _, cp := range r.Capabilities {
		if cp.Class == model.CommunicateOut {
			found = true
			if cp.Autonomy == model.Deny {
				t.Error("a deny rule written for coding tools denied a low-code step")
			}
		}
	}
	if !found {
		t.Error("the low-code capability disappeared")
	}
	if len(r.Unparsed) != 0 {
		t.Errorf("low-code permissions counted as unparsed rules: %v", r.Unparsed)
	}
}

func TestLowcodeStepAutonomyFollowsTrigger(t *testing.T) {
	aut := func(starts string) model.Autonomy {
		b := &bld{}
		a, _ := lowcodeAgent(b, "n8n", lowcodeModes(map[string]string{"lowcode_starts": starts}), lcHTTP)
		lowcodeOwned(a, b)
		for _, cp := range b.run().Capabilities {
			if cp.Class == model.CommunicateOut {
				return cp.Autonomy
			}
		}
		return ""
	}
	if got := aut("unattended"); got != model.Autonomous {
		t.Errorf("unattended: %s", got)
	}
	if got := aut("person"); got != model.AutonomyUnknown {
		t.Errorf("person: %s", got)
	}
}

func TestLowcodeNonAdminSystemPermissionIsNotPrivileged(t *testing.T) {
	custom := *cat
	custom.LowCodeSysPerms = append(slices.Clone(cat.LowCodeSysPerms),
		catalog.LowCodeSysPerm{Name: "ViewSetup", Classes: []model.Class{model.ReadPrivateData}, Admin: false, Confirmed: true, Source: "https://example.test/doc"})
	b := &bld{}
	a, _ := lowcodeAgent(b, "agentforce", lowcodeModes(map[string]string{"lowcode_run_as": "agent-user"}), "lowcode:identity:ViewSetup")
	lowcodeOwned(a, b)
	in := b.input()
	in.Catalog = &custom
	r := Run(in)
	if fired(r, "MS-088") {
		t.Error("a system permission that is not marked admin made the agent privileged")
	}
	if !slices.ContainsFunc(r.Capabilities, func(c model.Capability) bool { return c.Class == model.ReadPrivateData }) {
		t.Error("the permission's class is missing")
	}
}
