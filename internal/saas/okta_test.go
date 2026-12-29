package saas

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestOktaRevokedGrantIgnored(t *testing.T) {
	imp, _ := mustRead(t, Okta, oktaAccount, oktaSet("zz")...)
	if len(imp.Rows.OktaGrants) != 3 {
		t.Fatalf("every grant row is read: %+v", imp.Rows.OktaGrants)
	}
	res := recordsOf(t, imp)
	triage := agentNamed(res, "Triage Agent")
	if triage == nil {
		t.Fatal("no agent")
	}
	want := []string{"managed saas:application::okta.users.manage"}
	if got := permsOf(res, triage); !slices.Equal(got, want) {
		t.Errorf("only an ACTIVE grant gives a permission, and client_credentials acts on its own: %v", got)
	}
	if mode(triage, model.ModeSaaSBroad) != "okta.users.manage" || mode(triage, model.ModeSaaSReach) != "tenant" {
		t.Errorf("modes %+v", triage.Modes)
	}
	// The revoked grant alone leaves an app with no permission and nothing broad.
	only := jfile(OktaGrants, `[{"clientId":"cid-1","scopeId":"okta.users.manage","status":"REVOKED","source":"ADMIN"}]`)
	imp, _ = mustRead(t, Okta, oktaAccount, jfile(OktaApps, oktaApps("zz")), only)
	res = recordsOf(t, imp)
	a := agentNamed(res, "Triage Agent")
	if a != nil {
		t.Errorf("a revoked grant made an app an agent: %+v", a.Modes)
	}
}

func TestOktaAgentsOwnersAndStates(t *testing.T) {
	imp, notices := mustRead(t, Okta, oktaAccount, oktaSet("zz")...)
	res := recordsOf(t, imp)
	triage := agentNamed(res, "Triage Agent")
	if triage.Tool != "okta" || triage.Confidence != model.Presumed || mode(triage, model.ModeSaaSWhy) != "broad" || mode(triage, model.ModeSaaSState) != "enabled" {
		t.Errorf("%+v", triage)
	}
	if triage.Owner != model.OwnerID("acme", "alice@acme.example") || mode(triage, model.ModeSaaSOwnerState) != "active" {
		t.Errorf("owner from okta-owners, state from okta-users: %q %q", triage.Owner, mode(triage, model.ModeSaaSOwnerState))
	}
	support := agentNamed(res, "Support Agent")
	if support == nil || support.Confidence != model.Observed || mode(support, model.ModeSaaSAppID) != "0oa9" || mode(support, model.ModeSaaSWhy) != "vendor" {
		t.Errorf("an AI agent is observed, keyed by its app instance: %+v", support)
	}
	if agentNamed(res, "Salesforce") != nil {
		t.Error("a SAML app with a read scope is not an agent")
	}
	if !containsNotice(notices, "carry no sign of a missing page") {
		t.Errorf("%v", notices)
	}
	if len(imp.RulesNotEvaluated) != 0 {
		t.Errorf("%+v", imp.RulesNotEvaluated)
	}
}

func TestOktaAIAgentLinksToItsApp(t *testing.T) {
	apps := `[{"id":"0oa5","label":"Plain Label","status":"ACTIVE","credentials":{"oauthClient":{"client_id":"cid-5"}}},{"id":"0oa6","label":"Other","status":"ACTIVE"}]`
	byInstance := `{"data":[{"id":"w1","profile":{"name":"Linked Agent"},"signOnProvider":{"appInstanceId":"0oa5"},"status":"ACTIVE"}]}`
	byClient := `{"data":[{"id":"w1","profile":{"name":"Linked Agent"},"oauthClient":{"clientId":"cid-5"},"status":"ACTIVE"}]}`
	alone := `{"data":[{"id":"W1","profile":{"name":"Linked Agent"}}]}`
	for name, doc := range map[string]string{"app instance": byInstance, "client ID": byClient} {
		imp, _ := mustRead(t, Okta, oktaAccount, jfile(OktaApps, apps), jfile(OktaAIAgents, doc))
		res := recordsOf(t, imp)
		var n int
		for _, r := range res.Records {
			if a, ok := r.(*model.Agent); ok {
				n++
				if a.Confidence != model.Observed || mode(a, model.ModeSaaSAppID) != "0oa5" {
					t.Errorf("%s: %+v", name, a)
				}
			}
		}
		if n != 1 {
			t.Errorf("%s: an AI agent and its app are one record, got %d", name, n)
		}
	}
	imp, _ := mustRead(t, Okta, oktaAccount, jfile(OktaAIAgents, alone))
	if a := agentNamed(recordsOf(t, imp), "Linked Agent"); a == nil || mode(a, model.ModeSaaSAppID) != "agent:w1" {
		t.Errorf("an AI agent with no app still stays: %+v", a)
	}
	inactive := strings.Replace(byInstance, "ACTIVE", "INACTIVE", 1)
	imp, _ = mustRead(t, Okta, oktaAccount, jfile(OktaAIAgents, inactive))
	if a := agentNamed(recordsOf(t, imp), "Linked Agent"); a == nil || mode(a, model.ModeSaaSState) != "disabled" {
		t.Errorf("%+v", a)
	}
}

func TestOktaGrantSources(t *testing.T) {
	apps := jfile(OktaApps, `[{"id":"0oa1","label":"Notes Copilot","status":"ACTIVE","credentials":{"oauthClient":{"client_id":"cid-1"}},"settings":{"oauthClient":{"grant_types":["authorization_code"]}}}]`)
	grants := jfile(OktaGrants, `[{"clientId":"cid-1","scopeId":"okta.users.read","status":"ACTIVE","source":"END_USER","userId":"u1"},`+
		`{"clientId":"cid-1","scopeId":"okta.apps.read","status":"ACTIVE","source":"END_USER","userId":"u2"}]`)
	users := jfile(OktaUsers, `[{"id":"u1","status":"ACTIVE","profile":{"login":"a@acme.example"}},{"id":"u2","status":"ACTIVE","profile":{"login":"b@acme.example"}}]`)
	imp, _ := mustRead(t, Okta, oktaAccount, apps, grants, users)
	res := recordsOf(t, imp)
	a := agentNamed(res, "Notes Copilot")
	if a == nil || mode(a, model.ModeSaaSReach) != "users" || mode(a, model.ModeSaaSGranting) != "2" || a.Owner != "" || mode(a, model.ModeSaaSOwnerState) != "none" {
		t.Fatalf("two users granted: no owner, no account-wide reach: %+v", a)
	}
	want := []string{"user saas:delegated::okta.apps.read", "user saas:delegated::okta.users.read"}
	if got := permsOf(res, a); !slices.Equal(got, want) {
		t.Errorf("an app without client_credentials acts for a user: %v", got)
	}
	one := jfile(OktaGrants, `[{"clientId":"cid-1","scopeId":"okta.users.read","status":"ACTIVE","source":"END_USER","userId":"u1"}]`)
	imp, _ = mustRead(t, Okta, oktaAccount, apps, one, users)
	a = agentNamed(recordsOf(t, imp), "Notes Copilot")
	if a.Owner != model.OwnerID("acme", "a@acme.example") || a.OwnerSource != model.OwnerConsent {
		t.Errorf("the one user who granted is the owner, by consent: %q %q", a.Owner, a.OwnerSource)
	}
	// A grant with a source that says neither is read as the riskier one.
	odd := jfile(OktaGrants, `[{"clientId":"cid-1","scopeId":"okta.users.read","status":"ACTIVE"}]`)
	imp, _ = mustRead(t, Okta, oktaAccount, apps, odd)
	if a := agentNamed(recordsOf(t, imp), "Notes Copilot"); a == nil || mode(a, model.ModeSaaSReach) != "tenant" {
		t.Errorf("%+v", a)
	}
	if !slices.Contains(imp.Rows.OktaGrants[0].Unreadable, "source") {
		t.Errorf("%+v", imp.Rows.OktaGrants[0])
	}
}

func TestOktaOwnerKinds(t *testing.T) {
	apps := jfile(OktaApps, `[{"id":"0oa1","orn":"orn:1","label":"Triage Copilot","status":"ACTIVE"}]`)
	grants := jfile(OktaGrants, `[{"clientId":"0oa1","scopeId":"okta.users.read","status":"ACTIVE","source":"ADMIN"}]`)
	owners := func(principals string) File {
		return jfile(OktaOwners, `{"data":[{"parentResourceOrn":"orn:1","principals":[`+principals+`]}]}`)
	}
	person := func(id, kind string) string {
		return `{"id":"` + id + `","type":"` + kind + `","profile":{"email":"` + id + `@acme.example","name":"N"}}`
	}
	users := func(rows string) File { return jfile(OktaUsers, `[`+rows+`]`) }
	user := func(id, status string) string {
		return `{"id":"` + id + `","status":"` + status + `","profile":{"login":"` + id + `@acme.example","email":"` + id + `@acme.example"}}`
	}
	cases := map[string]struct {
		files []File
		owner string
		state string
	}{
		"a user, active":                 {[]File{owners(person("u1", "users")), users(user("u1", "ACTIVE"))}, "u1@acme.example", "active"},
		"a suspended user":               {[]File{owners(person("u1", "users")), users(user("u1", "SUSPENDED"))}, "", "disabled"},
		"a deprovisioned user":           {[]File{owners(person("u1", "users")), users(user("u1", "DEPROVISIONED"))}, "", "departed"},
		"missing from a complete users":  {[]File{owners(person("u1", "users")), users(user("u2", "ACTIVE"))}, "", "departed"},
		"users absent":                   {[]File{owners(person("u1", "users"))}, "u1@acme.example", "unchecked"},
		"only a group":                   {[]File{owners(person("g1", "groups")), users(user("u1", "ACTIVE"))}, "", "disabled"},
		"a group and an active user":     {[]File{owners(person("g1", "groups") + "," + person("u1", "users")), users(user("u1", "ACTIVE"))}, "u1@acme.example", "active"},
		"a type that says neither":       {[]File{owners(person("u1", "robot")), users(user("u1", "ACTIVE"))}, "", "disabled"},
		"a shared account":               {[]File{owners(person("u1", "users")), users(`{"id":"u1","status":"ACTIVE","profile":{"login":"admin@acme.example"}}`)}, "", "disabled"},
		"a shared account, users absent": {[]File{owners(`{"id":"u1","type":"users","profile":{"email":"admin@acme.example"}}`)}, "", "disabled"},
		"no owner declared":              {[]File{users(user("u1", "ACTIVE"))}, "", "none"},
	}
	for name, tc := range cases {
		imp, _ := mustRead(t, Okta, oktaAccount, append([]File{apps, grants}, tc.files...)...)
		a := agentNamed(recordsOf(t, imp), "Triage Copilot")
		if a == nil {
			t.Errorf("%s: no agent", name)
			continue
		}
		if got := mode(a, model.ModeSaaSOwnerState); got != tc.state {
			t.Errorf("%s: state %q, want %q", name, got, tc.state)
		}
		if (tc.owner == "") != (a.Owner == "") || tc.owner != "" && a.Owner != model.OwnerID("acme", tc.owner) {
			t.Errorf("%s: owner %q", name, a.Owner)
		}
	}
}

func TestOktaOtherHostRefused(t *testing.T) {
	foreign := strings.Replace(oktaApps("zz"), "https://"+oktaAccount+"/api/v1/apps/0oa2", "https://globex.okta.example/api/v1/apps/0oa2", 1)
	_, _, err := readFor(Okta, oktaAccount, jfile(OktaApps, foreign))
	refusedWith(t, err, "another Okta org")
	refusedWith(t, err, `"globex.okta.example"`)
	for _, spoof := range []string{"https://" + oktaAccount + "@evil.example/x", "https://evil.example/" + oktaAccount, "https://" + oktaAccount + ".evil.example/x"} {
		doc := `[{"id":"1","label":"l","status":"ACTIVE","_links":{"self":{"href":"` + spoof + `"}}}]`
		if _, _, err := readFor(Okta, oktaAccount, jfile(OktaApps, doc)); err == nil {
			t.Errorf("%s was accepted as the org host", spoof)
		}
	}
	// A port, the case of the name and the logo's static host change nothing.
	ok := `[{"id":"1","label":"l","status":"ACTIVE","_links":{"self":{"href":"https://ACME.okta.example:443/api/v1/apps/1"},"logo":[{"href":"https://op1static.oktacdn.com/x.png"}]}}]`
	mustRead(t, Okta, oktaAccount, jfile(OktaApps, ok))
	// The wrapper's own link is checked too.
	_, _, err = readFor(Okta, oktaAccount, jfile(OktaAIAgents, strings.Replace(oktaAgents, "acme.okta.example", "globex.okta.example", 1)))
	refusedWith(t, err, "another Okta org")
	_, notices := mustRead(t, Okta, oktaAccount, jfile(OktaGrants, oktaGrants))
	if !containsNotice(notices, "no Okta file names the org host") {
		t.Errorf("a file with no link says nothing about its org: %v", notices)
	}
}

func TestOktaErrorBodyRefused(t *testing.T) {
	body := `{"errorCode":"E0000011","errorSummary":"Invalid token provided","errorLink":"E0000011","errorId":"oae1","errorCauses":[]}`
	for _, k := range []Kind{OktaApps, OktaGrants, OktaUsers, OktaOwners, OktaAIAgents} {
		_, _, err := readFor(Okta, oktaAccount, jfile(k, body))
		refusedWith(t, err, "vendor error response")
	}
	imp, _ := mustRead(t, Okta, oktaAccount, jfile(OktaGrants, `[]`))
	if imp.Files[0].Rows != 0 {
		t.Error("an empty list is an empty list")
	}
}

func TestOktaNextLinkAndLimits(t *testing.T) {
	_, _, err := readFor(Okta, oktaAccount, jfile(OktaOwners, oktaOwners(true)))
	refusedWith(t, err, "partial")
	_, _, err = readFor(Okta, oktaAccount, jfile(OktaAIAgents, strings.Replace(oktaAgents, `"self":{"href":"https://acme.okta.example/workload-principals/api/v2/ai-agents"}`,
		`"self":{"href":"https://acme.okta.example/x"},"next":{"href":"https://acme.okta.example/y"}`, 1)))
	refusedWith(t, err, "partial")
	// One call per app: several files of one kind are joined, whatever their number.
	a := jfile(OktaOwners, oktaOwners(false))
	b := jfile(OktaOwners, strings.Replace(oktaOwners(false), "0oa1", "0oa2", 1))
	imp, notices := mustRead(t, Okta, oktaAccount, a, b)
	if imp.Partial || len(imp.Rows.OktaOwners) != 2 || !containsNotice(notices, "joined from 2 files; a missing page cannot be detected") {
		t.Errorf("%v %+v", notices, imp.Files)
	}
	var rows []string
	for i := range 200 {
		rows = append(rows, fmt.Sprintf(`{"id":"u%d","status":"ACTIVE","profile":{"login":"u%d@acme.example"}}`, i, i))
	}
	_, notices = mustRead(t, Okta, oktaAccount, jfile(OktaUsers, "["+strings.Join(rows, ",")+"]"))
	if !containsNotice(notices, "a multiple of 200") {
		t.Errorf("%v", notices)
	}
	_, notices = mustRead(t, Okta, oktaAccount, jfile(OktaUsers, "["+strings.Join(rows[:199], ",")+"]"))
	if containsNotice(notices, "a multiple of 200") {
		t.Errorf("%v", notices)
	}
}

func TestOktaWithoutGrantsListsRulesNotEvaluated(t *testing.T) {
	imp, _ := mustRead(t, Okta, oktaAccount, jfile(OktaApps, oktaApps("zz")))
	rules := ""
	for _, n := range imp.RulesNotEvaluated {
		rules += n.Rule + " "
	}
	if rules != "MS-080 MS-082 " {
		t.Errorf("%q", rules)
	}
}

func TestOktaUnresolvedGrantKept(t *testing.T) {
	grants := jfile(OktaGrants, `[{"clientId":"ghost-client","scopeId":"okta.apps.manage","status":"ACTIVE","source":"ADMIN"}]`)
	apps := jfile(OktaApps, `[{"id":"0oa1","label":"Notes Copilot","status":"ACTIVE"}]`)
	imp, _ := mustRead(t, Okta, oktaAccount, apps, grants)
	res := recordsOf(t, imp)
	a := agentNamed(res, "(unnamed app ghost-client)")
	if a == nil || a.Confidence != model.Presumed || mode(a, model.ModeSaaSWhy) != "broad" {
		t.Fatalf("a grant whose client is not in the app list is kept: %+v", a)
	}
}

func TestOktaUserStates(t *testing.T) {
	doc := `[{"id":"1","status":"ACTIVE"},{"id":"2","status":"SUSPENDED"},{"id":"3","status":"DEPROVISIONED"},{"id":"4","status":"LOCKED_OUT"},{"id":"5","status":"MYSTERY"},{"id":"6","status":"staged"}]`
	imp, _ := mustRead(t, Okta, oktaAccount, jfile(OktaUsers, doc))
	var got []string
	for _, u := range imp.Rows.Users {
		got = append(got, u.State)
	}
	if strings.Join(got, " ") != "active disabled departed active unknown active" {
		t.Errorf("%v", got)
	}
	if !slices.Contains(imp.Rows.Users[4].Unreadable, "status") {
		t.Errorf("%+v", imp.Rows.Users[4])
	}
}

func TestOktaInactiveAppIsDisabled(t *testing.T) {
	apps := jfile(OktaApps, `[{"id":"0oa1","label":"Old Copilot","status":"INACTIVE"},{"id":"0oa2","label":"Live Copilot","status":"ACTIVE"}]`)
	imp, _ := mustRead(t, Okta, oktaAccount, apps)
	res := recordsOf(t, imp)
	if a := agentNamed(res, "Old Copilot"); a == nil || mode(a, model.ModeSaaSState) != "disabled" {
		t.Errorf("an inactive app: %+v", a)
	}
	if a := agentNamed(res, "Live Copilot"); a == nil || mode(a, model.ModeSaaSState) != "enabled" {
		t.Errorf("an active app: %+v", a)
	}
}

func TestOktaGrantToUnlistedClientIsPresumed(t *testing.T) {
	grants := jfile(OktaGrants, `[{"clientId":"ghost-client","scopeId":"okta.users.read","status":"ACTIVE","source":"ADMIN"}]`)
	apps := jfile(OktaApps, `[{"id":"0oa1","label":"Notes Copilot","status":"ACTIVE"}]`)
	imp, _ := mustRead(t, Okta, oktaAccount, apps, grants)
	a := agentNamed(recordsOf(t, imp), "(unnamed app ghost-client)")
	if a == nil || a.Confidence != model.Presumed || mode(a, model.ModeSaaSWhy) != "unlisted" {
		t.Fatalf("a grant to a client that is not in the app list is kept as unlisted: %+v", a)
	}
}
