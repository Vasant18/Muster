package saas

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func agentNames(res Result) []string {
	var out []string
	for _, r := range res.Records {
		if a, ok := r.(*model.Agent); ok {
			out = append(out, a.Name.Raw())
		}
	}
	return out
}

func TestSaasPartialNeverProvesAbsenceEveryVendor(t *testing.T) {
	for _, vc := range vendorCases() {
		if vc.partial == nil {
			continue
		}
		full := recordsOf(t, firstOf(mustRead(t, vc.vendor, vc.account, vc.set("x")...)))
		part, _, err := Read(vc.partial(), Options{Tenant: "acme", Vendor: vc.vendor, Account: vc.account, Now: now, Partial: true})
		if err != nil {
			t.Fatalf("%s: %v", vc.name, err)
		}
		partRes := recordsOf(t, part)
		joined, msg := Carry(partRes, full)
		if !strings.Contains(msg, "carried from the last complete import") {
			t.Errorf("%s: message %q", vc.name, msg)
		}
		for _, r := range full.Records {
			a, ok := r.(*model.Agent)
			if !ok {
				continue
			}
			var got *model.Agent
			for _, j := range joined.Records {
				if ja, ok := j.(*model.Agent); ok && ja.ID == a.ID {
					got = ja
				}
			}
			if got == nil {
				t.Errorf("%s: %s was dropped by a partial import", vc.name, a.Name)
				continue
			}
			if mode(got, model.ModeSaaSCarried) != "true" && agentNamed(partRes, a.Name.Raw()) == nil {
				t.Errorf("%s: %s is carried without saying so", vc.name, a.Name)
			}
			for _, p := range permsOf(full, a) {
				if !slices.Contains(permsOf(joined, got), p) {
					t.Errorf("%s: %s lost %q", vc.name, a.Name, p)
				}
			}
		}
		for _, r := range full.Records {
			if o, ok := r.(*model.Owner); ok {
				found := false
				for _, j := range joined.Records {
					if jo, ok := j.(*model.Owner); ok && jo.ID == o.ID {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: an owner was dropped by a partial import", vc.name)
				}
			}
		}
	}
}

func firstOf(imp *Import, _ []string) *Import { return imp }

func TestSaasHostileStringsStayTextEveryVendor(t *testing.T) {
	hostile := "=cmd|' /C calc'!A0\x1b[31m Copilot"
	csvName := `"` + strings.ReplaceAll(hostile, `"`, `""`) + `"`
	cases := map[string]struct {
		vendor, account string
		files           []File
	}{
		"google": {Google, "acme.example", []File{file(GoogleAppsConfigured, "ID,App name,API scopes,Access\nc1,"+csvName+",gmail.readonly,Trusted\n")}},
		"copilot": {Microsoft, msAccount, []File{jfile(CopilotInventory, cpDoc("0",
			cpAgent("a1", "env-1", `"displayName":`+marshal(t, hostile))))}},
		"slack":  {Slack, slackAccount, []File{file(SlackApps, "App ID,App name,Scopes\nA1,"+csvName+",chat:write\n")}},
		"github": {GitHub, ghAccount, []File{jfile(GitHubInstallations, ghDoc(1, ghInstall("1", "100", strings.Trim(marshal(t, hostile), `"`), "all", `{"contents":"read"}`, "")))}},
		"okta": {Okta, oktaAccount, []File{jfile(OktaApps, `[{"id":"0oa1","name":"oidc_client","label":`+marshal(t, hostile)+
			`,"status":"ACTIVE","signOnMode":"OPENID_CONNECT"}]`)}},
	}
	for name, tc := range cases {
		imp, _ := mustRead(t, tc.vendor, tc.account, tc.files...)
		if !slices.Contains(agentNames(recordsOf(t, imp)), hostile) {
			t.Errorf("%s: a hostile name changed or lost the agent: %q", name, agentNames(recordsOf(t, imp)))
		}
	}
}

func TestSaasUnresolvedGrantKeptEveryVendor(t *testing.T) {
	// An operation, scope or permission the catalogue does not know stays as an unknown permission.
	cases := map[string]struct {
		vendor, account string
		files           []File
		name            string
		want            string
	}{
		"copilot": {Microsoft, msAccount, []File{jfile(CopilotInventory, cpDoc("0", cpAgent("a1", "env-1", `"displayName":"Notes Copilot","createdBy":"u1",`+
			`"powerPlatformConnectors":[{"connectorId":"shared_brandnew","operations":[{"operationId":"Mystery","usedAs":"Tool","isEnabled":true,"requiresEndUserConsent":false,"connectionProvider":"Maker"}]}]`)))},
			"Notes Copilot", "saas:application:shared_brandnew:Mystery"},
		"slack": {Slack, slackAccount, []File{file(SlackApps, "App ID,App name,Scopes\nA1,Notes Copilot,brand.new:scope\n")},
			"Notes Copilot", "saas:delegated::brand.new:scope"},
		"github": {GitHub, ghAccount, []File{jfile(GitHubInstallations, ghDoc(1, ghInstall("1", "100", "notes-copilot", "all", `{"brand_new":"write"}`, "")))},
			"notes-copilot", "saas:application::brand_new:write"},
		"okta": {Okta, oktaAccount, []File{jfile(OktaApps, `[{"id":"0oa1","label":"Notes Copilot","status":"ACTIVE","signOnMode":"OPENID_CONNECT"}]`),
			jfile(OktaGrants, `[{"clientId":"0oa1","scopeId":"okta.brandnew.manage","status":"ACTIVE","source":"ADMIN"}]`)},
			"Notes Copilot", "saas:delegated::okta.brandnew.manage"},
	}
	for name, tc := range cases {
		res := recordsOf(t, firstOf(mustRead(t, tc.vendor, tc.account, tc.files...)))
		a := agentNamed(res, tc.name)
		if a == nil {
			t.Errorf("%s: an unknown permission hid the agent: %v", name, agentNames(res))
			continue
		}
		found := false
		for _, p := range permsOf(res, a) {
			if strings.HasSuffix(p, tc.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: permissions %v lack %s", name, permsOf(res, a), tc.want)
		}
	}
}
