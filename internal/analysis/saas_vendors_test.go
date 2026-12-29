package analysis

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// vendorApp is a SaaS agent of one vendor and tool, with the permission rules
// its importer writes.
type vendorApp struct {
	vendor, tool, appID string
}

var (
	googleApp  = vendorApp{"google", "google-workspace", "client-1"}
	copilotApp = vendorApp{"microsoft", "copilot-studio", "env-1/a1"}
	slackApp   = vendorApp{"slack", "slack", "a012abcd0a0"}
	githubApp  = vendorApp{"github", "github-app", "100"}
	oktaApp    = vendorApp{"okta", "okta", "0oa1gjh63g214q0hq0g4"}
)

func (v vendorApp) agent(b *bld, modes map[string]string, rules ...string) (*model.Agent, *model.Context) {
	m := map[string]string{"saas_app_id": v.appID, "saas_state": "enabled", "saas_reach": "users", "saas_owner_state": "active"}
	for k, x := range modes {
		m[k] = x
	}
	a := b.agent(v.tool, model.SaaSAgent, "", m)
	a.Host, a.OSUser = "", model.Text{}
	a.ID = model.AgentID(tenant, "", v.tool, "", "acct:"+v.appID)
	a.Name = model.T("Example " + v.tool)
	a.Confidence = model.Inferred
	a.Evidence = []model.Evidence{ev(v.vendor+":acct/export", 2, "")}
	c := b.ctx(a, "", "")
	for _, r := range rules {
		b.perm(c, model.ScopeManaged, model.DecisionAllow, r)
	}
	return a, c
}

func (v vendorApp) owner(a *model.Agent, b *bld) {
	o := &model.Owner{Common: common(model.OwnerID(tenant, "alice@example.com"), model.KindOwner, ev(v.vendor+":acct/export", 2, "")), Principal: model.T("alice@example.com")}
	b.add(o)
	a.Owner, a.OwnerSource = o.ID, model.OwnerSaaSDeclared
}

// broad and narrow permission rules of each vendor, as the importer writes them.
var vendorPerms = map[string]struct{ broad, narrow []string }{
	"google-workspace": {[]string{"saas:delegated::https://mail.google.com/"},
		[]string{"saas:delegated::https://www.googleapis.com/auth/drive.file", "saas:delegated::gmail.readonly"}},
	"copilot-studio": {[]string{"saas:application:shared_office365:SendEmailV2"},
		[]string{"saas:application:shared_office365:GetEmailsV3", "saas:delegated:shared_sharepointonline:GetFileContent"}},
	"slack": {[]string{"saas:delegated::admin.users:write"},
		[]string{"saas:application::chat:write", "saas:application::channels:history"}},
	"github-app": {[]string{"saas:application::workflows:write"},
		[]string{"saas:application::contents:write", "saas:application::issues:read"}},
	"okta": {[]string{"saas:application::okta.users.manage"},
		[]string{"saas:application::okta.users.read", "saas:delegated::okta.apps.read"}},
}

func (v vendorApp) broadFx() *bld {
	b := &bld{}
	a, _ := v.agent(b, nil, vendorPerms[v.tool].broad...)
	v.owner(a, b)
	return b
}

func (v vendorApp) narrowFx() *bld {
	b := &bld{}
	a, _ := v.agent(b, nil, vendorPerms[v.tool].narrow...)
	v.owner(a, b)
	return b
}

func (v vendorApp) ownerlessFx() *bld {
	b := &bld{}
	v.agent(b, map[string]string{"saas_owner_state": "none"}, vendorPerms[v.tool].narrow...)
	return b
}

// ownedFx is the negative case of MS-081 for the vendor: an owner the
// importer found, or for Slack an owners.csv row that names a person.
func (v vendorApp) ownedFx() *bld {
	b := &bld{}
	if v.tool == "slack" {
		v.agent(b, map[string]string{"saas_owner_state": "none"}, vendorPerms[v.tool].narrow...)
		b.owners = []OwnerEntry{{Account: "saas:slack:" + v.appID, Principal: model.T("dana@example.com")}}
		return b
	}
	state := "active"
	if v.tool == "github-app" {
		state = "unchecked" // there is no GitHub users export
	}
	a, _ := v.agent(b, map[string]string{"saas_owner_state": state}, vendorPerms[v.tool].narrow...)
	v.owner(a, b)
	return b
}

func (v vendorApp) tenantWideFx() *bld {
	b := &bld{}
	a, _ := v.agent(b, map[string]string{"saas_reach": "tenant"}, vendorPerms[v.tool].narrow...)
	v.owner(a, b)
	return b
}

func (v vendorApp) usersOnlyFx() *bld {
	b := &bld{}
	a, _ := v.agent(b, nil, vendorPerms[v.tool].narrow...)
	v.owner(a, b)
	return b
}

// vendorRuleCases lists, for each rule, the vendors that evaluate it and the
// positive and negative fixture of each.
var vendorRuleCases = map[string]map[string][2]func() *bld{
	"MS-080": {
		"google-workspace": {googleApp.broadFx, googleApp.narrowFx}, "copilot-studio": {copilotApp.broadFx, copilotApp.narrowFx},
		"slack": {slackApp.broadFx, slackApp.narrowFx}, "github-app": {githubApp.broadFx, githubApp.narrowFx}, "okta": {oktaApp.broadFx, oktaApp.narrowFx},
	},
	"MS-081": {
		"google-workspace": {googleApp.ownerlessFx, googleApp.ownedFx}, "copilot-studio": {copilotApp.ownerlessFx, copilotApp.ownedFx},
		"slack": {slackApp.ownerlessFx, slackApp.ownedFx}, "github-app": {githubApp.ownerlessFx, githubApp.ownedFx}, "okta": {oktaApp.ownerlessFx, oktaApp.ownedFx},
	},
	"MS-082": {
		"copilot-studio": {copilotApp.tenantWideFx, copilotApp.usersOnlyFx}, "github-app": {githubApp.tenantWideFx, githubApp.usersOnlyFx},
		"okta": {oktaApp.tenantWideFx, oktaApp.usersOnlyFx},
	},
}

// TestSaasRuleFixturesPerVendor runs the positive and the negative fixture of
// every rule for every vendor that evaluates it, from testdata/rules/MS-xxx.
func TestSaasRuleFixturesPerVendor(t *testing.T) {
	for rule, vendors := range vendorRuleCases {
		for tool, cs := range vendors {
			for i, name := range []string{"positive", "negative"} {
				path := filepath.Join("testdata", "rules", rule, name+"-"+tool+".json")
				if *update {
					b, err := json.MarshalIndent(cs[i]().fixture(), "", "  ")
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				r := runFile(t, path)
				if got := hasRule(r, rule); got != (i == 0) {
					t.Errorf("%s %s %s: fired = %v", rule, tool, name, got)
				}
				for _, other := range []string{"MS-100"} {
					if hasRule(r, other) {
						t.Errorf("%s %s %s: %s fired for a SaaS agent", rule, tool, name, other)
					}
				}
			}
		}
	}
}

func TestSaasRulesTouchOnlyTheirOwnVendor(t *testing.T) {
	// The same permission text of two vendors is read from each vendor's own
	// catalogue entries: Slack's admin scope is not Okta's, and a Microsoft
	// resource ID is no GitHub permission.
	b := &bld{}
	a, _ := oktaApp.agent(b, nil, "saas:delegated::admin.users:write")
	oktaApp.owner(a, b)
	if fired(b.run(), "MS-080") {
		t.Error("a Slack scope name on an Okta app was read as broad")
	}
	b = &bld{}
	a, _ = slackApp.agent(b, nil, "saas:application::okta.users.manage", "saas:application::workflows:write")
	slackApp.owner(a, b)
	if fired(b.run(), "MS-080") {
		t.Error("Okta and GitHub permission names on a Slack app were read as broad")
	}
}

func TestSaasVendorOfEveryTool(t *testing.T) {
	for tool, vendor := range map[string]string{"entra": "microsoft", "copilot-studio": "microsoft", "google-workspace": "google",
		"slack": "slack", "github-app": "github", "okta": "okta"} {
		if got := saasVendor(tool); got != vendor {
			t.Errorf("%s: %s, want %s", tool, got, vendor)
		}
	}
}

func TestSaasEveryVendorsCapabilities(t *testing.T) {
	cases := map[string]struct {
		app  vendorApp
		rule string
		want []model.Class
		aut  model.Autonomy
	}{
		"slack bot posts":     {slackApp, "saas:application::chat:write", []model.Class{model.CommunicateOut}, model.Autonomous},
		"slack user reads":    {slackApp, "saas:delegated::channels:history", []model.Class{model.ReadPrivateData, model.IngestUntrusted}, model.AutonomyUnknown},
		"github workflows":    {githubApp, "saas:application::workflows:write", []model.Class{model.WriteData, model.ExecuteCode, model.Persist}, model.Autonomous},
		"github issues write": {githubApp, "saas:application::issues:write", []model.Class{model.CommunicateOut, model.WriteData, model.IngestUntrusted, model.ReadPrivateData}, model.Autonomous},
		"okta manage":         {oktaApp, "saas:application::okta.apps.manage", []model.Class{model.ManageIdentity, model.WriteData}, model.Autonomous},
		"okta read":           {oktaApp, "saas:delegated::okta.users.read", []model.Class{model.ReadPrivateData}, model.AutonomyUnknown},
		"copilot send":        {copilotApp, "saas:application:shared_office365:SendEmailV2", []model.Class{model.CommunicateOut}, model.Autonomous},
		"copilot web search":  {copilotApp, "saas:application:copilot-studio:web-search", []model.Class{model.IngestUntrusted}, model.Autonomous},
		"unknown permission":  {oktaApp, "saas:application::okta.somethingNew.read", []model.Class{model.UnknownTools}, model.Autonomous},
	}
	for name, tc := range cases {
		b := &bld{}
		a, _ := tc.app.agent(b, nil, tc.rule)
		tc.app.owner(a, b)
		var got []model.Class
		for _, c := range b.run().Capabilities {
			got = append(got, c.Class)
			if c.Autonomy != tc.aut {
				t.Errorf("%s: %s has autonomy %s, want %s", name, c.Class, c.Autonomy, tc.aut)
			}
		}
		slices.Sort(got)
		want := slices.Clone(tc.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: classes %v, want %v", name, got, want)
		}
	}
}

// checkToolRulesEveryVendor puts permission patterns written for coding tools
// beside the permissions of each vendor's agent: they must change nothing.
func checkToolRulesEveryVendor(t *testing.T) {
	t.Helper()
	for _, app := range []vendorApp{googleApp, copilotApp, slackApp, githubApp, oktaApp} {
		b := &bld{}
		a, c := app.agent(b, nil, vendorPerms[app.tool].narrow[0])
		app.owner(a, b)
		for _, rule := range []string{"*", "mcp__*", "Bash", "Read", "saas:*", "saas:delegated:*", "saas:application:*"} {
			b.perm(c, model.ScopeManaged, model.DecisionDeny, rule)
		}
		r := b.run()
		classes := 0
		for _, cp := range r.Capabilities {
			classes++
			if cp.Autonomy == model.Deny {
				t.Errorf("%s: a deny rule written for coding tools denied a SaaS permission", app.tool)
			}
		}
		if classes == 0 {
			t.Errorf("%s: the SaaS capability disappeared", app.tool)
		}
		if len(r.Unparsed) != 0 {
			t.Errorf("%s: SaaS permissions counted as unparsed rules: %v", app.tool, r.Unparsed)
		}
	}
}
