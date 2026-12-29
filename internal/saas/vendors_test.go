package saas

import (
	"encoding/json"
	"strings"
	"testing"
)

// Fixtures for the vendors that follow Entra and Google. They are written by
// hand from the vendors' documented shapes and hold no real data.

const (
	msAccount    = "8d1f2c3a-0000-4000-8000-000000000000"
	slackAccount = "T012AB3C4"
	ghAccount    = "acme"
	oktaAccount  = "acme.okta.example"
)

func jfile(k Kind, doc string) File {
	return File{Name: string(k) + ".json", Kind: k, Data: []byte(doc), ModTime: older}
}

func readFor(vendor, account string, files ...File) (*Import, []string, error) {
	return Read(files, Options{Tenant: "acme", Vendor: vendor, Account: account, Now: now})
}

func mustRead(t *testing.T, vendor, account string, files ...File) (*Import, []string) {
	t.Helper()
	imp, notices, err := readFor(vendor, account, files...)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

// ---- Copilot Studio

func cpAgent(name, env, props string) string {
	return `{"id":"/providers/inventory/` + name + `","name":"` + name + `","type":"microsoft.copilotstudio/agents","tenantId":"` + msAccount +
		`","properties":{"environmentId":"` + env + `",` + props + `}}`
}

func cpDoc(trunc string, rows ...string) string {
	return `{"totalRecords":` + itoa(len(rows)) + `,"count":` + itoa(len(rows)) + `,"resultTruncated":` + trunc + `,"skipToken":"","data":[` + strings.Join(rows, ",") + `]}`
}

const cpOps = `[{"connectorId":"shared_office365","operations":[` +
	`{"operationId":"SendEmailV2","usedAs":"Tool","isEnabled":true,"requiresEndUserConsent":false,"connectionProvider":"Maker"},` +
	`{"operationId":"GetEmailsV3","usedAs":"Tool","isEnabled":true,"requiresEndUserConsent":true,"connectionProvider":"User"}]},` +
	`{"connectorId":"shared_sharepointonline","operations":[` +
	`{"operationId":"DeleteFile","usedAs":"Tool","isEnabled":false,"requiresEndUserConsent":false,"connectionProvider":"Maker"}]}]`

func copilotSet(secret string) []File {
	helper := cpAgent("a1", "env-1", `"displayName":"Contoso Helper","createdBy":"u1","ownerId":"u2","createdIn":"Copilot Studio","entraAgentId":"`+identA+
		`","sharedWithViewers":{"entireTenant":true,"userCount":0,"groupCount":0},"powerPlatformConnectors":`+cpOps+
		`,"isQuarantined":true,"IsWebSearchEnabledForKnowledge":true,"capabilitiesCounts":{"distinctPowerPlatformConnectors":2,"distinctPowerPlatformConnectorsOperations":3},"authentication":"Microsoft Entra","botId":"b1","schemaName":"`+secret+`"`)
	plain := cpAgent("a2", "env-1", `"displayName":"Plain Bot","createdBy":"u3","sharedWithViewers":{"entireTenant":false},"powerPlatformConnectors":[],"notes":"`+secret+`"`)
	users := "Id,UserPrincipalName,AccountEnabled\nu1,maker@acme.example,True\nu2,admin@acme.example,True\nu3,pat@acme.example,True\n"
	return []File{jfile(CopilotInventory, cpDoc("0", helper, plain)), file(EntraUsers, users)}
}

// ---- Slack

const slackCSV = "App ID,App name,Scopes,Installed on,Source,Secret column\n" +
	"A1,Notes Copilot,\"chat:write channels:history\",2026-01-02,Directory,SECRET\n" +
	"A2,Deploy Bot,admin.users:write,2026-01-03,Directory,SECRET\n" +
	"A3,Calendar Sync,chat:write,2026-01-04,Directory,SECRET\n"

func slackApproved(cursor string) string {
	return `{"ok":true,"approved_apps":[{"app":{"id":"A9","name":"Claude Helper","description":"SECRET","help_url":"SECRET"},` +
		`"scopes":[{"name":"chat:write","description":"SECRET","token_type":"bot"},{"name":"channels:history","token_type":"bot"}],` +
		`"date_updated":1700000000,"last_resolved_by":{"actor_id":"U77","actor_type":"user"}}],"response_metadata":{"next_cursor":"` + cursor + `"}}`
}

func slackSet(secret string) []File {
	return []File{file(SlackApps, strings.ReplaceAll(slackCSV, "SECRET", secret)), jfile(SlackApproved, strings.ReplaceAll(slackApproved(""), "SECRET", secret))}
}

// ---- GitHub

func ghInstall(id, appID, slug, selection, perms, extra string) string {
	return `{"id":` + id + `,"app_id":` + appID + `,"app_slug":"` + slug + `","account":{"login":"acme","id":5,"type":"Organization"},` +
		`"repository_selection":"` + selection + `","permissions":` + perms + `,"target_type":"Organization","created_at":"2026-01-01T00:00:00Z"` + extra + `}`
}

func ghDoc(total int, rows ...string) string {
	return `[{"total_count":` + itoa(total) + `,"installations":[` + strings.Join(rows, ",") + `]}]`
}

func githubSet(secret string) []File {
	a := ghInstall("1", "100", "deploy-copilot", "all", `{"contents":"write","workflows":"write","metadata":"read"}`, `,"events":["push"],"contact_email":"`+secret+`","client_id":"`+secret+`"`)
	b := ghInstall("2", "101", "docs-bot", "selected", `{"contents":"write","issues":"read"}`, `,"suspended_at":null`)
	audit := `[{"action":"integration_installation.create","actor":"alice","name":"deploy-copilot","repository_selection":"all","created_at":1767225600000,"token":"` + secret + `"},` +
		`{"action":"repo.create","actor":"bob","name":"x"},{"action":"integration_installation.create","actor":"build[bot]","name":"docs-bot"}]`
	return []File{jfile(GitHubInstallations, ghDoc(2, a, b)), jfile(GitHubAudit, audit)}
}

// ---- Okta

func oktaLinks(path string) string {
	return `"_links":{"self":{"href":"https://` + oktaAccount + path + `"},"logo":[{"name":"medium","href":"https://op1static.oktacdn.com/logo.png"}]}`
}

func oktaApps(secret string) string {
	return `[{"id":"0oa1","orn":"orn:okta:idp:acme:apps:oidc_client:0oa1","name":"oidc_client","label":"Triage Agent","status":"ACTIVE","signOnMode":"OPENID_CONNECT",` +
		`"created":"2026-01-01T00:00:00.000Z","lastUpdated":"2026-01-02T00:00:00.000Z",` +
		`"credentials":{"oauthClient":{"client_id":"cid-1","client_secret":"` + secret + `","token_endpoint_auth_method":"client_secret_basic"},"userName":"` + secret + `","password":{"value":"` + secret + `"},"signing":{"kid":"` + secret + `"}},` +
		`"settings":{"app":{"secret":"` + secret + `"},"oauthClient":{"application_type":"service","grant_types":["client_credentials"],"jwks":{"keys":[{"d":"` + secret + `"}]}}},` +
		`"profile":{"note":"` + secret + `"},"notes":{"admin":"` + secret + `","enduser":"` + secret + `"},` + oktaLinks("/api/v1/apps/0oa1") + `},` +
		`{"id":"0oa2","name":"salesforce","label":"Salesforce","status":"ACTIVE","signOnMode":"SAML_2_0","credentials":{"userNameTemplate":{"template":"` + secret + `"}},` + oktaLinks("/api/v1/apps/0oa2") + `}]`
}

const oktaGrants = `[{"id":"g1","clientId":"cid-1","scopeId":"okta.users.manage","status":"ACTIVE","source":"ADMIN","createdBy":{"id":"u1","type":"User"},"created":"2026-01-03T00:00:00.000Z"},` +
	`{"id":"g2","clientId":"cid-1","scopeId":"okta.groups.manage","status":"REVOKED","source":"ADMIN"},` +
	`{"id":"g3","clientId":"0oa2","scopeId":"okta.users.read","status":"ACTIVE","source":"END_USER","userId":"u7"}]`

const oktaUsers = `[{"id":"u1","status":"ACTIVE","profile":{"login":"alice@acme.example","email":"alice@acme.example"}},` +
	`{"id":"u7","status":"SUSPENDED","profile":{"login":"sam@acme.example","email":"sam@acme.example"}}]`

func oktaOwners(next bool) string {
	n := ""
	if next {
		n = `,"next":{"href":"https://` + oktaAccount + `/governance/api/v1/resource-owners?after=x"}`
	}
	return `{"data":[{"parentResourceOrn":"orn:okta:idp:acme:apps:oidc_client:0oa1","principals":[{"id":"u1","type":"users","profile":{"email":"alice@acme.example","name":"Alice"}}]}],` +
		`"_links":{"self":{"href":"https://` + oktaAccount + `/governance/api/v1/resource-owners"}` + n + `}}`
}

const oktaAgents = `{"data":[{"id":"wlp1","status":"ACTIVE","source":"MANUAL","profile":{"name":"Support Agent","platform":"custom"},` +
	`"oauthClient":{"clientId":"cid-9"},"signOnProvider":{"appInstanceId":"0oa9"}}],"_links":{"self":{"href":"https://acme.okta.example/workload-principals/api/v2/ai-agents"}}}`

func oktaSet(secret string) []File {
	return []File{jfile(OktaApps, oktaApps(secret)), jfile(OktaGrants, oktaGrants), jfile(OktaUsers, oktaUsers),
		jfile(OktaOwners, oktaOwners(false)), jfile(OktaAIAgents, oktaAgents)}
}

// vendorCase is one vendor's standard set, shared by the tests of the security
// properties that must hold for every vendor.
type vendorCase struct {
	name, vendor, account string
	set                   func(secret string) []File // every unread member holds the secret
	partial               func() []File              // a set that says more results exist; nil when the vendor cannot say
	wrongKind             func() ([]File, int)       // elements holding values of the wrong kind, and how many rows are expected
}

func vendorCases() []vendorCase {
	entra := func(secret string) []File {
		return []File{file(EntraServicePrincipals, "Id,AppId,DisplayName,client_secret,Notes\nsp1,app1,Thing,"+secret+",the "+secret+" is here\n"),
			file(EntraGrants, "Id,ClientId,ConsentType,ResourceId,Scope,Extra\ng1,sp1,AllPrincipals,"+graph+",Mail.Send,"+secret+"\n")}
	}
	google := func(secret string) []File {
		return []File{file(GoogleAppsConfigured, "ID,App name,API scopes,Secret\nc1,Notes Copilot,gmail.readonly,"+secret+"\n"),
			jfile(GoogleTokens, `[{"clientId":"c1","userKey":"113445566778899001122","scopes":["drive.file"],"etag":"`+secret+`"}]`)}
	}
	return []vendorCase{
		{name: "entra", vendor: Microsoft, account: msAccount, set: entra,
			partial: func() []File {
				return []File{jfile(EntraUsers, `{"@odata.nextLink":"https://example.test/n","value":[{"id":"u1","userPrincipalName":"a@acme.example"}]}`)}
			},
			wrongKind: func() ([]File, int) {
				return []File{jfile(EntraGrants, `[{"clientId":"c1","resourceId":["x"],"scope":42,"consentType":"nonsense"},{"clientId":"c2","resourceId":"r","scope":{"a":"b"},"consentType":"Principal"}]`)}, 2
			}},
		{name: "google", vendor: Google, account: "acme.example", set: google,
			wrongKind: func() ([]File, int) {
				return []File{jfile(GoogleTokens, `[{"clientId":"c1","userKey":["u"],"scopes":7},{"clientId":"c2","userKey":"u2","scopes":["drive",3]}]`)}, 2
			}},
		{name: "copilot", vendor: Microsoft, account: msAccount, set: copilotSet,
			partial: func() []File {
				return []File{jfile(CopilotInventory, cpDoc("1", cpAgent("a1", "env-1", `"displayName":"X"`)))}
			},
			wrongKind: func() ([]File, int) {
				return []File{jfile(CopilotInventory, `{"data":[{"name":"a1","type":"microsoft.copilotstudio/agents","environmentId":["x"],"displayName":42,`+
					`"sharedWithViewers":"maybe","powerPlatformConnectors":"not json","capabilitiesCounts":[1]},`+
					`{"name":"a2","type":"microsoft.copilotstudio/agents","environmentId":"e","displayName":"B","powerPlatformConnectors":[7,{"connectorId":{"a":1},"operations":[3,{"operationId":["x"],"isEnabled":"perhaps"}]}]}]}`)}, 2
			}},
		{name: "slack", vendor: Slack, account: slackAccount, set: slackSet,
			partial: func() []File { return []File{jfile(SlackApproved, slackApproved("dGVhbTpDMDYx"))} },
			wrongKind: func() ([]File, int) {
				return []File{jfile(SlackApproved, `{"ok":true,"approved_apps":[{"app":"x","scopes":{"a":1}},{"app":{"id":7,"name":["n"]},"scopes":[1,{"name":"chat:write"}]}]}`)}, 2
			}},
		{name: "github", vendor: GitHub, account: ghAccount, set: githubSet,
			partial: func() []File {
				return []File{jfile(GitHubInstallations, ghDoc(3, ghInstall("1", "100", "a", "all", `{"contents":"read"}`, ""), ghInstall("2", "101", "b", "all", `{"contents":"read"}`, "")))}
			},
			wrongKind: func() ([]File, int) {
				return []File{jfile(GitHubInstallations, `[{"total_count":1,"installations":[{"id":1,"app_id":{"x":1},"app_slug":"s","account":{"login":"acme"},`+
					`"repository_selection":["all"],"permissions":{"contents":["write"],"issues":7}}]}]`)}, 1
			}},
		{name: "okta", vendor: Okta, account: oktaAccount, set: oktaSet,
			partial: func() []File { return []File{jfile(OktaOwners, oktaOwners(true))} },
			wrongKind: func() ([]File, int) {
				return []File{jfile(OktaGrants, `[{"clientId":["x"],"scopeId":9,"status":{"a":1}},{"clientId":"c","scopeId":"okta.users.read","status":"ACTIVE","source":7}]`)}, 2
			}},
	}
}

var allKinds = []Kind{EntraGrants, EntraServicePrincipals, EntraAppRoles, EntraOwners, EntraAgentIdentities, EntraSponsors, EntraUsers,
	CopilotInventory, GoogleAppsConfigured, GoogleAppsAccessed, GoogleTokens, GoogleUsers, SlackApps, SlackApproved,
	GitHubInstallations, GitHubAudit, OktaApps, OktaGrants, OktaOwners, OktaAIAgents, OktaUsers}

func accountFor(v string) string {
	switch v {
	case Microsoft:
		return msAccount
	case Google:
		return "acme.example"
	case Slack:
		return slackAccount
	case GitHub:
		return ghAccount
	}
	return oktaAccount
}

func marshal(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
