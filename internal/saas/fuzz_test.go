package saas

import (
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
)

func FuzzRead(f *testing.F) {
	f.Add("Id,ClientId,ConsentType,ResourceId,Scope\ng,c,AllPrincipals,r,Mail.Send\n", slices.Index(allKinds, EntraGrants))
	f.Add(`{"value":[{"id":"1","userPrincipalName":"a","accountEnabled":true}],"@odata.nextLink":"x"}`, slices.Index(allKinds, EntraUsers))
	f.Add("ID,App name,API scopes\nc,n,\"a b;c\"\n", slices.Index(allKinds, GoogleAppsConfigured))
	f.Add("\ufeff#TYPE x\nid,primaryEmail\n1,a@b\n", slices.Index(allKinds, GoogleUsers))
	f.Add(`{"totalRecords":1,"resultTruncated":1,"skipToken":"x","data":[{"name":"a","type":"microsoft.copilotstudio/agents","tenantId":"`+msAccount+`","properties":{"environmentId":"e","powerPlatformConnectors":[{"connectorId":"c","operations":[{"operationId":"o"}]}]}}]}`, slices.Index(allKinds, CopilotInventory))
	f.Add("App ID,App name,Scopes\nA1,n,chat:write\n", slices.Index(allKinds, SlackApps))
	f.Add(`{"ok":true,"approved_apps":[{"app":{"id":"A"},"scopes":[{"name":"admin"}]}],"response_metadata":{"next_cursor":"x"}}`, slices.Index(allKinds, SlackApproved))
	f.Add(`[{"total_count":2,"installations":[{"id":1,"app_slug":"s","account":{"login":"acme"},"permissions":{"contents":"write"}}]}]`, slices.Index(allKinds, GitHubInstallations))
	f.Add(`[{"action":"integration_installation.create","actor":"a","name":"s"}]`, slices.Index(allKinds, GitHubAudit))
	f.Add(`[{"id":"0oa1","label":"x","status":"ACTIVE","credentials":{"oauthClient":{"client_secret":"s"}},"_links":{"self":{"href":"https://`+oktaAccount+`/x"}}}]`, slices.Index(allKinds, OktaApps))
	f.Add(`{"data":[{"principals":[{"id":"u","type":"users"}]}],"_links":{"next":{"href":"x"}}}`, slices.Index(allKinds, OktaOwners))
	f.Add(`[{"id":"g","clientId":"c","scopeId":"okta.users.manage","status":"ACTIVE","source":"ADMIN"}]`, slices.Index(allKinds, OktaGrants))
	cat, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data string, k int) {
		kind := allKinds[((k%len(allKinds))+len(allKinds))%len(allKinds)]
		vendor, _ := VendorOf(kind)
		fl := File{Name: "f", Kind: kind, Data: []byte(data), ModTime: time.Unix(1, 0)}
		imp, _, err := Read([]File{fl}, Options{Tenant: "acme", Vendor: vendor, Account: accountFor(vendor), Now: time.Unix(100, 0), Partial: true})
		if err == nil && imp == nil {
			t.Fatal("no import and no refusal")
		}
		if err == nil {
			Records(imp, cat)
		}
	})
}
