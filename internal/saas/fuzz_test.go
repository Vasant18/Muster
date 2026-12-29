package saas

import (
	"testing"
	"time"
)

func FuzzRead(f *testing.F) {
	f.Add("Id,ClientId,ConsentType,ResourceId,Scope\ng,c,AllPrincipals,r,Mail.Send\n", 0)
	f.Add(`{"value":[{"id":"1","userPrincipalName":"a","accountEnabled":true}],"@odata.nextLink":"x"}`, 6)
	f.Add("ID,App name,API scopes\nc,n,\"a b;c\"\n", 7)
	f.Add("\ufeff#TYPE x\nid,primaryEmail\n1,a@b\n", 10)
	kinds := []Kind{EntraGrants, EntraServicePrincipals, EntraAppRoles, EntraOwners, EntraAgentIdentities, EntraSponsors, EntraUsers,
		GoogleAppsConfigured, GoogleAppsAccessed, GoogleTokens, GoogleUsers}
	f.Fuzz(func(t *testing.T, data string, k int) {
		kind := kinds[((k%len(kinds))+len(kinds))%len(kinds)]
		vendor, _ := VendorOf(kind)
		fl := File{Name: "f", Kind: kind, Data: []byte(data), ModTime: time.Unix(1, 0)}
		imp, _, err := Read([]File{fl}, Options{Tenant: "acme", Vendor: vendor, Account: "a", Now: time.Unix(100, 0), Partial: true})
		if err == nil && imp == nil {
			t.Fatal("no import and no refusal")
		}
	})
}
