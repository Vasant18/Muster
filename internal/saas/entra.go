package saas

import (
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// The headers are the property names of Microsoft Graph. A grant's clientId is
// the client's service principal object ID, so appId is never an alias of it.
var entraSpecs = map[Kind][]field{
	EntraGrants: {f("clientId", true, "clientId"), f("resourceId", true, "resourceId"), f("scope", true, "scope"),
		f("consentType", true, "consentType"), f("principalId", false, "principalId"), f("id", false, "id")},
	EntraServicePrincipals: {f("id", true, "id", "objectId"), f("appId", true, "appId"), f("displayName", true, "displayName"),
		f("appOwnerOrganizationId", false, "appOwnerOrganizationId"), f("servicePrincipalType", false, "servicePrincipalType"),
		f("accountEnabled", false, "accountEnabled"), f("appRoles", false, "appRoles")},
	EntraAppRoles: {f("principalId", true, "principalId"), f("principalType", true, "principalType"), f("resourceId", true, "resourceId"),
		f("appRoleId", true, "appRoleId"), f("createdDateTime", false, "createdDateTime")},
	EntraOwners:   {f("servicePrincipalId", true, "servicePrincipalId"), f("ownerId", true, "ownerId")},
	EntraSponsors: {f("agentIdentityId", true, "agentIdentityId"), f("sponsorId", true, "sponsorId")},
	EntraUsers: {f("id", true, "id", "objectId"), f("userPrincipalName", true, "userPrincipalName"), f("mail", false, "mail"),
		f("accountEnabled", false, "accountEnabled")},
	EntraAgentIdentities: {f("id", true, "id"), f("displayName", true, "displayName"),
		f("agentIdentityBlueprintId", false, "agentIdentityBlueprintId"), f("accountEnabled", false, "accountEnabled")},
}

func readEntra(k Kind, b *binding, file int, rows *Rows) {
	for _, rw := range b.t.rows {
		var un unreadable
		at := func() Where { return Where{File: file, Line: rw.line, Unreadable: un} }
		switch k {
		case EntraGrants:
			g := Grant{ID: b.str(rw, "id", &un), ClientID: b.str(rw, "clientId", &un), ResourceID: b.str(rw, "resourceId", &un),
				Scopes: b.list(rw, "scope", " \t\r\n,", &un)}
			switch norm(b.str(rw, "consentType", &un)) {
			case "allprincipals":
				g.ConsentType = "AllPrincipals"
			case "principal":
				g.ConsentType = "Principal"
			default:
				g.ConsentType = "unknown"
				un.add("consentType")
			}
			if p := b.str(rw, "principalId", &un); p != "" {
				g.PrincipalID = &p
			}
			g.Where = at()
			rows.Grants = append(rows.Grants, g)
		case EntraServicePrincipals:
			a := App{ObjectID: b.str(rw, "id", &un), AppID: b.str(rw, "appId", &un), Name: b.str(rw, "displayName", &un),
				PublisherTenant: b.str(rw, "appOwnerOrganizationId", &un), Type: b.str(rw, "servicePrincipalType", &un),
				Enabled: b.tri(rw, "accountEnabled", &un), AppRoles: appRoles(b, rw, &un)}
			a.Where = at()
			rows.Apps = append(rows.Apps, a)
		case EntraAppRoles:
			r := AppRoleAssignment{PrincipalID: b.str(rw, "principalId", &un), PrincipalType: b.str(rw, "principalType", &un),
				ResourceID: b.str(rw, "resourceId", &un), AppRoleID: b.str(rw, "appRoleId", &un), Created: b.str(rw, "createdDateTime", &un)}
			r.Where = at()
			rows.AppRoleAssignments = append(rows.AppRoleAssignments, r)
		case EntraOwners:
			o := OwnerLink{AppID: b.str(rw, "servicePrincipalId", &un), PrincipalID: b.str(rw, "ownerId", &un), Role: "owner"}
			o.Where = at()
			rows.OwnerLinks = append(rows.OwnerLinks, o)
		case EntraSponsors:
			o := OwnerLink{AppID: b.str(rw, "agentIdentityId", &un), PrincipalID: b.str(rw, "sponsorId", &un), Role: "sponsor"}
			o.Where = at()
			rows.OwnerLinks = append(rows.OwnerLinks, o)
		case EntraUsers:
			u := User{ID: b.str(rw, "id", &un), Login: b.str(rw, "userPrincipalName", &un), Mail: b.str(rw, "mail", &un)}
			switch b.tri(rw, "accountEnabled", &un) {
			case Yes:
				u.State = "active"
			case No:
				u.State = "disabled"
			default:
				u.State = "unknown"
			}
			u.Where = at()
			rows.Users = append(rows.Users, u)
		case EntraAgentIdentities:
			a := AgentIdentity{ObjectID: b.str(rw, "id", &un), Name: b.str(rw, "displayName", &un),
				BlueprintAppID: b.str(rw, "agentIdentityBlueprintId", &un), Enabled: b.tri(rw, "accountEnabled", &un)}
			a.Where = at()
			rows.AgentIdentities = append(rows.AgentIdentities, a)
		}
	}
}

// appRoles reads the roles a service principal offers. They come as a JSON
// list; text in a CSV cell cannot be read as one and is unreadable.
func appRoles(b *binding, rw row, un *unreadable) []AppRole {
	n := b.get(rw, "appRoles")
	if n == nil || blank(n) {
		return nil
	}
	if n.Kind != parse.List {
		un.add("appRoles")
		return nil
	}
	var out []AppRole
	for _, it := range n.Items {
		if it.Kind != parse.Map {
			un.add("appRoles")
			continue
		}
		var id, value string
		for _, e := range it.Entries {
			if e.Value.Kind == parse.Map || e.Value.Kind == parse.List {
				un.add("appRoles")
				continue
			}
			switch strings.ToLower(e.Key) {
			case "id":
				id = strings.TrimSpace(e.Value.Value)
			case "value":
				value = strings.TrimSpace(e.Value.Value)
			}
		}
		if id == "" {
			un.add("appRoles")
			continue
		}
		out = append(out, AppRole{ID: id, Value: value})
	}
	return out
}
