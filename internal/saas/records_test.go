package saas

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

const (
	spGraph  = "11111111-1111-4111-8111-111111111111" // object ID of the Graph service principal
	spCustom = "22222222-2222-4222-8222-222222222222"
	spCopi   = "33333333-3333-4333-8333-333333333333"
	spPay    = "44444444-4444-4444-8444-444444444444"
	spEvil   = "55555555-5555-4555-8555-555555555555"
	customID = "66666666-6666-4666-8666-666666666666" // application ID of the custom API
	bluepr   = "77777777-7777-4777-8777-777777777777"
	identA   = "88888888-8888-4888-8888-888888888888"
	identB   = "99999999-9999-4999-8999-999999999999"
)

func builtin(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func recordsOf(t *testing.T, imp *Import) Result { return Records(imp, builtin(t)) }

func agentNamed(res Result, name string) *model.Agent {
	for _, r := range res.Records {
		if a, ok := r.(*model.Agent); ok && a.Name.Raw() == name {
			return a
		}
	}
	return nil
}

func permsOf(res Result, a *model.Agent) []string {
	var out []string
	for _, r := range res.Records {
		if p, ok := r.(*model.Permission); ok && slices.Contains(a.Contexts, p.Context) {
			out = append(out, string(p.Scope)+" "+p.Rule.Raw())
		}
	}
	slices.Sort(out)
	return out
}

func mode(a *model.Agent, key string) string { return a.Modes[key].Raw() }

func spCSV(rows ...string) string {
	return "Id,AppId,DisplayName,AccountEnabled,AppOwnerOrganizationId\n" + strings.Join(rows, "\n") + "\n"
}

func entraSet(t *testing.T) *Import {
	t.Helper()
	sp := func(obj, app, name, publisher string) string {
		return `{"id":"` + obj + `","appId":"` + app + `","displayName":"` + name + `","accountEnabled":true,"appOwnerOrganizationId":"` + publisher + `","appRoles":ROLES}`
	}
	graphRole := `[{"id":"role-send","value":"Mail.Send"}]`
	customRole := `[{"id":"role-custom","value":"Mail.Send"}]`
	rows := []string{
		strings.Replace(sp(spGraph, graph, "Microsoft Graph", "f8cdef31-a31e-4b4a-93e4-5f571e91255a"), "ROLES", graphRole, 1),
		strings.Replace(sp(spCustom, customID, "Contoso Orders API", ""), "ROLES", customRole, 1),
		strings.Replace(sp(spCopi, "aaaaaaaa-0000-4000-8000-0000000000c1", "Contoso Copilot", ""), "ROLES", "[]", 1),
		strings.Replace(sp(spPay, "aaaaaaaa-0000-4000-8000-0000000000c2", "Payroll Sync", ""), "ROLES", "[]", 1),
		strings.Replace(sp(spEvil, "aaaaaaaa-0000-4000-8000-0000000000c3", "Helpful Widget", ""), "ROLES", "[]", 1),
	}
	sps := "[" + strings.Join(rows, ",") + "]"
	grants := "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\n" +
		"g1," + spCopi + ",AllPrincipals,," + spGraph + ",Mail.Read\n" +
		"g2," + spPay + ",Principal,u1," + spGraph + ",Files.Read\n" +
		"g3," + spEvil + ",Principal,u1," + spGraph + ",Mail.Send\n"
	roles := "PrincipalId,PrincipalType,ResourceId,AppRoleId\n" +
		spCopi + ",ServicePrincipal," + spGraph + ",role-send\n" +
		spCustom + ",ServicePrincipal," + spCustom + ",role-custom\n" +
		"u9,User," + spGraph + ",role-send\n"
	users := "Id,UserPrincipalName,AccountEnabled\nu1,Alice@acme.example,True\nu2,bob@acme.example,False\nu3,admin@acme.example,True\n"
	owners := "ServicePrincipalId,OwnerId\n" + spCopi + ",u3\n"
	imp, _ := msOK(t, File{Name: "sp.json", Kind: EntraServicePrincipals, Data: []byte(sps), ModTime: older}, file(EntraGrants, grants),
		file(EntraAppRoles, roles), file(EntraUsers, users), file(EntraOwners, owners))
	return imp
}

func TestEntraAgentsAndPermissions(t *testing.T) {
	res := recordsOf(t, entraSet(t))
	copi := agentNamed(res, "Contoso Copilot")
	if copi == nil || copi.Confidence != model.Inferred || mode(copi, model.ModeSaaSWhy) != "name:copilot" || mode(copi, model.ModeSaaSAppID) != spCopi {
		t.Fatalf("copilot agent: %+v", copi)
	}
	want := []string{"managed saas:application:" + graph + ":Mail.Send", "managed saas:delegated:" + graph + ":Mail.Read"}
	if got := permsOf(res, copi); !slices.Equal(got, want) {
		t.Errorf("copilot permissions %v, want %v", got, want)
	}
	if mode(copi, model.ModeSaaSReach) != "tenant" || mode(copi, model.ModeSaaSBroad) != "Mail.Send" || mode(copi, model.ModeSaaSPublisher) != "" {
		t.Errorf("copilot modes %+v", copi.Modes)
	}
	if copi.AgentKind != model.SaaSAgent || copi.Tool != "entra" || copi.Host != "" || copi.OSUser.Raw() != "" {
		t.Errorf("agent identity fields %+v", copi)
	}
	if copi.ID != model.AgentID("acme", "", "entra", "", AgentKey("8d1f2c3a-0000-4000-8000-000000000000", spCopi)) {
		t.Errorf("agent ID does not follow from the account and the app ID")
	}
	if agentNamed(res, "Payroll Sync") != nil {
		t.Error("an app with no agent name and no broad permission was listed as an agent")
	}
	evil := agentNamed(res, "Helpful Widget")
	if evil == nil || evil.Confidence != model.Presumed || mode(evil, model.ModeSaaSWhy) != "broad" || mode(evil, model.ModeSaaSReach) != "users" {
		t.Errorf("an app with a broad permission is an agent whatever its name: %+v", evil)
	}
	if !containsNotice(res.Info, "1 apps are not agents") && !containsNotice(res.Info, "apps are not agents") {
		t.Errorf("info %v", res.Info)
	}
}

func TestEntraCustomAPIScopeNotGraph(t *testing.T) {
	res := recordsOf(t, entraSet(t))
	if a := agentNamed(res, "Contoso Orders API"); a != nil {
		t.Errorf("a custom API's Mail.Send made it an agent: %+v", a.Modes)
	}
	cat := builtin(t)
	if g := cat.SaaSLookup("microsoft", customID, "Mail.Send", "application"); g.Known || g.Broad {
		t.Errorf("the catalogue read a custom resource's Mail.Send as Graph's: %+v", g)
	}
}

func TestEntraUnresolvedRoleKept(t *testing.T) {
	roles := "PrincipalId,PrincipalType,ResourceId,AppRoleId\n" + spCopi + ",ServicePrincipal,ffffffff-0000-4000-8000-000000000000,no-such-role\n"
	sps := spCSV(spCopi + ",aaaaaaaa-0000-4000-8000-0000000000c1,Contoso Copilot,True,")
	imp, _ := msOK(t, file(EntraServicePrincipals, sps), file(EntraAppRoles, roles))
	res := recordsOf(t, imp)
	a := agentNamed(res, "Contoso Copilot")
	if a == nil {
		t.Fatal("an unresolved role hid the agent")
	}
	if got := permsOf(res, a); len(got) != 1 || got[0] != "managed saas:application:ffffffff-0000-4000-8000-000000000000:no-such-role" {
		t.Errorf("unresolved permission %v", got)
	}
	if g := builtin(t).SaaSLookup("microsoft", "ffffffff-0000-4000-8000-000000000000", "no-such-role", "application"); g.Known {
		t.Error("an unresolved role must be unknown-tools")
	}
}

func TestSaasUnresolvedGrantKept(t *testing.T) {
	sps := spCSV(spPay + ",aaaaaaaa-0000-4000-8000-0000000000c2,Payroll Sync,True,")
	grants := "ClientId,ResourceId,Scope,ConsentType\nzzzzzzzz-0000-4000-8000-000000000000,rrrr,Weird.Scope,AllPrincipals\n"
	imp, _ := msOK(t, file(EntraServicePrincipals, sps), file(EntraGrants, grants))
	res := recordsOf(t, imp)
	a := agentNamed(res, "(unnamed app zzzzzzzz-0000-4000-8000-000000000000)")
	if a == nil || a.Confidence != model.Presumed || mode(a, model.ModeSaaSWhy) != "unlisted" {
		t.Fatalf("a client missing from the service principal export must be kept: %+v", a)
	}
}

func TestEntraBlueprintGrantReachesIdentities(t *testing.T) {
	ids := "Id,DisplayName,AgentIdentityBlueprintId,AccountEnabled\n" + identA + ",Triage Agent A," + bluepr + ",True\n" + identB + ",Triage Agent B," + bluepr + ",True\n"
	sps := spCSV(spGraph+","+graph+",Microsoft Graph,True,", "bbbbbbbb-0000-4000-8000-0000000000b1,"+bluepr+",Triage Blueprint,True,")
	grants := "ClientId,ResourceId,Scope,ConsentType\nbbbbbbbb-0000-4000-8000-0000000000b1," + spGraph + ",Mail.Send,AllPrincipals\n"
	imp, _ := msOK(t, file(EntraAgentIdentities, ids), file(EntraServicePrincipals, sps), file(EntraGrants, grants))
	res := recordsOf(t, imp)
	for _, name := range []string{"Triage Agent A", "Triage Agent B"} {
		a := agentNamed(res, name)
		if a == nil || a.Confidence != model.Observed || mode(a, model.ModeSaaSInherited) != "true" {
			t.Fatalf("%s: %+v", name, a)
		}
		if got := permsOf(res, a); len(got) != 1 || !strings.HasSuffix(got[0], ":Mail.Send") {
			t.Errorf("%s permissions %v", name, got)
		}
	}
	if !containsNotice(res.Info, "inherit the permissions of their blueprint") {
		t.Errorf("info %v", res.Info)
	}
}

func TestSaasSharedAccountNeverOwner(t *testing.T) {
	res := recordsOf(t, entraSet(t))
	copi := agentNamed(res, "Contoso Copilot")
	// Its only declared owner is admin@, a shared account.
	if copi.Owner != "" || mode(copi, model.ModeSaaSOwnerState) != "disabled" {
		t.Errorf("a shared account became an owner: %q state %q", copi.Owner, mode(copi, model.ModeSaaSOwnerState))
	}
	for _, r := range res.Records {
		if o, ok := r.(*model.Owner); ok && strings.HasPrefix(strings.ToLower(o.Principal.Raw()), "admin@") {
			t.Errorf("an Owner record for a shared account: %+v", o)
		}
	}
}

func TestEntraOwnerStates(t *testing.T) {
	sps := spCSV(spCopi + ",aaaaaaaa-0000-4000-8000-0000000000c1,Contoso Copilot,True,")
	cases := map[string]struct {
		files []File
		state string
		owner string // "" none, "*" an owner whose sign-in name is not known, else the lower-case sign-in name
	}{
		"single consenting user, users complete": {[]File{
			file(EntraGrants, "ClientId,ResourceId,Scope,ConsentType,PrincipalId\n"+spCopi+",r,Mail.Read,Principal,u1\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,Alice@acme.example,True\n")}, "active", "alice@acme.example"},
		"single consenting user, users absent": {[]File{
			file(EntraGrants, "ClientId,ResourceId,Scope,ConsentType,PrincipalId\n"+spCopi+",r,Mail.Read,Principal,u1\n")}, "unchecked", "*"},
		"owner disabled": {[]File{
			file(EntraOwners, "ServicePrincipalId,OwnerId\n"+spCopi+",u2\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu2,bob@acme.example,False\n")}, "disabled", ""},
		"owner missing from a complete users export": {[]File{
			file(EntraOwners, "ServicePrincipalId,OwnerId\n"+spCopi+",u7\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu2,bob@acme.example,True\n")}, "departed", ""},
		"owner declared, users absent": {[]File{
			file(EntraOwners, "ServicePrincipalId,OwnerId\n"+spCopi+",u7\n")}, "unchecked", "*"},
		"two consenting users": {[]File{
			file(EntraGrants, "ClientId,ResourceId,Scope,ConsentType,PrincipalId\n"+spCopi+",r,Mail.Read,Principal,u1\n"+spCopi+",r,Files.Read,Principal,u2\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,a@acme.example,True\nu2,b@acme.example,True\n")}, "none", ""},
		"sponsor wins over owner": {[]File{
			file(EntraOwners, "ServicePrincipalId,OwnerId\n"+spCopi+",u2\n"),
			file(EntraSponsors, "AgentIdentityId,SponsorId\n"+spCopi+",u1\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,sponsor@acme.example,True\nu2,owner@acme.example,True\n")}, "active", "sponsor@acme.example"},
		"consenting user whose state is not given": {[]File{
			file(EntraGrants, "ClientId,ResourceId,Scope,ConsentType,PrincipalId\n"+spCopi+",r,Mail.Read,Principal,u1\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,Alice@acme.example,\n")}, "active", "alice@acme.example"},
		"another application as owner": {[]File{
			file(EntraOwners, "ServicePrincipalId,OwnerId\n"+spCopi+","+spCopi+"\n"),
			file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu2,bob@acme.example,True\n")}, "disabled", ""},
	}
	for name, tc := range cases {
		imp, _ := msOK(t, append([]File{file(EntraServicePrincipals, sps)}, tc.files...)...)
		a := agentNamed(recordsOf(t, imp), "Contoso Copilot")
		if a == nil {
			t.Errorf("%s: no agent", name)
			continue
		}
		got := mode(a, model.ModeSaaSOwnerState)
		if got != tc.state {
			t.Errorf("%s: owner state %q, want %q", name, got, tc.state)
		}
		if (tc.owner == "") != (a.Owner == "") {
			t.Errorf("%s: owner %q", name, a.Owner)
		}
		if tc.owner != "" && tc.owner != "*" && a.Owner != model.OwnerID("acme", tc.owner) {
			t.Errorf("%s: owner ID does not follow from the lower-case sign-in name", name)
		}
	}
}

func TestGoogleManyUsersNoOwner(t *testing.T) {
	apps := "ID,App name,API scopes,Access\nc1,Mail Tool,https://mail.google.com/,Limited\nc2,Notes Copilot,gmail.readonly,Trusted\n"
	tokens := `[{"clientId":"c1","userKey":"u1","scopes":["https://mail.google.com/"]},{"clientId":"c1","userKey":"u2","scopes":["https://mail.google.com/"]},
	            {"clientId":"c2","userKey":"u1","scopes":["gmail.readonly"]}]`
	users := "id,primaryEmail,suspended,archived\nu1,a@acme.example,false,false\nu2,b@acme.example,false,false\n"
	imp, _ := googOK(t, file(GoogleAppsConfigured, apps), File{Name: "t.json", Kind: GoogleTokens, Data: []byte(tokens), ModTime: older}, file(GoogleUsers, users))
	res := recordsOf(t, imp)
	two := agentNamed(res, "Mail Tool")
	if two == nil || two.Owner != "" || mode(two, model.ModeSaaSOwnerState) != "none" || mode(two, model.ModeSaaSGranting) != "2" {
		t.Fatalf("two users with a token give no owner: %+v", two)
	}
	one := agentNamed(res, "Notes Copilot")
	if one == nil || one.Owner != model.OwnerID("acme", "a@acme.example") || mode(one, model.ModeSaaSOwnerState) != "active" {
		t.Fatalf("one user with a token is the owner: %+v", one)
	}
	if mode(two, model.ModeSaaSBroad) != "https://mail.google.com/" || two.Confidence != model.Presumed {
		t.Errorf("whole-mailbox scope: %+v", two.Modes)
	}
	if got := permsOf(res, one); !slices.Equal(got, []string{"managed saas:delegated::gmail.readonly", "user saas:delegated::gmail.readonly"}) {
		t.Errorf("a trusted app list entry is managed, a token is a user's: %v", got)
	}
	if mode(one, model.ModeSaaSReach) != "users" {
		t.Errorf("reach %q", mode(one, model.ModeSaaSReach))
	}
}

func TestGoogleBlockedAppDisabled(t *testing.T) {
	apps := "ID,App name,API scopes,Access\nc1,Mail Copilot,gmail.readonly,Blocked\n"
	imp, _ := googOK(t, file(GoogleAppsConfigured, apps))
	a := agentNamed(recordsOf(t, imp), "Mail Copilot")
	if a == nil || mode(a, model.ModeSaaSState) != "disabled" {
		t.Errorf("a blocked app is still listed, as disabled: %+v", a)
	}
}

func TestGoogleBlankScopesUnknownPermission(t *testing.T) {
	apps := "ID,App name,API scopes\nc1,Notes Copilot,\n"
	imp, _ := googOK(t, file(GoogleAppsConfigured, apps))
	res := recordsOf(t, imp)
	a := agentNamed(res, "Notes Copilot")
	if got := permsOf(res, a); len(got) != 1 || !strings.HasSuffix(got[0], ":unreadable") {
		t.Errorf("a blank scope cell must leave a permission that analysis reads as unknown-tools: %v", got)
	}
	if len(res.Notes) != 1 || res.Notes[0].Rule != "MS-901" || res.Notes[0].Pointer.Raw() != "scopes" {
		t.Errorf("notes %+v", res.Notes)
	}
}

var lineField = regexp.MustCompile(`"line":[0-9]+,?`)

func canonical(t *testing.T, res Result) string {
	t.Helper()
	b, err := json.Marshal(res.Records)
	if err != nil {
		t.Fatal(err)
	}
	return lineField.ReplaceAllString(string(b), "")
}

func TestSaasOrderIndependent(t *testing.T) {
	checkOrderEveryVendor(t)
	sps := []string{
		spCopi + ",aaaaaaaa-0000-4000-8000-0000000000c1,Contoso Copilot,True,",
		spEvil + ",aaaaaaaa-0000-4000-8000-0000000000c3,Helpful Widget,True,",
	}
	grants := []string{"g1," + spCopi + ",AllPrincipals,," + spGraph + ",Mail.Read Mail.Send", "g3," + spEvil + ",Principal,u1," + spGraph + ",Mail.Send"}
	build := func(sp, gr []string, swap bool) string {
		a := file(EntraServicePrincipals, spCSV(sp...))
		b := file(EntraGrants, "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\n"+strings.Join(gr, "\n")+"\n")
		files := []File{a, b}
		if swap {
			files = []File{b, a}
		}
		imp, _ := msOK(t, files...)
		return canonical(t, recordsOf(t, imp))
	}
	base := build(sps, grants, false)
	for name, got := range map[string]string{
		"rows reversed": build([]string{sps[1], sps[0]}, []string{grants[1], grants[0]}, false),
		"files swapped": build(sps, grants, true),
		"both":          build([]string{sps[1], sps[0]}, []string{grants[1], grants[0]}, true),
	} {
		if got != base {
			t.Errorf("%s changed the records", name)
		}
	}
}

func TestSaasIDsStable(t *testing.T) {
	checkIDsStableEveryVendor(t)
	first := entraSet(t)
	a, b := recordsOf(t, first), recordsOf(t, entraSet(t))
	if canonical(t, a) != canonical(t, b) {
		t.Error("the same import gave different records")
	}
	other := *first
	other.Tenant = "other"
	c := recordsOf(t, &other)
	ids := map[model.ID]bool{}
	for _, r := range a.Records {
		ids[r.RecordID()] = true
	}
	for _, r := range c.Records {
		if r.RecordKind() != model.KindSource && ids[r.RecordID()] {
			t.Errorf("%s has the same ID in two tenants", r.RecordKind())
		}
	}
}

func TestSaasHostileStringsStayText(t *testing.T) {
	name := "=cmd|' /C calc'!A0\x1b[31m"
	sps := "Id,AppId,DisplayName\nsp1,app1,\"" + strings.ReplaceAll(name, "\"", "\"\"") + " Copilot\"\n"
	imp, _ := msOK(t, file(EntraServicePrincipals, sps))
	a := agentNamed(recordsOf(t, imp), name+" Copilot")
	if a == nil {
		t.Fatal("a hostile name changed or lost the agent")
	}
}

func TestSaasPartialNeverProvesAbsence(t *testing.T) {
	full := entraSet(t)
	// A later, partial export holds one agent with fewer permissions and no owner links.
	sp := `[{"id":"` + spCopi + `","appId":"aaaaaaaa-0000-4000-8000-0000000000c1","displayName":"Contoso Copilot","accountEnabled":true},` +
		`{"id":"` + spGraph + `","appId":"` + graph + `","displayName":"Microsoft Graph","accountEnabled":true}]`
	grants := "ClientId,ResourceId,Scope,ConsentType\n" + spCopi + "," + spGraph + ",Files.Read,AllPrincipals\n"
	users := `{"@odata.nextLink":"https://example.test/next","value":[{"id":"u1","userPrincipalName":"alice@acme.example","accountEnabled":true}]}`
	part, _, err := Read([]File{{Name: "sp.json", Kind: EntraServicePrincipals, Data: []byte(sp), ModTime: now.Add(-time.Hour)},
		file(EntraGrants, grants), {Name: "u.json", Kind: EntraUsers, Data: []byte(users), ModTime: now.Add(-time.Hour)}},
		Options{Tenant: "acme", Vendor: Microsoft, Account: full.Account, Now: now, Partial: true})
	if err != nil {
		t.Fatal(err)
	}
	if !part.Partial {
		t.Fatal("the second import is partial")
	}
	before, now2 := recordsOf(t, full), recordsOf(t, part)
	joined, msg := Carry(now2, before)
	copi := agentNamed(joined, "Contoso Copilot")
	if copi == nil {
		t.Fatal("the agent is gone")
	}
	got := permsOf(joined, copi)
	for _, want := range []string{"managed saas:application:" + graph + ":Mail.Send", "managed saas:delegated:" + graph + ":Mail.Read",
		"managed saas:delegated:" + graph + ":Files.Read"} {
		if !slices.Contains(got, want) {
			t.Errorf("permission %q was dropped by a partial import: %v", want, got)
		}
	}
	if mode(copi, model.ModeSaaSCarried) != "true" {
		t.Error("an agent with carried permissions must say so")
	}
	if evil := agentNamed(joined, "Helpful Widget"); evil == nil || mode(evil, model.ModeSaaSCarried) != "true" {
		t.Errorf("an agent the partial import lacks must stay, marked carried: %+v", evil)
	}
	if mode(copi, model.ModeSaaSOwnerState) == "departed" {
		t.Error("a partial users export called an owner departed")
	}
	if !strings.Contains(msg, "carried from the last complete import") {
		t.Errorf("message %q", msg)
	}
	ids := map[model.ID]int{}
	for _, r := range joined.Records {
		ids[r.RecordID()]++
		if ids[r.RecordID()] > 1 {
			t.Errorf("record %s twice", r.RecordID())
		}
	}
}
