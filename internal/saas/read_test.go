package saas

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var (
	now    = time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	older  = now.Add(-48 * time.Hour)
	graph  = "00000003-0000-0000-c000-000000000000"
	client = "aaaaaaaa-0000-4000-8000-000000000001"
)

func ms(t *testing.T, files ...File) (*Import, []string, error) {
	t.Helper()
	return Read(files, Options{Tenant: "acme", Vendor: Microsoft, Account: "8d1f2c3a-0000-4000-8000-000000000000", Now: now})
}

func goog(files ...File) (*Import, []string, error) {
	return Read(files, Options{Tenant: "acme", Vendor: Google, Account: "acme.example", Now: now})
}

func file(k Kind, text string) File {
	return File{Name: string(k) + ".csv", Kind: k, Data: []byte(text), ModTime: older}
}

func msOK(t *testing.T, files ...File) (*Import, []string) {
	t.Helper()
	imp, notices, err := ms(t, files...)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

func googOK(t *testing.T, files ...File) (*Import, []string) {
	t.Helper()
	imp, notices, err := goog(files...)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

func readOK(t *testing.T, files []File, o Options) (*Import, []string) {
	t.Helper()
	imp, notices, err := Read(files, o)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

func refusedWith(t *testing.T, err error, want string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || !errors.Is(err, ErrRefused) {
		t.Fatalf("want a refusal containing %q, got %v", want, err)
	}
	if !strings.Contains(re.Reason, want) {
		t.Fatalf("refusal %q does not contain %q", re.Reason, want)
	}
}

func TestEntraGrantsRead(t *testing.T) {
	csv := "\ufeff#TYPE Selected.Microsoft.Graph.PowerShell.Models.MicrosoftGraphOAuth2PermissionGrant\n" +
		"\"Id\",\"ClientId\",\"ConsentType\",\"PrincipalId\",\"ResourceId\",\"Scope\"\n" +
		"\"g1\",\"" + client + "\",\"AllPrincipals\",\"\",\"" + graph + "\",\" Mail.Read  Mail.Send \"\n" +
		"\"g2\",\"" + client + "\",\"principal\",\"user-1\",\"" + graph + "\",\"Files.Read\"\n"
	imp, _ := msOK(t, file(EntraGrants, csv))
	if len(imp.Rows.Grants) != 2 {
		t.Fatalf("grants: %+v", imp.Rows.Grants)
	}
	g := imp.Rows.Grants[0]
	if g.ConsentType != "AllPrincipals" || g.PrincipalID != nil || strings.Join(g.Scopes, ",") != "Mail.Read,Mail.Send" || g.Line != 3 {
		t.Errorf("first grant %+v", g)
	}
	if g2 := imp.Rows.Grants[1]; g2.ConsentType != "Principal" || g2.PrincipalID == nil || *g2.PrincipalID != "user-1" {
		t.Errorf("second grant %+v", g2)
	}
	if imp.Files[0].Rows != 2 || imp.ExportedAt != older || !imp.ImportedAt.Equal(now) {
		t.Errorf("manifest %+v exported %v", imp.Files[0], imp.ExportedAt)
	}
}

func TestEntraClientIDIsNotAppID(t *testing.T) {
	_, _, err := ms(t, file(EntraGrants, "Id,AppId,ConsentType,ResourceId,Scope\ng1,"+client+",AllPrincipals,"+graph+",Mail.Send\n"))
	refusedWith(t, err, "no column or member for clientId")
	refusedWith(t, err, `"AppId"`)
}

func TestEntraJSONShapes(t *testing.T) {
	row := `{"id":"sp1","appId":"app1","displayName":"Contoso Copilot","accountEnabled":true,"appRoles":[{"id":"r1","value":"Mail.Send","other":"x"},{"id":"r2","value":"Files.Read"}]}`
	for name, doc := range map[string]string{
		"array":          "[" + row + "]",
		"value wrapper":  `{"@odata.context":"x","value":[` + row + `]}`,
		"single object":  row,
		"data wrapper":   `{"data":[` + row + `]}`,
		"items wrapper":  `{"items":[` + row + `]}`,
		"leading spaces": "\n  [" + row + "]",
	} {
		imp, _ := msOK(t, File{Name: "sp.json", Kind: EntraServicePrincipals, Data: []byte(doc), ModTime: older})
		if len(imp.Rows.Apps) != 1 {
			t.Errorf("%s: %d apps", name, len(imp.Rows.Apps))
			continue
		}
		a := imp.Rows.Apps[0]
		if a.ObjectID != "sp1" || a.Enabled != Yes || len(a.AppRoles) != 2 || a.AppRoles[0].Value != "Mail.Send" || len(a.Unreadable) != 0 {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

func TestEntraObjectWithItsOwnListIsARow(t *testing.T) {
	doc := `{"id":"sp1","appId":"a","displayName":"n","items":[{"id":"x","appId":"y","displayName":"hidden"}]}`
	imp, _ := msOK(t, File{Name: "sp.json", Kind: EntraServicePrincipals, Data: []byte(doc), ModTime: older})
	if len(imp.Rows.Apps) != 1 || imp.Rows.Apps[0].ObjectID != "sp1" {
		t.Fatalf("a row that carries a list was read as a wrapper: %+v", imp.Rows.Apps)
	}
}

func TestSaasWrongKindKeepsElement(t *testing.T) {
	checkWrongKindEveryVendor(t)
	doc := `[{"clientId":"c1","resourceId":"` + graph + `","scope":42,"consentType":"AllPrincipals"},
	         {"clientId":"c2","resourceId":["x"],"scope":["Mail.Send",7,"Files.Read"],"consentType":"nonsense"},
	         {"clientId":"c3","resourceId":"r","scope":{"a":"b"},"consentType":"Principal"}]`
	imp, _ := msOK(t, File{Name: "g.json", Kind: EntraGrants, Data: []byte(doc), ModTime: older})
	if len(imp.Rows.Grants) != 3 {
		t.Fatalf("an element was dropped: %d grants", len(imp.Rows.Grants))
	}
	has := func(g Grant, name string) bool {
		for _, u := range g.Unreadable {
			if u == name {
				return true
			}
		}
		return false
	}
	g1, g2, g3 := imp.Rows.Grants[0], imp.Rows.Grants[1], imp.Rows.Grants[2]
	if !has(g1, "scope") || len(g1.Scopes) != 0 && g1.Scopes[0] != "42" {
		t.Errorf("a number where scopes belong: %+v", g1)
	}
	if !has(g2, "resourceId") || !has(g2, "scope") || !has(g2, "consentType") || g2.ConsentType != "unknown" || len(g2.Scopes) != 2 {
		t.Errorf("a list where text belongs, a number in a list, an unknown consent type: %+v", g2)
	}
	if !has(g3, "scope") {
		t.Errorf("a map where scopes belong: %+v", g3)
	}
}

func TestSaasMalformedRefused(t *testing.T) {
	checkMalformedEveryKind(t)
	good := "Id,ClientId,ConsentType,ResourceId,Scope\n"
	utf16 := []byte{0xFF, 0xFE, 'I', 0, 'd', 0}
	cases := map[string]struct {
		data []byte
		want string
	}{
		"utf-16":            {utf16, "UTF-16"},
		"utf-16 big endian": {[]byte{0xFE, 0xFF, 0, 'I', 0, 'd'}, "UTF-16"},
		"invalid utf-8":     {[]byte(good + "g,c\xff,AllPrincipals,r,s\n"), "not valid UTF-8"},
		"html":              {[]byte("<!DOCTYPE html><html>Sign in</html>"), "HTML"},
		"zip":               {[]byte("PK\x03\x04rest"), "an archive"},
		"gzip":              {[]byte{0x1f, 0x8b, 8, 0}, "an archive"},
		"empty":             {[]byte("  \n"), "empty"},
		"header only no id": {[]byte("Foo,Bar\n1,2\n"), "no column or member for clientId"},
		"bad quoting":       {[]byte(good + "g,\"c,AllPrincipals,r,s\n"), "malformed CSV"},
		"too many cells":    {[]byte(good + "g,c,AllPrincipals,r,s,extra\n"), "6 cells and the header has 5"},
		"same header twice": {[]byte("ClientId,client_id,ConsentType,ResourceId,Scope\n"), "twice"},
		"json syntax":       {[]byte(`[{"clientId":`), "malformed JSON"},
		"error response":    {[]byte(`{"error":{"code":"Forbidden","message":"x"}}`), "vendor error response"},
		"not an object":     {[]byte(`[{"clientId":"c"}, "x"]`), "not an object"},
		"duplicate member":  {[]byte(`[{"clientId":"a","clientId":"b","resourceId":"r","scope":"s","consentType":"Principal"}]`), "appears twice"},
		"bare number":       {[]byte(`[1,2]`), "not an object"},
	}
	for name, tc := range cases {
		_, _, err := ms(t, File{Name: "x", Kind: EntraGrants, Data: tc.data, ModTime: older})
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		var re *RefusedError
		if !errors.As(err, &re) || !strings.Contains(re.Reason, tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}

func TestSaasAliasConflictRefused(t *testing.T) {
	sp := "Id,ObjectId,AppId,DisplayName\n"
	_, _, err := ms(t, file(EntraServicePrincipals, sp+"sp1,sp2,a,Name\n"))
	refusedWith(t, err, "hold different values for id")
	imp, _ := msOK(t, file(EntraServicePrincipals, sp+"sp1,SP1,a,Name\n"))
	if imp.Rows.Apps[0].ObjectID != "sp1" {
		t.Errorf("equal aliases: %+v", imp.Rows.Apps[0])
	}
}

func TestSaasLimitsRefused(t *testing.T) {
	checkLimitsEveryKind(t)
	big := File{Name: "big.csv", Kind: EntraUsers, Data: make([]byte, MaxFileBytes+1), ModTime: older}
	_, _, err := ms(t, big)
	refusedWith(t, err, fmt.Sprintf("the file is %d bytes; the limit is %d", MaxFileBytes+1, MaxFileBytes))

	var rows strings.Builder
	rows.WriteString("Id,UserPrincipalName\n")
	for i := 0; i <= MaxRows; i++ {
		fmt.Fprintf(&rows, "%d,u\n", i)
	}
	_, _, err = ms(t, file(EntraUsers, rows.String()))
	refusedWith(t, err, "more than 100000 rows")

	cell := strings.Repeat("a", MaxString+1)
	_, _, err = ms(t, file(EntraUsers, "Id,UserPrincipalName\n1,"+cell+"\n"))
	refusedWith(t, err, "65537 bytes; the limit is 65536")
	_, _, err = ms(t, File{Name: "u.json", Kind: EntraUsers, Data: []byte(`[{"id":"1","userPrincipalName":"` + cell + `"}]`), ModTime: older})
	refusedWith(t, err, "is over 65536 bytes")

	many := make([]File, MaxFiles+1)
	for i := range many {
		many[i] = file(EntraUsers, fmt.Sprintf("Id,UserPrincipalName\n%d,u\n", i))
	}
	_, _, err = ms(t, many...)
	refusedWith(t, err, "33 files; the limit is 32")

	var heavy []File
	for i := range 5 {
		heavy = append(heavy, File{Name: "h", Kind: EntraUsers, Data: make([]byte, 28<<20), ModTime: older})
		heavy[i].Data[0] = byte(i)
	}
	_, _, err = ms(t, heavy...)
	refusedWith(t, err, "bytes in all; the limit is 134217728")

	var nodes strings.Builder
	nodes.WriteString("[")
	for i := 0; i < MaxJSONNodes/4+1; i++ {
		if i > 0 {
			nodes.WriteString(",")
		}
		nodes.WriteString(`{"id":"1","a":"b","c":"d"}`)
	}
	nodes.WriteString("]")
	_, _, err = ms(t, File{Name: "n.json", Kind: EntraUsers, Data: []byte(nodes.String()), ModTime: older})
	refusedWith(t, err, "JSON has more than 2000000 values")
}

func TestSaasSameFileTwiceRefused(t *testing.T) {
	f := file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,a@acme.example,True\n")
	_, _, err := ms(t, f, f)
	refusedWith(t, err, "twice")
}

func TestSaasPartialRefused(t *testing.T) {
	checkPartialEveryVendor(t)
	page := func(next bool, id string) File {
		link := ""
		if next {
			link = `"@odata.nextLink":"https://graph.microsoft.com/v1.0/users?$skiptoken=abc",`
		}
		return File{Name: id + ".json", Kind: EntraUsers, ModTime: older,
			Data: []byte(`{` + link + `"value":[{"id":"` + id + `","userPrincipalName":"` + id + `@acme.example"}]}`)}
	}
	_, _, err := ms(t, page(true, "u1"))
	refusedWith(t, err, "partial")

	imp, _ := readOK(t, []File{page(true, "u1")}, Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now, Partial: true})
	if !imp.Partial || !imp.Files[0].Partial {
		t.Errorf("a partial import must say so: %+v", imp.Files[0])
	}

	_, notices := msOK(t, page(true, "u1"), page(false, "u2"))
	if !containsNotice(notices, "joined from 2 pages; a missing middle page cannot be detected") {
		t.Errorf("notices %v", notices)
	}
	imp, _ = msOK(t, page(true, "u1"), page(false, "u2"))
	if imp.Partial || len(imp.Rows.Users) != 2 || imp.Files[0].Pages != 2 {
		t.Errorf("two pages, one without a next marker, make a complete set: %+v", imp.Files)
	}
	_, _, err = ms(t, page(true, "u1"), page(true, "u2"))
	refusedWith(t, err, "partial")
	_, _, err = ms(t, page(false, "u1"), page(false, "u2"))
	if err == nil {
		t.Error("two pages that both claim to be last were joined")
	}
}

func containsNotice(notices []string, want string) bool {
	for _, n := range notices {
		if strings.Contains(n, want) {
			return true
		}
	}
	return false
}

func TestSaasFileOrderIndependent(t *testing.T) {
	a := file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,a@acme.example,True\n")
	b := file(EntraGrants, "ClientId,ResourceId,Scope,ConsentType\nc1,"+graph+",Mail.Read,Principal\n")
	c := file(EntraOwners, "ServicePrincipalId,OwnerId\nsp1,u1\n")
	enc := func(files ...File) string {
		imp, _, err := ms(t, files...)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(imp)
		return string(out)
	}
	if one, two := enc(a, b, c), enc(c, a, b); one != two {
		t.Errorf("file order changed the import:\n%s\n%s", one, two)
	}
}

func TestSaasKeepsOnlyReadFields(t *testing.T) {
	secret := "s3" + strings.Repeat("Q", 30)
	csv := "Id,AppId,DisplayName,client_secret,Notes\nsp1,app1,Thing," + secret + ",the " + secret + " is here\n"
	imp, _ := msOK(t, file(EntraServicePrincipals, csv))
	out, _ := json.Marshal(imp)
	if strings.Contains(string(out), secret) {
		t.Fatal("an unread column's value is in the import")
	}
	got := strings.Join(imp.Files[0].UnknownFields, ",")
	if got != "Notes,client_secret" {
		t.Errorf("unread field names %q", got)
	}
}

func TestSaasFormulaCellsNoted(t *testing.T) {
	csv := "Id,UserPrincipalName\n1,\"=HYPERLINK(\"\"http://x\"\")\"\n2,@SUM(1)\n3,ok\n"
	imp, notices := msOK(t, file(EntraUsers, csv))
	if len(imp.Rows.Users) != 3 || imp.Rows.Users[0].Login != `=HYPERLINK("http://x")` {
		t.Errorf("a formula cell must stay as text: %+v", imp.Rows.Users)
	}
	if !containsNotice(notices, "2 cells start like a formula") {
		t.Errorf("notices %v", notices)
	}
}

func TestSaasUnknownFieldListIsBounded(t *testing.T) {
	var h strings.Builder
	h.WriteString("Id,UserPrincipalName")
	for i := range MaxUnknown + 5 {
		fmt.Fprintf(&h, ",col%03d", i)
	}
	h.WriteString("," + strings.Repeat("x", MaxUnknownLen+50) + "\n")
	imp, notices := msOK(t, file(EntraUsers, h.String()))
	if len(imp.Files[0].UnknownFields) != MaxUnknown {
		t.Errorf("%d unread names listed", len(imp.Files[0].UnknownFields))
	}
	for _, n := range imp.Files[0].UnknownFields {
		if len(n) > MaxUnknownLen {
			t.Errorf("a name of %d bytes", len(n))
		}
	}
	if !containsNotice(notices, "6 further unread field names") {
		t.Errorf("a cut list must say how many names it left out: %v", notices)
	}
}

func TestSaasOptions(t *testing.T) {
	good := file(EntraUsers, "Id,UserPrincipalName\n1,u\n")
	opts := Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now}
	if _, _, err := Read([]File{good}, Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now, ExportedAt: now.Add(time.Hour)}); err == nil {
		t.Error("an export time in the future was accepted")
	}
	if imp, _, err := Read([]File{good}, Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now, ExportedAt: now.Add(-time.Hour)}); err != nil || !imp.ExportedAt.Equal(now.Add(-time.Hour)) {
		t.Errorf("explicit export time: %v", err)
	}
	for name, o := range map[string]Options{
		"unknown vendor": {Tenant: "acme", Vendor: "salesforce", Account: "a", Now: now},
		"no account":     {Tenant: "acme", Vendor: Microsoft, Account: "", Now: now},
		"control byte":   {Tenant: "acme", Vendor: Microsoft, Account: "a\nb", Now: now},
		"long account":   {Tenant: "acme", Vendor: Microsoft, Account: strings.Repeat("a", 254), Now: now},
	} {
		if _, _, err := Read([]File{good}, o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, _, err := Read([]File{file(GoogleUsers, "id,primaryEmail\n1,a@b\n")}, opts); err == nil {
		t.Error("a Google kind in a Microsoft import was accepted")
	}
	if _, _, err := Read([]File{good, good}, opts); err == nil {
		t.Error("the same file twice was accepted")
	}
	if _, _, err := Read([]File{good}, Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now, Columns: map[string]string{"mail": "E-mail"}}); err == nil {
		t.Error("--column naming a header that no file has was accepted")
	}
	imp, _, err := Read([]File{file(EntraUsers, "Id,UserPrincipalName,Email Address\n1,u,a@b\n")},
		Options{Tenant: "acme", Vendor: Microsoft, Account: "a", Now: now, Columns: map[string]string{"mail": "email address"}})
	if err != nil || imp.Rows.Users[0].Mail != "a@b" {
		t.Errorf("--column: %v %+v", err, imp)
	}
}

func TestEntraMissingAppRolesNoted(t *testing.T) {
	_, notices := msOK(t, file(EntraUsers, "Id,UserPrincipalName\n1,u\n"))
	if !containsNotice(notices, "application permissions not examined") {
		t.Errorf("no file means not examined: %v", notices)
	}
	_, notices = msOK(t, file(EntraUsers, "Id,UserPrincipalName\n1,u\n"), file(EntraAppRoles, "PrincipalId,PrincipalType,ResourceId,AppRoleId\np,ServicePrincipal,r,a\n"))
	if containsNotice(notices, "application permissions not examined") {
		t.Errorf("the file was given: %v", notices)
	}
}

func TestGoogleUnknownHeadersRefused(t *testing.T) {
	_, _, err := goog(file(GoogleAppsConfigured, "Application,Grants\nx,y\n"))
	refusedWith(t, err, "no column or member for clientId")
	refusedWith(t, err, `"Application"`)
	_, _, err = goog(file(GoogleAppsConfigured, "Weird\x07Header,Grants\nx,y\n"))
	refusedWith(t, err, `"Weird\aHeader"`)
	imp, _ := readOK(t, []File{file(GoogleAppsConfigured, "Application,Client,Permissions\nMail Tool,cid-1,gmail.readonly\n")},
		Options{Tenant: "acme", Vendor: Google, Account: "acme.example", Now: now,
			Columns: map[string]string{"name": "Application", "clientId": "Client", "scopes": "Permissions"}})
	if len(imp.Rows.GoogleApps) != 1 || imp.Rows.GoogleApps[0].ClientID != "cid-1" {
		t.Errorf("--column: %+v", imp.Rows.GoogleApps)
	}
}

func TestGoogleBlankScopesUnknown(t *testing.T) {
	imp, _ := googOK(t, file(GoogleAppsAccessed, "ID,App name,API scopes,Access,Number of users\nc1,Thing,,Trusted,\"1,204\"\nc2,Other,gmail.readonly,Blocked,x\n"))
	a, b := imp.Rows.GoogleApps[0], imp.Rows.GoogleApps[1]
	if len(a.Scopes) != 0 || !contains(a.Unreadable, "scopes") {
		t.Errorf("a blank scopes cell must be unreadable, never no access: %+v", a)
	}
	if a.Users == nil || *a.Users != 1204 || a.List != "accessed" || a.Access != "Trusted" {
		t.Errorf("app %+v", a)
	}
	if b.Users != nil || !contains(b.Unreadable, "users") {
		t.Errorf("a count that is not a number: %+v", b)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestGoogleScopeSeparators(t *testing.T) {
	want := "drive.file,gmail.readonly"
	for name, cell := range map[string]string{
		"space":     "gmail.readonly drive.file",
		"comma":     "gmail.readonly,drive.file",
		"semicolon": "gmail.readonly;drive.file",
		"newline":   "gmail.readonly\ndrive.file",
		"mixed":     "gmail.readonly, ;\r\ndrive.file  gmail.readonly",
	} {
		csv := "ID,App name,API scopes\nc1,Thing,\"" + cell + "\"\n"
		imp, _ := googOK(t, file(GoogleAppsConfigured, csv))
		if got := strings.Join(imp.Rows.GoogleApps[0].Scopes, ","); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	doc := `[{"clientId":"c1","userKey":"u1","scopes":["gmail.readonly","drive.file"]}]`
	imp, _ := googOK(t, File{Name: "t.json", Kind: GoogleTokens, Data: []byte(doc), ModTime: older})
	if got := strings.Join(imp.Rows.Tokens[0].Scopes, ","); got != want {
		t.Errorf("json list: %q", got)
	}
}

func TestGoogleTokenResponsesFlatten(t *testing.T) {
	doc := `[{"kind":"admin#directory#tokenList","etag":"e","items":[{"clientId":"c1","userKey":"u1","scopes":["drive"],"displayText":"A","nativeApp":false,"anonymous":false}]},
	         {"kind":"admin#directory#tokenList","items":[{"clientId":"c1","userKey":"u2","scopes":["drive"]}]}]`
	imp, _ := googOK(t, File{Name: "t.json", Kind: GoogleTokens, Data: []byte(doc), ModTime: older})
	if len(imp.Rows.Tokens) != 2 || imp.Rows.Tokens[0].NativeApp != No || imp.Rows.Tokens[1].UserKey != "u2" {
		t.Errorf("tokens %+v", imp.Rows.Tokens)
	}
}

func TestGoogleUsersRead(t *testing.T) {
	csv := "id,primaryEmail,suspended,archived\n1,a@acme.example,false,false\n2,b@acme.example,true,false\n3,c@other.test,false,true\n4,d@sub.acme.example,,\n"
	imp, notices := googOK(t, file(GoogleUsers, csv))
	states := ""
	for _, u := range imp.Rows.Users {
		states += u.State + " "
	}
	if states != "active disabled disabled unknown " {
		t.Errorf("states %q", states)
	}
	if !containsNotice(notices, "1 user addresses are outside the account domain") {
		t.Errorf("notices %v", notices)
	}
	if len(imp.RulesNotEvaluated) != 1 || imp.RulesNotEvaluated[0].Rule != "MS-082" {
		t.Errorf("rules not evaluated %+v", imp.RulesNotEvaluated)
	}
	if !containsNotice(notices, "domain-wide delegation is not examined") {
		t.Errorf("notices %v", notices)
	}
}
