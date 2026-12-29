package catalog

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

const (
	graphID    = "00000003-0000-0000-c000-000000000000"
	exchangeID = "00000002-0000-0ff1-ce00-000000000000"
	customID   = "11111111-2222-4333-8444-555555555555"
)

func TestScopesFollowTheirSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/scopes.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, err := data.ReadFile("data/scopes.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(b); err != nil {
		t.Fatal(err)
	}
	c := mustBuiltin(t)
	if len(c.SaaSScopes) < 40 || len(c.SaaSAgentNames) < 2 {
		t.Fatalf("scope catalogue too small: %d scopes, %d name lists", len(c.SaaSScopes), len(c.SaaSAgentNames))
	}
	for _, e := range c.SaaSScopes {
		if !strings.HasPrefix(e.Source, "https://") {
			t.Errorf("%s %s has no vendor page", e.Vendor, e.Name)
		}
	}
}

func TestSaaSLookup(t *testing.T) {
	c := mustBuiltin(t)
	cases := []struct {
		name                          string
		vendor, resource, scope, kind string
		known, broad                  bool
		classes                       []model.Class
		abilities                     []string
	}{
		{"read mail", "microsoft", graphID, "Mail.Read", "delegated", true, false,
			[]model.Class{model.ReadPrivateData, model.IngestUntrusted}, []string{"read-mail"}},
		{"send mail is broad", "microsoft", graphID, "Mail.Send", "application", true, true,
			[]model.Class{model.CommunicateOut}, []string{"send-mail"}},
		{"names compare without case", "microsoft", strings.ToUpper(graphID), "mail.send", "delegated", true, true,
			[]model.Class{model.CommunicateOut}, []string{"send-mail"}},
		{"a custom API's Mail.Send is not Graph's", "microsoft", customID, "Mail.Send", "application", false, false, nil, nil},
		{"basic mail reads no body", "microsoft", graphID, "Mail.ReadBasic", "delegated", true, false,
			[]model.Class{model.ReadPrivateData}, nil},
		{"selected sites are not broad", "microsoft", graphID, "Sites.Selected", "application", false, false, nil, nil},
		{"unlisted ReadWrite.All on Graph is broad", "microsoft", graphID, "Calendars.ReadWrite.All", "application", false, true, nil, nil},
		{"unlisted FullControl.All on Graph is broad", "microsoft", graphID, "Anything.FullControl.All", "delegated", false, true, nil, nil},
		{"the same name on a custom API is not broad", "microsoft", customID, "Calendars.ReadWrite.All", "application", false, false, nil, nil},
		{"exchange full access", "microsoft", exchangeID, "full_access_as_app", "application", true, true,
			[]model.Class{model.ReadPrivateData, model.IngestUntrusted, model.CommunicateOut}, []string{"read-mail", "send-mail"}},
		{"admin", "microsoft", graphID, "Directory.ReadWrite.All", "application", true, true,
			[]model.Class{model.ManageIdentity, model.WriteData}, []string{"admin"}},
		{"google short name", "google", "", "gmail.readonly", "delegated", true, false,
			[]model.Class{model.ReadPrivateData, model.IngestUntrusted}, []string{"read-mail"}},
		{"google full name", "google", "", "https://www.googleapis.com/auth/gmail.readonly", "delegated", true, false,
			[]model.Class{model.ReadPrivateData, model.IngestUntrusted}, []string{"read-mail"}},
		{"google whole mailbox", "google", "", "https://mail.google.com/", "delegated", true, true,
			[]model.Class{model.ReadPrivateData, model.IngestUntrusted, model.CommunicateOut}, []string{"read-mail", "send-mail"}},
		{"drive.file is narrow", "google", "", "drive.file", "delegated", true, false,
			[]model.Class{model.WriteData}, []string{"write-files"}},
		{"whole drive", "google", "", "drive", "delegated", true, true,
			[]model.Class{model.ReadPrivateData, model.WriteData}, []string{"read-files", "write-files"}},
		{"directory write is admin", "google", "", "admin.directory.user", "delegated", true, true,
			[]model.Class{model.ManageIdentity, model.WriteData}, []string{"admin"}},
		{"directory read-only is not admin", "google", "", "admin.directory.user.readonly", "delegated", false, false, nil, nil},
		{"drive metadata reads no content", "google", "", "drive.metadata.readonly", "delegated", true, false,
			[]model.Class{model.ReadPrivateData}, nil},
		{"a Google name is not a Microsoft one", "microsoft", graphID, "gmail.readonly", "delegated", false, false, nil, nil},
		{"unknown scope", "google", "", "calendar", "delegated", false, false, nil, nil},
	}
	for _, tc := range cases {
		g := c.SaaSLookup(tc.vendor, tc.resource, tc.scope, tc.kind)
		if g.Known != tc.known || g.Broad != tc.broad {
			t.Errorf("%s: known %v broad %v, want %v %v", tc.name, g.Known, g.Broad, tc.known, tc.broad)
			continue
		}
		classes := slices.Clone(g.Classes)
		slices.Sort(classes)
		want := slices.Clone(tc.classes)
		slices.Sort(want)
		if !slices.Equal(classes, want) {
			t.Errorf("%s: classes %v, want %v", tc.name, classes, want)
		}
		ab := slices.Clone(g.Abilities)
		slices.Sort(ab)
		wantAb := slices.Clone(tc.abilities)
		slices.Sort(wantAb)
		if !slices.Equal(ab, wantAb) {
			t.Errorf("%s: abilities %v, want %v", tc.name, ab, wantAb)
		}
	}
}

func TestSaaSLookupKindAndPrecedence(t *testing.T) {
	c, err := ParseScopes([]byte(`{"schema":"muster.scopes/1.0","agent_names":[],"scopes":[
	 {"vendor":"microsoft","resource":"r","name":"Thing.*","kind":"application","abilities":["read-files"],"classes":["read-private-data"],"broad":false,"source":"https://example.test/a"},
	 {"vendor":"microsoft","resource":"r","name":"Thing.Write","kind":"any","abilities":["write-files"],"classes":["write-data"],"broad":true,"source":"https://example.test/b"},
	 {"vendor":"microsoft","resource":"r","name":"Other.*","except_suffix":".Safe","kind":"any","abilities":["admin"],"classes":["manage-identity"],"broad":true,"source":"https://example.test/c"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if g := c.SaaSLookup("microsoft", "r", "Thing.Write", "application"); !g.Broad || !slices.Equal(g.Classes, []model.Class{model.WriteData}) {
		t.Errorf("an exact entry must beat a prefix entry: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", "r", "Thing.Read", "application"); !g.Known {
		t.Errorf("a prefix entry matches: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", "r", "Thing.Read", "delegated"); g.Known {
		t.Errorf("an application-only entry matched a delegated permission: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", "r", "Other.Thing.Safe", "application"); g.Known {
		t.Errorf("except_suffix did not leave the name out: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", "r", "Other.Thing", "application"); !g.Known || !g.Broad {
		t.Errorf("a name without the suffix matches: %+v", g)
	}
}

func TestParseScopesRefuses(t *testing.T) {
	good := `{"vendor":"google","resource":"","name":"x","kind":"any","abilities":[],"classes":["write-data"],"broad":false,"source":"https://example.test/a"}`
	wrap := func(entry string) string {
		return `{"schema":"muster.scopes/1.0","agent_names":[],"scopes":[` + entry + `]}`
	}
	if _, err := ParseScopes([]byte(wrap(good))); err != nil {
		t.Fatalf("a good entry: %v", err)
	}
	bad := map[string]string{
		"unknown vendor":  strings.Replace(good, `"google"`, `"salesforce"`, 1),
		"unknown class":   strings.Replace(good, `"write-data"`, `"do-anything"`, 1),
		"no source":       strings.Replace(good, `"https://example.test/a"`, `""`, 1),
		"plain http":      strings.Replace(good, `https://`, `http://`, 1),
		"empty name":      strings.Replace(good, `"name":"x"`, `"name":""`, 1),
		"unknown ability": strings.Replace(good, `"abilities":[]`, `"abilities":["fly"]`, 1),
		"unknown field":   strings.Replace(good, `"broad":false`, `"broad":false,"extra":1`, 1),
		"no classes":      strings.Replace(good, `"write-data"`, ``, 1),
		"bad kind":        strings.Replace(good, `"kind":"any"`, `"kind":"sometimes"`, 1),
	}
	for name, entry := range bad {
		if _, err := ParseScopes([]byte(wrap(entry))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseScopes([]byte(`{"schema":"muster.scopes/2.0","agent_names":[],"scopes":[]}`)); err == nil {
		t.Error("a newer major version was accepted")
	}
}

func TestSaaSAgentWord(t *testing.T) {
	c := mustBuiltin(t)
	cases := []struct {
		tool, name, word string
		ok               bool
	}{
		{"entra", "Contoso Copilot Helper", "copilot", true},
		{"entra", "COPILOTS", "", false},
		{"entra", "Payroll Sync", "", false},
		{"entra", "Agent Smith", "", false},
		{"google-workspace", "ChatGPT for Docs", "chatgpt", true},
		{"google-workspace", "Claude-Notes", "claude", true},
		{"entra", "", "", false},
	}
	for _, tc := range cases {
		w, ok := c.SaaSAgentWord(tc.tool, tc.name)
		if ok != tc.ok || w != tc.word {
			t.Errorf("%s %q: %q %v, want %q %v", tc.tool, tc.name, w, ok, tc.word, tc.ok)
		}
	}
}

func TestSaaSExactBeatsPrefix(t *testing.T) {
	entry := func(name, broad string) string {
		return `{"vendor":"microsoft","resource":"` + graphID + `","name":"` + name + `","kind":"any","abilities":[],"classes":["read-private-data"],"broad":` + broad + `,"source":"https://example.test/p"}`
	}
	c, err := ParseScopes([]byte(`{"schema":"muster.scopes/1.0","scopes":[` + entry("Mail.Send*", "true") + `,` + entry("Mail.Send", "false") + `,` + entry("Mail.*", "true") + `],"agent_names":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if g := c.SaaSLookup("microsoft", graphID, "Mail.Send", "delegated"); !g.Known || g.Broad {
		t.Errorf("the exact entry must win over a prefix of the same text: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", graphID, "Mail.Send.Shared", "delegated"); !g.Broad {
		t.Errorf("the longer prefix applies: %+v", g)
	}
	if g := c.SaaSLookup("microsoft", graphID, "Mail.Read", "delegated"); !g.Known || !g.Broad {
		t.Errorf("the shorter prefix applies: %+v", g)
	}
}

func TestSaaSLookupOtherVendors(t *testing.T) {
	c := mustBuiltin(t)
	rd, ing, out, wr := model.ReadPrivateData, model.IngestUntrusted, model.CommunicateOut, model.WriteData
	cases := []struct {
		name                          string
		vendor, resource, scope, kind string
		known, broad                  bool
		classes                       []model.Class
		abilities                     []string
	}{
		{"copilot sends mail", "microsoft", "shared_office365", "SendEmailV2", "application", true, true, []model.Class{out}, []string{"send-mail"}},
		{"copilot replies", "microsoft", "shared_office365", "ReplyToV3", "delegated", true, true, []model.Class{out}, []string{"send-mail"}},
		{"copilot forwards", "microsoft", "shared_office365", "ForwardEmail_V2", "application", true, true, []model.Class{out}, []string{"send-mail"}},
		{"copilot reads mail", "microsoft", "shared_office365", "GetEmailsV3", "delegated", true, false, []model.Class{rd, ing}, []string{"read-mail"}},
		{"copilot reads files", "microsoft", "shared_sharepointonline", "GetFileContent", "application", true, false, []model.Class{rd}, []string{"read-files"}},
		{"copilot writes files", "microsoft", "shared_sharepointonline", "DeleteFile", "application", true, false, []model.Class{wr}, []string{"write-files"}},
		{"copilot connector IDs compare without case", "microsoft", "SHARED_Office365", "sendemailv2", "application", true, true, []model.Class{out}, []string{"send-mail"}},
		{"copilot unknown operation", "microsoft", "shared_office365", "Brand.New.Operation", "application", false, false, nil, nil},
		{"a connector the catalogue lacks", "microsoft", "shared_other", "SendEmailV2", "application", false, false, nil, nil},
		{"copilot web search", "microsoft", "copilot-studio", "web-search", "application", true, false, []model.Class{ing}, nil},
		{"slack posts", "slack", "", "chat:write", "application", true, false, []model.Class{out}, []string{"post-chat"}},
		{"slack webhook", "slack", "", "incoming-webhook", "application", true, false, []model.Class{out}, []string{"post-chat"}},
		{"slack history", "slack", "", "channels:history", "delegated", true, false, []model.Class{rd, ing}, []string{"read-chat"}},
		{"slack search prefix", "slack", "", "search:read.public", "delegated", true, false, []model.Class{rd, ing}, []string{"read-chat"}},
		{"slack search files beats the prefix", "slack", "", "search:read.files", "delegated", true, false, []model.Class{rd}, []string{"read-files"}},
		{"slack files write", "slack", "", "files:write", "delegated", true, false, []model.Class{wr}, []string{"write-files"}},
		{"slack admin", "slack", "", "admin", "application", true, true, []model.Class{model.ManageIdentity, wr}, []string{"admin"}},
		{"slack admin prefix", "slack", "", "admin.users:write", "delegated", true, true, []model.Class{model.ManageIdentity, wr}, []string{"admin"}},
		{"slack administer-like name is not admin", "slack", "", "administrator.read", "delegated", false, false, nil, nil},
		{"github contents write is not broad", "github", "", "contents:write", "application", true, false, []model.Class{rd, wr}, []string{"read-files", "write-files", "write-repo"}},
		{"github contents read", "github", "", "contents:read", "application", true, false, []model.Class{rd}, []string{"read-files"}},
		{"github workflows", "github", "", "workflows:write", "application", true, true, []model.Class{wr, model.ExecuteCode, model.Persist}, []string{"write-repo"}},
		{"github administration", "github", "", "administration:write", "application", true, true, []model.Class{model.ManageIdentity, wr}, []string{"admin"}},
		{"github org secrets", "github", "", "organization_secrets:write", "application", true, true, []model.Class{model.ManageIdentity, wr}, []string{"admin"}},
		{"github issues read", "github", "", "issues:read", "application", true, false, []model.Class{rd, ing}, []string{"read-issues"}},
		{"github pull requests write", "github", "", "pull_requests:write", "application", true, false, []model.Class{rd, ing, out, wr}, []string{"read-issues", "write-issues"}},
		{"github metadata is unknown", "github", "", "metadata:read", "application", false, false, nil, nil},
		{"okta manage", "okta", "", "okta.users.manage", "application", true, true, []model.Class{model.ManageIdentity, wr}, []string{"admin"}},
		{"okta read", "okta", "", "okta.apps.read", "delegated", true, false, []model.Class{rd}, nil},
		{"okta unknown scope", "okta", "", "okta.somethingNew.manage", "delegated", false, false, nil, nil},
		{"a Slack name is not Okta's", "okta", "", "admin", "delegated", false, false, nil, nil},
		{"an Okta name is not GitHub's", "github", "", "okta.users.manage", "application", false, false, nil, nil},
	}
	for _, tc := range cases {
		g := c.SaaSLookup(tc.vendor, tc.resource, tc.scope, tc.kind)
		if g.Known != tc.known || g.Broad != tc.broad {
			t.Errorf("%s: known %v broad %v, want %v %v", tc.name, g.Known, g.Broad, tc.known, tc.broad)
			continue
		}
		if !tc.known {
			continue
		}
		got := slices.Clone(g.Classes)
		want := slices.Clone(tc.classes)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: classes %v, want %v", tc.name, got, want)
		}
		if !slices.Equal(g.Abilities, tc.abilities) && !(len(g.Abilities) == 0 && len(tc.abilities) == 0) {
			t.Errorf("%s: abilities %v, want %v", tc.name, g.Abilities, tc.abilities)
		}
	}
}

func TestEveryVendorHasScopesAndAgentNames(t *testing.T) {
	c := mustBuiltin(t)
	for _, v := range []string{"microsoft", "google", "slack", "github", "okta"} {
		n := 0
		for _, e := range c.SaaSScopes {
			if e.Vendor == v {
				n++
				if !strings.HasPrefix(e.Source, "https://") {
					t.Errorf("%s %s has no vendor page", v, e.Name)
				}
			}
		}
		if n == 0 {
			t.Errorf("no scope of %s", v)
		}
	}
	for _, tool := range []string{"entra", "copilot-studio", "google-workspace", "slack", "github-app", "okta"} {
		if _, ok := c.SaaSAgentWord(tool, "Claude helper"); !ok {
			t.Errorf("%s has no agent names", tool)
		}
	}
	for _, e := range c.SaaSScopes {
		if e.Vendor == "slack" && e.Resource != "" || e.Vendor == "github" && e.Resource != "" || e.Vendor == "okta" && e.Resource != "" || e.Vendor == "google" && e.Resource != "" {
			t.Errorf("%s %s: only Microsoft entries have a resource", e.Vendor, e.Name)
		}
	}
}
