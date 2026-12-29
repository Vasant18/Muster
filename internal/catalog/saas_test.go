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
