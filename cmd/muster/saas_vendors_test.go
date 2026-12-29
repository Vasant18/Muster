package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const (
	slackAcct = "T012AB3C4"
	ghAcct    = "acme"
	oktaAcct  = "acme.okta.example"
)

const hostileName = "=HYPERLINK(\"http://x\") Copilot \x1b[31mred\x1b]0;title\x07 \u202egnp.exe \u2800 \u0085 x\r\n"

// cmdVendor is one vendor's smallest working export, written to disk the way a
// person would save it.
type cmdVendor struct {
	name, vendor, account string
	// files maps a kind to a file body; the name goes into the one app and the
	// secret into every member the importer does not read.
	files func(name, secret string) map[string]string
	// partial maps a kind to a body that says more results exist; nil when the vendor cannot say.
	partial map[string]string
	other   string // an account of another vendor
}

func csvq(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }

func cmdVendors() []cmdVendor {
	return []cmdVendor{
		{name: "microsoft", vendor: "microsoft", account: saasAcct, other: "acme.example",
			files: func(name, secret string) map[string]string {
				return map[string]string{
					"entra-service-principals": spJSON(name, `,"passwordCredentials":[{"secretText":"`+secret+`"}],"notes":"`+secret+`"`),
					"entra-grants":             grantsCSV,
				}
			},
			partial: map[string]string{"entra-service-principals": `{"@odata.nextLink":"https://example.test/p2","value":` + spJSON("Notes Copilot", "") + `}`}},
		{name: "google", vendor: "google", account: "acme.example", other: saasAcct,
			files: func(name, secret string) map[string]string {
				return map[string]string{
					"google-apps-configured": "ID,App name,API scopes,Access,Secret\nc2," + csvq(name) + ",https://mail.google.com/,Trusted," + secret + "\n",
					"google-tokens":          `[{"clientId":"c2","userKey":"113445566778899001122","scopes":["https://mail.google.com/"],"etag":"` + secret + `"}]`,
				}
			}},
		{name: "copilot", vendor: "microsoft", account: saasAcct, other: oktaAcct,
			files: func(name, secret string) map[string]string {
				return map[string]string{"copilot-studio-inventory": `{"totalRecords":1,"count":1,"resultTruncated":0,"skipToken":"","data":[{"name":"a1","type":"microsoft.copilotstudio/agents","tenantId":"` + saasAcct +
					`","properties":{"environmentId":"env-1","displayName":` + jsonStr(name) + `,"createdBy":"u1","sharedWithViewers":{"entireTenant":true},` +
					`"powerPlatformConnectors":[{"connectorId":"shared_office365","operations":[{"operationId":"SendEmailV2","usedAs":"Tool","isEnabled":true,"requiresEndUserConsent":false,"connectionProvider":"Maker"}]}],` +
					`"schemaName":"` + secret + `","notes":"` + secret + `"}}]}`}
			},
			partial: map[string]string{"copilot-studio-inventory": `{"totalRecords":2,"count":1,"resultTruncated":1,"skipToken":"abc","data":[{"name":"a1","type":"microsoft.copilotstudio/agents","tenantId":"` + saasAcct + `","properties":{"environmentId":"e","displayName":"X Copilot"}}]}`}},
		{name: "slack", vendor: "slack", account: slackAcct, other: ghAcct,
			files: func(name, secret string) map[string]string {
				return map[string]string{
					"slack-apps": "App ID,App name,Scopes,Installed on,Secret\nA1," + csvq(name) + ",\"chat:write channels:history\",2026-01-02," + secret + "\n",
					"slack-approved-apps": `{"ok":true,"approved_apps":[{"app":{"id":"A9","name":"Claude Helper","description":"` + secret + `"},"scopes":[{"name":"chat:write","token_type":"bot"}],` +
						`"date_updated":1700000000,"last_resolved_by":{"actor_id":"U77","actor_type":"user"}}]}`,
				}
			},
			partial: map[string]string{"slack-approved-apps": `{"ok":true,"approved_apps":[],"response_metadata":{"next_cursor":"dGVhbTpDMDYx"}}`}},
		{name: "github", vendor: "github", account: ghAcct, other: slackAcct,
			files: func(name, secret string) map[string]string {
				return map[string]string{
					"github-installations": `[{"total_count":1,"installations":[{"id":1,"app_id":100,"app_slug":` + jsonStr(name) + `,"account":{"login":"acme","id":5,"type":"Organization"},` +
						`"repository_selection":"all","permissions":{"contents":"write","workflows":"write"},"events":["push"],"contact_email":"` + secret + `","client_id":"` + secret + `"}]}]`,
					"github-audit": `[{"action":"integration_installation.create","actor":"alice","name":"x","token":"` + secret + `"}]`,
				}
			},
			partial: map[string]string{"github-installations": `[{"total_count":3,"installations":[{"id":1,"app_id":100,"app_slug":"a","account":{"login":"acme"},"repository_selection":"all","permissions":{"contents":"read"}}]}]`}},
		{name: "okta", vendor: "okta", account: oktaAcct, other: slackAcct,
			files: func(name, secret string) map[string]string {
				return map[string]string{
					"okta-apps": `[{"id":"0oa1","name":"oidc_client","label":` + jsonStr(name) + `,"status":"ACTIVE","signOnMode":"OPENID_CONNECT",` +
						`"credentials":{"oauthClient":{"client_id":"cid-1","client_secret":"` + secret + `"},"userName":"` + secret + `","password":{"value":"` + secret + `"},"signing":{"kid":"` + secret + `"}},` +
						`"settings":{"app":{"secret":"` + secret + `"},"oauthClient":{"application_type":"service","grant_types":["client_credentials"],"jwks":{"keys":[{"d":"` + secret + `"}]}}},` +
						`"profile":{"note":"` + secret + `"},"notes":{"admin":"` + secret + `","enduser":"` + secret + `"}}]`,
					"okta-grants": `[{"id":"g1","clientId":"cid-1","scopeId":"okta.users.manage","status":"ACTIVE","source":"ADMIN","createdBy":{"id":"u1","type":"User"}}]`,
					"okta-users":  `[{"id":"u1","status":"ACTIVE","profile":{"login":"alice@acme.example","email":"alice@acme.example"}}]`,
				}
			},
			partial: map[string]string{"okta-owners": `{"data":[],"_links":{"self":{"href":"https://` + oktaAcct + `/governance/api/v1/resource-owners"},"next":{"href":"https://` + oktaAcct + `/x?after=1"}}}`}},
	}
}

// listTenant lists one account of the vendor in the tenant's file.
func listTenant(t *testing.T, vendor, account string) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	write(t, p, "saas_accounts = [\""+vendor+":"+account+"\"]\n"+string(read(t, p)))
	return ta
}

// write saves each body next to the others and returns the kind=path arguments.
func (ta *testApp) saasSpecs(t *testing.T, tag string, files map[string]string) []string {
	t.Helper()
	var specs []string
	for kind, body := range files {
		ext := ".csv"
		if strings.HasPrefix(body, "[") || strings.HasPrefix(body, "{") {
			ext = ".json"
		}
		specs = append(specs, kind+"="+ta.export(t, tag+"-"+kind+ext, body))
	}
	return specs
}

func (cv cmdVendor) importArgs(extra []string, specs []string) []string {
	args := append([]string{"import-saas", cv.vendor, "--account", cv.account}, extra...)
	return append(args, specs...)
}

func TestSaasEveryVendorImportsIntoTheCensus(t *testing.T) {
	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/census.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.files("Notes Copilot", "x"))
		if c := ta.do(cv.importArgs(nil, specs)...); c != exitOK {
			t.Fatalf("%s: import-saas: exit %d: %s", cv.name, c, ta.err.String())
		}
		if len(ta.storedSaaSFiles(t)) != 1 {
			t.Fatalf("%s: stored files: %v", cv.name, ta.storedSaaSFiles(t))
		}
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("%s: census: exit %d: %s", cv.name, c, ta.err.String())
		}
		if !strings.Contains(ta.out.String(), "1 SaaS account(s)") {
			t.Errorf("%s: census: %s", cv.name, ta.out.String())
		}
		files := reportFiles(t, ta)
		for _, want := range []string{`"saas-agent"`, "Notes Copilot"} {
			if !strings.Contains(files["census.json"], want) {
				t.Errorf("%s: census.json has no %s", cv.name, want)
			}
		}
		if err := schema.Validate([]byte(files["census.json"])); err != nil {
			t.Errorf("%s: census.json: %v", cv.name, err)
		}
	}
}

func TestSaasWrongAccountRefusedEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.files("Notes Copilot", "x"))
		other := []string{"import-saas", cv.vendor, "--account", "unlisted-" + cv.account}
		if c := ta.do(append(other, specs...)...); c != exitRefused || !strings.Contains(ta.err.String(), "saas_accounts") {
			t.Errorf("%s: an unlisted account: exit %d: %s", cv.name, c, ta.err.String())
		}
		ta.err.Reset()
		if c := ta.do(append([]string{"import-saas", cv.vendor, "--account", cv.other}, specs...)...); c != exitRefused {
			t.Errorf("%s: the account of another vendor: exit %d", cv.name, c)
		}
		if len(ta.storedSaaSFiles(t)) != 0 {
			t.Errorf("%s: something was stored", cv.name)
		}
	}
}

func TestSaasPartialRefusedEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		if cv.partial == nil {
			continue
		}
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.partial)
		if c := ta.do(cv.importArgs(nil, specs)...); c != exitRefused || !strings.Contains(ta.err.String(), "partial") {
			t.Errorf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		if len(ta.storedSaaSFiles(t)) != 0 {
			t.Errorf("%s: a refused partial set was stored", cv.name)
		}
		ta.out.Reset()
		if c := ta.do(cv.importArgs([]string{"--partial"}, specs)...); c != exitOK || !strings.Contains(ta.out.String(), "partial") {
			t.Errorf("%s: --partial: exit %d: %s%s", cv.name, c, ta.out.String(), ta.err.String())
		}
	}
}

func TestSaasPartialNeverProvesAbsenceEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		if cv.partial == nil {
			continue
		}
		ta := listTenant(t, cv.vendor, cv.account)
		full := ta.saasSpecs(t, cv.name+"-full", cv.files("Notes Copilot", "x"))
		if c := ta.do(cv.importArgs([]string{"--exported-at", "2027-01-01"}, full)...); c != exitOK {
			t.Fatalf("%s: complete import: exit %d: %s", cv.name, c, ta.err.String())
		}
		ta.later(time.Hour)
		part := ta.saasSpecs(t, cv.name+"-part", cv.partial)
		if c := ta.do(cv.importArgs([]string{"--exported-at", "2027-01-05", "--partial"}, part)...); c != exitOK {
			t.Fatalf("%s: partial import: exit %d: %s", cv.name, c, ta.err.String())
		}
		ta.err.Reset()
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("%s: census: exit %d: %s", cv.name, c, ta.err.String())
		}
		js := reportFiles(t, ta)["census.json"]
		for _, want := range []string{"Notes Copilot", "saas-import-partial", "carried from the last complete import"} {
			if !strings.Contains(js, want) {
				t.Errorf("%s: census.json has no %q", cv.name, want)
			}
		}
	}
}

func TestSaasOlderImportRefusedEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.files("Notes Copilot", "x"))
		if c := ta.do(cv.importArgs([]string{"--exported-at", "2027-01-05"}, specs)...); c != exitOK {
			t.Fatalf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		ta.later(time.Hour)
		ta.err.Reset()
		if c := ta.do(cv.importArgs([]string{"--exported-at", "2027-01-02"}, specs)...); c != exitRefused || !strings.Contains(ta.err.String(), "older") {
			t.Errorf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		if len(ta.storedSaaSFiles(t)) != 1 {
			t.Errorf("%s: the older import was stored", cv.name)
		}
	}
}

func TestSaasHostileStringsEscapedEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.files(hostileName, "x"))
		if c := ta.do(cv.importArgs(nil, specs)...); c != exitOK {
			t.Fatalf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		ta.out.Reset()
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("%s: census: %d %s", cv.name, c, ta.err.String())
		}
		files := reportFiles(t, ta)
		all := map[string]string{"stdout": ta.out.String(), "stderr": ta.err.String(), "report.md": files["report.md"],
			"report.html": files["report.html"], "audit.csv": files["audit.csv"]}
		for n, body := range all {
			for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u2800", "\u0085", "\r"} {
				if strings.Contains(body, bad) && !(n == "audit.csv" && bad == "\r") {
					t.Errorf("%s: %s holds %q raw", cv.name, n, bad)
				}
			}
		}
		for _, line := range strings.Split(files["audit.csv"], "\n") {
			for _, cell := range strings.Split(line, ",") {
				if strings.HasPrefix(strings.Trim(cell, `"`), "=") {
					t.Errorf("%s: audit.csv has a formula cell: %s", cv.name, cell)
				}
			}
		}
		if !strings.Contains(files["census.json"], "Copilot") {
			t.Errorf("%s: the app is missing from census.json", cv.name)
		}
	}
}

// secretsUnder returns every place under the home or in the output that holds a probe.
func secretsUnder(t *testing.T, ta *testApp, probes []string) []string {
	t.Helper()
	var hits []string
	check := func(where, body string) {
		for _, p := range probes {
			if strings.Contains(body, p) {
				hits = append(hits, where)
				return
			}
		}
	}
	check("stdout", ta.out.String())
	check("stderr", ta.err.String())
	err := filepath.WalkDir(ta.env["MUSTER_HOME"], func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		body := string(b)
		if strings.HasSuffix(p, ".gz") {
			body = gunzipFile(t, p)
		}
		check(p, body)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func TestSaasSecretNeverStoredEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		var pl planted
		secret := pl.add(tokens.Shapes["github-classic"].Good(11))
		specs := ta.saasSpecs(t, cv.name, cv.files("Notes Copilot", secret))
		if c := ta.do(cv.importArgs(nil, specs)...); c != exitOK {
			t.Fatalf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		if c := ta.do("census"); c != exitOK {
			t.Fatalf("%s: census: exit %d: %s", cv.name, c, ta.err.String())
		}
		for name, body := range reportFiles(t, ta) {
			for _, probe := range pl.probes() {
				if strings.Contains(body, probe) {
					t.Errorf("%s: %s holds a planted secret", cv.name, name)
				}
			}
		}
		if hits := secretsUnder(t, ta, pl.probes()); len(hits) != 0 {
			t.Errorf("%s: a secret was kept: %v", cv.name, hits)
		}
	}
}

func TestOktaClientSecretNeverStored(t *testing.T) {
	cv := cmdVendors()[5]
	if cv.name != "okta" {
		t.Fatal("the Okta case moved")
	}
	ta := listTenant(t, cv.vendor, cv.account)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(12))
	files := cv.files("Triage Agent", secret)
	// A secret can also be the name of a member, and sit in the grants and users files.
	files["okta-apps"] = strings.Replace(files["okta-apps"], `"profile":{`, `"profile":{"`+secret+`":"v",`, 1)
	files["okta-grants"] = strings.Replace(files["okta-grants"], `"source":"ADMIN"`, `"source":"ADMIN","client_secret":"`+secret+`","`+secret+`":1`, 1)
	files["okta-users"] = strings.Replace(files["okta-users"], `"profile":{`, `"credentials":{"password":{"value":"`+secret+`"}},"profile":{"secondEmail":"`+secret+`",`, 1)
	specs := ta.saasSpecs(t, "okta", files)
	if c := ta.do(cv.importArgs(nil, specs)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	reportFiles(t, ta)
	if hits := secretsUnder(t, ta, pl.probes()); len(hits) != 0 {
		t.Errorf("an Okta secret was kept: %v", hits)
	}
}

func TestSaasTenantIsolationEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		specs := ta.saasSpecs(t, cv.name, cv.files("Notes Copilot", "x"))
		if c := ta.do(cv.importArgs(nil, specs)...); c != exitOK {
			t.Fatalf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
		if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
			t.Fatalf("%s: init: %s", cv.name, ta.err.String())
		}
		if c := ta.do(append([]string{"import-saas", cv.vendor, "--tenant", "globex", "--account", cv.account}, specs...)...); c != exitRefused {
			t.Fatalf("%s: another tenant's account: exit %d: %s", cv.name, c, ta.err.String())
		}
		src := ta.storedSaaSFiles(t)[0]
		dst := ta.env["MUSTER_HOME"] + "/tenants/globex/saas"
		if err := os.MkdirAll(dst, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, filepath.Base(src)), read(t, src), 0o400); err != nil {
			t.Fatal(err)
		}
		p := ta.env["MUSTER_HOME"] + "/tenants/globex/tenant.toml"
		write(t, p, "saas_accounts = [\""+cv.vendor+":"+cv.account+"\"]\n"+string(read(t, p)))
		ta.err.Reset()
		if c := ta.do("census", "--tenant", "globex"); c == exitOK || !strings.Contains(ta.err.String(), "another tenant") {
			t.Errorf("%s: exit %d: %s", cv.name, c, ta.err.String())
		}
	}
}

func TestSaasUsageEveryVendor(t *testing.T) {
	for _, cv := range cmdVendors() {
		ta := listTenant(t, cv.vendor, cv.account)
		if c := ta.do("import-saas", cv.vendor, "--account", cv.account, "no-such-kind=x"); c != exitUsage {
			t.Errorf("%s: a made-up kind: exit %d", cv.name, c)
		}
		if c := ta.do("import-saas", cv.vendor, "--account", cv.account); c != exitUsage {
			t.Errorf("%s: no file: exit %d", cv.name, c)
		}
	}
	ta := listTenant(t, "slack", slackAcct)
	if c := ta.do("import-saas", "slack", "--account", slackAcct, "github-audit=x"); c != exitUsage {
		t.Errorf("a kind of another vendor: exit %d", c)
	}
}
