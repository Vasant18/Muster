package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/saas"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const (
	saasAcct   = "8d1f2c3a-0000-4000-8000-000000000000"
	graphAppID = "00000003-0000-0000-c000-000000000000"
	objGraph   = "11111111-1111-4111-8111-111111111111"
	objCopilot = "33333333-3333-4333-8333-333333333333"
	objSync    = "44444444-3333-4333-8333-333333333333"
)

// saasTenant is a tenant that lists one Entra account.
func saasTenant(t *testing.T) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	b := read(t, p)
	write(t, p, "saas_accounts = [\"microsoft:"+saasAcct+"\"]\n"+string(b))
	return ta
}

func spJSON(name string, extra string) string {
	return `[{"id":"` + objGraph + `","appId":"` + graphAppID + `","displayName":"Microsoft Graph","accountEnabled":true},` +
		`{"id":"` + objCopilot + `","appId":"aaaaaaaa-0000-4000-8000-0000000000c1","displayName":` + jsonStr(name) + `,"accountEnabled":true` + extra + `}]`
}

func jsonStr(s string) string {
	var b bytes.Buffer
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r > 0x7e:
			b.WriteString(`\u` + strings.ToUpper(strings.Repeat("0", 4-len(hex16(r)))+hex16(r)))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func hex16(r rune) string {
	const d = "0123456789abcdef"
	if r > 0xffff {
		return "fffd"
	}
	return string([]byte{d[r>>12&15], d[r>>8&15], d[r>>4&15], d[r&15]})
}

const grantsCSV = "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\n" +
	"g1," + objCopilot + ",AllPrincipals,," + objGraph + ",Mail.ReadWrite Files.ReadWrite.All\n"

func (ta *testApp) export(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(ta.dir, "exports", name)
	write(t, p, body)
	return p
}

func (ta *testApp) importMS(t *testing.T, extra []string, files ...string) int {
	t.Helper()
	args := append([]string{"import-saas", "microsoft", "--account", saasAcct}, extra...)
	return ta.do(append(args, files...)...)
}

func (ta *testApp) storedSaaSFiles(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(ta.tenantPath("saas/*"))
	return m
}

func gunzipFile(t *testing.T, p string) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(read(t, p)))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSaasImportGoesIntoTheCensus(t *testing.T) {
	ta := saasTenant(t)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(7))
	sp := ta.export(t, "sp.json", spJSON("Contoso Copilot", `,"passwordCredentials":[{"secretText":"`+secret+`"}],"notes":"`+secret+`"`))
	gr := ta.export(t, "grants.csv", grantsCSV)
	if c := ta.importMS(t, nil, "entra-service-principals="+sp, "entra-grants="+gr); c != exitOK {
		t.Fatalf("import-saas: exit %d: %s", c, ta.err.String())
	}
	stored := ta.storedSaaSFiles(t)
	if len(stored) != 1 {
		t.Fatalf("stored files: %v", stored)
	}
	if fi, _ := os.Stat(stored[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("stored import mode %v", fi.Mode().Perm())
	}
	if !strings.Contains(ta.out.String(), "stored") || strings.Contains(ta.out.String()+ta.err.String(), secret) {
		t.Errorf("output: %s%s", ta.out.String(), ta.err.String())
	}
	if body := gunzipFile(t, stored[0]); strings.Contains(body, "secretText") || strings.Contains(body, secret) {
		t.Errorf("a field the importer does not read was kept:\n%s", body)
	}

	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "0 host(s), 1 SaaS account(s)") {
		t.Errorf("census: %s", ta.out.String())
	}
	files := reportFiles(t, ta)
	for _, want := range []string{`"saas-agent"`, `"MS-080"`, `"MS-081"`, `"MS-082"`, "Contoso Copilot"} {
		if !strings.Contains(files["census.json"], want) {
			t.Errorf("census.json has no %s", want)
		}
	}
	for name, body := range files {
		for _, probe := range pl.probes() {
			if strings.Contains(body, probe) {
				t.Errorf("%s holds a planted secret", name)
			}
		}
	}
	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/census.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate([]byte(files["census.json"])); err != nil {
		t.Errorf("census.json: %v", err)
	}
}

func TestSaasWrongAccountRefused(t *testing.T) {
	ta := saasTenant(t)
	sp := ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))
	c := ta.do("import-saas", "microsoft", "--account", "99999999-0000-4000-8000-000000000000", "entra-service-principals="+sp)
	if c != exitRefused || !strings.Contains(ta.err.String(), "saas_accounts") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedSaaSFiles(t)) != 0 {
		t.Error("something was stored")
	}
	if c := ta.do("import-saas", "google", "--account", saasAcct, "google-tokens="+sp); c != exitRefused {
		t.Errorf("the account of another vendor: exit %d", c)
	}
}

func TestSaasMalformedAndHostileFilesRefused(t *testing.T) {
	ta := saasTenant(t)
	big := bytes.Repeat([]byte("a,"), saas.MaxFileBytes/2+4)
	cases := map[string]string{
		"html":      "<!DOCTYPE html><html><body>Sign in</body></html>",
		"truncated": `[{"id":"` + objCopilot + `","displayName":"Co`,
		"error":     `{"error":{"code":"Forbidden","message":"no"}}`,
		"zip":       "PK\x03\x04\x14\x00\x00\x00",
		"utf16":     "\xff\xfei\x00d\x00",
		"huge":      string(big),
	}
	for name, body := range cases {
		p := ta.export(t, name+".json", body)
		ta.err.Reset()
		if c := ta.importMS(t, nil, "entra-service-principals="+p); c != exitRefused {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
		if !strings.Contains(ta.err.String(), "refused") {
			t.Errorf("%s: no reason: %s", name, ta.err.String())
		}
	}
	if len(ta.storedSaaSFiles(t)) != 0 {
		t.Error("a refused file left an import behind")
	}
	if c := ta.importMS(t, nil, "entra-service-principals="+filepath.Join(ta.dir, "exports")); c != exitRefused {
		t.Errorf("a folder: exit %d", c)
	}
	if c := ta.importMS(t, nil, "entra-service-principals="+filepath.Join(ta.dir, "none.json")); c == exitOK {
		t.Error("a missing file was accepted")
	}
	if c := ta.importMS(t, nil, "no-such-kind=x"); c != exitUsage {
		t.Errorf("a made-up kind: exit %d", c)
	}
	if c := ta.importMS(t, nil, "google-tokens=x"); c != exitUsage {
		t.Errorf("a kind of another vendor: exit %d", c)
	}
}

func TestSaasLimitsRefused(t *testing.T) {
	ta := saasTenant(t)
	var specs []string
	for i := 0; i <= saas.MaxFiles; i++ {
		specs = append(specs, "entra-grants="+ta.export(t, "g"+string(rune('a'+i%26))+string(rune('a'+i/26))+".csv", grantsCSV+"x"+string(rune('a'+i))+"\n"))
	}
	if c := ta.importMS(t, nil, specs...); c != exitRefused || !strings.Contains(ta.err.String(), "32") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
}

func TestSaasPartialRefusedUnlessAsked(t *testing.T) {
	ta := saasTenant(t)
	page := `{"@odata.nextLink":"https://example.test/page2","value":` + spJSON("Contoso Copilot", "") + `}`
	p := ta.export(t, "sp.json", page)
	if c := ta.importMS(t, nil, "entra-service-principals="+p); c != exitRefused || !strings.Contains(ta.err.String(), "partial") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedSaaSFiles(t)) != 0 {
		t.Fatal("a refused partial set was stored")
	}
	if c := ta.importMS(t, []string{"--partial"}, "entra-service-principals="+p); c != exitOK || !strings.Contains(ta.out.String(), "partial") {
		t.Fatalf("exit %d: %s%s", c, ta.out.String(), ta.err.String())
	}
}

func TestSaasPartialNeverProvesAbsence(t *testing.T) {
	ta := saasTenant(t)
	full := `[{"id":"` + objGraph + `","appId":"` + graphAppID + `","displayName":"Microsoft Graph","accountEnabled":true},` +
		`{"id":"` + objCopilot + `","appId":"aaaaaaaa-0000-4000-8000-0000000000c1","displayName":"Contoso Copilot","accountEnabled":true},` +
		`{"id":"` + objSync + `","appId":"aaaaaaaa-0000-4000-8000-0000000000c2","displayName":"Claude Sync","accountEnabled":true}]`
	grants := "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\n" +
		"g1," + objCopilot + ",AllPrincipals,," + objGraph + ",Mail.ReadWrite\n" +
		"g2," + objSync + ",AllPrincipals,," + objGraph + ",Files.ReadWrite.All\n"
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-01"},
		"entra-service-principals="+ta.export(t, "sp1.json", full), "entra-grants="+ta.export(t, "g1.csv", grants)); c != exitOK {
		t.Fatalf("complete import: exit %d: %s", c, ta.err.String())
	}
	later := `{"@odata.nextLink":"https://example.test/p2","value":[{"id":"` + objGraph + `","appId":"` + graphAppID + `","displayName":"Microsoft Graph","accountEnabled":true},` +
		`{"id":"` + objCopilot + `","appId":"aaaaaaaa-0000-4000-8000-0000000000c1","displayName":"Contoso Copilot","accountEnabled":true}]}`
	ta.err.Reset()
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-05", "--partial"},
		"entra-service-principals="+ta.export(t, "sp2.json", later), "entra-grants="+ta.export(t, "g2.csv", "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\n")); c != exitOK {
		t.Fatalf("partial import: exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	ta.err.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	js := files["census.json"]
	for _, want := range []string{"Claude Sync", "Contoso Copilot", "saas-import-partial", "carried from the last complete import"} {
		if !strings.Contains(js, want) {
			t.Errorf("census.json has no %q", want)
		}
	}
}

func TestSaasOlderImportRefused(t *testing.T) {
	ta := saasTenant(t)
	sp := ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-05"}, "entra-service-principals="+sp); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	ta.err.Reset()
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-02"}, "entra-service-principals="+sp); c != exitRefused || !strings.Contains(ta.err.String(), "older") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedSaaSFiles(t)) != 1 {
		t.Error("the older import was stored")
	}
	if c := ta.importMS(t, []string{"--exported-at", "2999-01-01"}, "entra-service-principals="+sp); c != exitRefused {
		t.Errorf("an export from the future: exit %d", c)
	}
}

func TestSaasHostileStringsEscaped(t *testing.T) {
	ta := saasTenant(t)
	name := "=HYPERLINK(\"http://x\") Copilot \x1b[31mred\x1b]0;title\x07 \u202egnp.exe \u2800 \u0085 x\r\n"
	sp := ta.export(t, "sp.json", spJSON(name, ""))
	gr := ta.export(t, "grants.csv", grantsCSV)
	if c := ta.importMS(t, nil, "entra-service-principals="+sp, "entra-grants="+gr); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	all := map[string]string{"stdout": ta.out.String(), "stderr": ta.err.String(), "report.md": files["report.md"],
		"report.html": files["report.html"], "audit.csv": files["audit.csv"]}
	for n, body := range all {
		for _, bad := range []string{"\x1b", "\x07", "\u202e", "\u2800", "\u0085", "\r"} {
			if strings.Contains(body, bad) && !(n == "audit.csv" && bad == "\r") {
				t.Errorf("%s holds %q raw", n, bad)
			}
		}
	}
	for _, line := range strings.Split(files["audit.csv"], "\n") {
		for _, cell := range strings.Split(line, ",") {
			if strings.HasPrefix(strings.Trim(cell, `"`), "=") {
				t.Errorf("audit.csv has a formula cell: %s", cell)
			}
		}
	}
	if !strings.Contains(files["census.json"], "Copilot") {
		t.Error("the agent is missing from census.json")
	}
}

func TestSaasUsage(t *testing.T) {
	ta := saasTenant(t)
	for _, args := range [][]string{
		{"import-saas"}, {"import-saas", "microsoft"}, {"import-saas", "microsoft", "--account", saasAcct},
		{"import-saas", "nosuch", "--account", "x", "entra-grants=a"},
		{"import-saas", "microsoft", "--account", saasAcct, "--column", "bad", "entra-grants=a"},
		{"import-saas", "microsoft", "--account", saasAcct, "--exported-at", "yesterday", "entra-grants=a"},
		{"import-saas", "microsoft", "--account", saasAcct, "--exported-at", "0001-01-01", "entra-grants=a"},
		{"import-saas", "slack", "--account", "T1", "slack-users=a"},
	} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestSaasRulesNotEvaluatedAreReported(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	write(t, p, "saas_accounts = [\"google:acme.example\"]\n"+string(read(t, p)))
	apps := ta.export(t, "apps.csv", "ID,App name,API scopes,Access\nc2,Notes Copilot,https://mail.google.com/,Trusted\n")
	if c := ta.do("import-saas", "google", "--account", "acme.example", "google-apps-configured="+apps); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	for name, want := range map[string]string{"report.md": "MS-082 was not evaluated", "census.json": "MS-082 was not evaluated"} {
		if !strings.Contains(strings.ReplaceAll(files[name], `\`, ""), want) {
			t.Errorf("%s does not say that MS-082 was not evaluated:\n%s", name, files[name])
		}
	}
	if !strings.Contains(files["report.md"], "SaaS imports") || !strings.Contains(files["audit.csv"], "saas:google:acme.example") {
		t.Errorf("the report does not show the account:\n%s\n%s", files["report.md"], files["audit.csv"])
	}
}

func TestSaasTenantIsolation(t *testing.T) {
	ta := saasTenant(t)
	if c := ta.importMS(t, nil, "entra-service-principals="+ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
		t.Fatalf("init: %s", ta.err.String())
	}
	// The same account is not listed for globex, and its import is not read from acme's folder.
	if c := ta.do("import-saas", "microsoft", "--tenant", "globex", "--account", saasAcct,
		"entra-service-principals="+ta.export(t, "sp2.json", spJSON("Other Copilot", ""))); c != exitRefused {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census", "--tenant", "globex"); c == exitOK {
		t.Errorf("a census without any input succeeded: %s", ta.out.String())
	}
	if _, err := os.Stat(ta.env["MUSTER_HOME"] + "/tenants/globex/saas"); err == nil {
		if m, _ := filepath.Glob(ta.env["MUSTER_HOME"] + "/tenants/globex/saas/*"); len(m) != 0 {
			t.Errorf("acme's import is in globex: %v", m)
		}
	}
	// An import copied into another tenant's folder is refused, not read.
	src := ta.storedSaaSFiles(t)[0]
	dst := ta.env["MUSTER_HOME"] + "/tenants/globex/saas"
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	b := read(t, src)
	if err := os.WriteFile(filepath.Join(dst, filepath.Base(src)), b, 0o400); err != nil {
		t.Fatal(err)
	}
	p := ta.env["MUSTER_HOME"] + "/tenants/globex/tenant.toml"
	write(t, p, "saas_accounts = [\"microsoft:"+saasAcct+"\"]\n"+string(read(t, p)))
	ta.err.Reset()
	if c := ta.do("census", "--tenant", "globex"); c == exitOK || !strings.Contains(ta.err.String(), "another tenant") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestSaasStoredImportUnderAnotherNameRefused(t *testing.T) {
	ta := saasTenant(t)
	if c := ta.importMS(t, nil, "entra-service-principals="+ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	src := ta.storedSaaSFiles(t)[0]
	renamed := filepath.Join(filepath.Dir(src), "20270101T000000Z-microsoft-000000000000.json.gz")
	if err := os.Rename(src, renamed); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "name does not match") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestSaasCensusLeavesOutAnImportOlderThanWhatItRead(t *testing.T) {
	ta := saasTenant(t)
	sp := ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-01"}, "entra-service-principals="+sp); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	if c := ta.importMS(t, []string{"--exported-at", "2027-01-05"}, "entra-service-principals="+sp, "entra-grants="+ta.export(t, "g.csv", grantsCSV)); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := ta.storedSaaSFiles(t)
	var newest string
	for _, f := range files {
		if strings.HasPrefix(gunzipFile(t, f), `{"schema":"muster.saas-import/1.0","tenant":"acme","vendor":"microsoft","account":"`+saasAcct+`","exported_at":"2027-01-05`) {
			newest = f
		}
	}
	if newest == "" {
		t.Fatal("the newer import is not stored")
	}
	if err := os.Remove(newest); err != nil {
		t.Fatal(err)
	}
	ta.later(time.Hour)
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "newer import") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestSaasCensusLeavesOutAnAccountThatIsNoLongerListed(t *testing.T) {
	ta := saasTenant(t)
	if c := ta.importMS(t, nil, "entra-service-principals="+ta.export(t, "sp.json", spJSON("Contoso Copilot", ""))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	p := ta.tenantPath("tenant.toml")
	write(t, p, strings.Replace(string(read(t, p)), `saas_accounts = ["microsoft:`+saasAcct+`"]`, "", 1))
	ta.err.Reset()
	ta.out.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "no longer in saas_accounts") || strings.Contains(ta.out.String(), "SaaS account") {
		t.Errorf("exit %d: %s%s", c, ta.out.String(), ta.err.String())
	}
}
