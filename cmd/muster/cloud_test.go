package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const cloudAcct = "123456789012"

var awsExportKinds = []cloud.Kind{cloud.AWSAgents, cloud.AWSAgentAliases, cloud.AWSActionGroups, cloud.AWSAgentKBs, cloud.AWSAgentCollabs,
	cloud.AWSRuntimes, cloud.AWSGateways, cloud.AWSGatewayTargets, cloud.AWSLambdaFunctions, cloud.AWSRoles, cloud.AWSTags, cloud.AWSEvents}

// cloudTenant is a tenant that lists one AWS account.
func cloudTenant(t *testing.T) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	write(t, p, "cloud_accounts = [\"aws:"+cloudAcct+"\"]\n"+string(read(t, p)))
	return ta
}

// awsSpecs writes the AWS fixtures, with change applied to one kind's text,
// and returns the KIND=FILE arguments.
func (ta *testApp) awsSpecs(t *testing.T, secret string, change map[cloud.Kind][2]string) []string {
	t.Helper()
	var specs []string
	for _, k := range awsExportKinds {
		b, err := os.ReadFile(filepath.Join("..", "..", "internal", "cloud", "testdata", "aws", string(k)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(b), "@SECRET@", secret)
		if c, ok := change[k]; ok {
			if !strings.Contains(text, c[0]) {
				t.Fatalf("%s has no %q", k, c[0])
			}
			text = strings.Replace(text, c[0], c[1], 1)
		}
		specs = append(specs, string(k)+"="+ta.export(t, string(k)+".json", text))
	}
	return specs
}

func (ta *testApp) importAWS(t *testing.T, extra []string, specs ...string) int {
	t.Helper()
	args := append([]string{"import-cloud", "aws", "--account", cloudAcct}, extra...)
	return ta.do(append(args, specs...)...)
}

func (ta *testApp) storedCloudFiles(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(ta.tenantPath("cloud/*"))
	return m
}

func TestCloudImportGoesIntoTheCensus(t *testing.T) {
	ta := cloudTenant(t)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(11))
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, secret, nil)...); c != exitOK {
		t.Fatalf("import-cloud: exit %d: %s", c, ta.err.String())
	}
	stored := ta.storedCloudFiles(t)
	if len(stored) != 1 {
		t.Fatalf("stored files: %v", stored)
	}
	if fi, _ := os.Stat(stored[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("stored import mode %v", fi.Mode().Perm())
	}
	if !strings.Contains(ta.out.String(), "stored") || strings.Contains(ta.out.String()+ta.err.String(), secret) {
		t.Errorf("output: %s%s", ta.out.String(), ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "0 host(s), 1 cloud account(s)") {
		t.Errorf("census: %s", ta.out.String())
	}
	files := reportFiles(t, ta)
	for _, want := range []string{`"cloud-agent"`, `"MS-083"`, "support-bot", `"cloud_accounts"`} {
		if !strings.Contains(files["census.json"], want) {
			t.Errorf("census.json has no %s", want)
		}
	}
	if !regexp.MustCompile("cloud account\\s+`\\s*aws:" + cloudAcct).MatchString(files["report.md"]) {
		t.Error("report.md does not say where the agents run")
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

func TestAWSFunctionEnvValuesNeverStored(t *testing.T) {
	ta := cloudTenant(t)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(12))
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, secret, map[cloud.Kind][2]string{cloud.AWSLambdaFunctions: {`"TABLE":"orders"`, `"TABLE":"plain-value-4242"`}})...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	body := gunzipFile(t, ta.storedCloudFiles(t)[0])
	for _, bad := range append(pl.probes(), "plain-value-4242") {
		if strings.Contains(body, bad) {
			t.Errorf("the stored import holds an environment value: %q", bad)
		}
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	reportFiles(t, ta)
	for name, text := range underHome(t, ta) {
		for _, bad := range append(pl.probes(), "plain-value-4242") {
			if strings.Contains(text, bad) {
				t.Errorf("%s holds an environment value", name)
			}
		}
	}
	if !strings.Contains(body, "DB_PASSWORD") {
		t.Error("the name of the variable is not kept")
	}
}

func TestCloudAccountNotListedRefused(t *testing.T) {
	ta := cloudTenant(t)
	missing := filepath.Join(ta.dir, "exports", "does-not-exist.json")
	c := ta.do("import-cloud", "aws", "--account", "999999999999", "aws-agents="+missing)
	if c != exitRefused || !strings.Contains(ta.err.String(), "cloud_accounts") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedCloudFiles(t)) != 0 {
		t.Error("something was stored")
	}
	// The same account under another provider is another account.
	ta.err.Reset()
	if c := ta.do("import-cloud", "gcp", "--account", cloudAcct, "gcp-agents="+missing); c != exitRefused || !strings.Contains(ta.err.String(), "cloud_accounts") {
		t.Errorf("the account of another provider: exit %d: %s", c, ta.err.String())
	}
}

func TestCloudSetOfAnotherAccountRefused(t *testing.T) {
	ta := cloudTenant(t)
	specs := ta.awsSpecs(t, "x", map[cloud.Kind][2]string{cloud.AWSAgents: {"arn:aws:bedrock:us-east-1:123456789012:agent/AGENT00001", "arn:aws:bedrock:us-east-1:555555555555:agent/AGENT00001"}})
	if c := ta.importAWS(t, nil, specs...); c != exitRefused {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedCloudFiles(t)) != 0 {
		t.Error("a refused set was stored")
	}
}

func TestCloudOlderImportRefused(t *testing.T) {
	ta := cloudTenant(t)
	specs := ta.awsSpecs(t, "x", nil)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-05"}, specs...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	ta.err.Reset()
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-02"}, specs...); c != exitRefused || !strings.Contains(ta.err.String(), "older") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.storedCloudFiles(t)) != 1 {
		t.Error("the older import was stored")
	}
	if c := ta.importAWS(t, []string{"--exported-at", "2999-01-01"}, specs...); c != exitRefused {
		t.Errorf("an export from the future: exit %d", c)
	}
}

func TestCloudHostileStringsEscaped(t *testing.T) {
	ta := cloudTenant(t)
	name := "=HYPERLINK(\"http://x\") Bot \x1b[31mred\x1b]0;title\x07 \u202egnp.exe \u2800 \u0085 x\r\n"
	specs := ta.awsSpecs(t, "x", map[cloud.Kind][2]string{cloud.AWSAgents: {`"agentName":"support-bot"`, `"agentName":` + jsonStr(name)}})
	if c := ta.importAWS(t, nil, specs...); c != exitOK {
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
}

func TestCloudUsage(t *testing.T) {
	ta := cloudTenant(t)
	for _, args := range [][]string{
		{"import-cloud"}, {"import-cloud", "aws"}, {"import-cloud", "aws", "--account", cloudAcct},
		{"import-cloud", "nosuch", "--account", "x", "aws-agents=a"},
		{"import-cloud", "aws", "--account", cloudAcct, "--exported-at", "yesterday", "aws-agents=a"},
		{"import-cloud", "aws", "--account", cloudAcct, "--exported-at", "0001-01-01", "aws-agents=a"},
		{"import-cloud", "aws", "--account", cloudAcct, "--location", "", "aws-agents=a"},
		{"import-cloud", "aws", "--account", cloudAcct, "azure-agents=a"},
		{"import-cloud", "aws", "--account", cloudAcct, "aws-agents"},
	} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestCloudTenantIsolation(t *testing.T) {
	ta := cloudTenant(t)
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, "x", nil)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
		t.Fatalf("init: %s", ta.err.String())
	}
	if c := ta.do("import-cloud", "aws", "--tenant", "globex", "--account", cloudAcct, "aws-agents="+ta.export(t, "a.json", "{}")); c != exitRefused {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	// An import copied into another tenant's folder is refused, not read.
	src := ta.storedCloudFiles(t)[0]
	dst := ta.env["MUSTER_HOME"] + "/tenants/globex/cloud"
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, filepath.Base(src)), read(t, src), 0o400); err != nil {
		t.Fatal(err)
	}
	p := ta.env["MUSTER_HOME"] + "/tenants/globex/tenant.toml"
	write(t, p, "cloud_accounts = [\"aws:"+cloudAcct+"\"]\n"+string(read(t, p)))
	ta.err.Reset()
	if c := ta.do("census", "--tenant", "globex"); c == exitOK || !strings.Contains(ta.err.String(), "another tenant") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestCloudStoredImportUnderAnotherNameRefused(t *testing.T) {
	ta := cloudTenant(t)
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, "x", nil)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	src := ta.storedCloudFiles(t)[0]
	if err := os.Rename(src, filepath.Join(filepath.Dir(src), "20270101T000000Z-aws-000000000000.json.gz")); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "name does not match") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestCloudCensusLeavesOutAnAccountThatIsNoLongerListed(t *testing.T) {
	ta := cloudTenant(t)
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, "x", nil)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	p := ta.tenantPath("tenant.toml")
	write(t, p, strings.Replace(string(read(t, p)), `cloud_accounts = ["aws:`+cloudAcct+`"]`, "", 1))
	ta.err.Reset()
	ta.out.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "no longer in cloud_accounts") || strings.Contains(ta.out.String(), "cloud account") {
		t.Errorf("exit %d: %s%s", c, ta.out.String(), ta.err.String())
	}
}

func TestCloudCodeLinksFileIsRead(t *testing.T) {
	ta := cloudTenant(t)
	if c := ta.importAWS(t, nil, ta.awsSpecs(t, "x", nil)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	key := "cloud:aws:" + cloudAcct + ":arn:aws:bedrock:us-east-1:" + cloudAcct + ":agent/AGENT00002"
	write(t, ta.tenantPath("code-links.csv"), "agent,repo\n"+key+",never-scanned\nnot-a-cloud-key,x\n")
	ta.out.Reset()
	ta.err.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	if !strings.Contains(ta.err.String(), "code-links.csv") {
		t.Errorf("a bad row was not reported: %s", ta.err.String())
	}
	if js := reportFiles(t, ta)["census.json"]; !strings.Contains(js, "cloud-code-link") || !strings.Contains(js, "never-scanned") {
		t.Error("a link to a repository that was not scanned gave no notice")
	}
	write(t, ta.tenantPath("code-links.csv"), "agent\nx\n")
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK {
		t.Error("a code-links.csv with no repo column was accepted")
	}
}

// underHome returns the text of every file under MUSTER_HOME, gunzipped where it is gzip.
func underHome(t *testing.T, ta *testApp) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(ta.env["MUSTER_HOME"], func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[p] = string(b)
		if zr, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if u, err := io.ReadAll(zr); err == nil {
				out[p+" (unzipped)"] = string(u)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestK8sLastAppliedNeverStored(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	const uid = "0b2c4d6e-1a2b-4c3d-8e9f-a1b2c3d4e5f6"
	p := ta.tenantPath("tenant.toml")
	write(t, p, "cloud_accounts = [\"kubernetes:"+uid+"\"]\n"+string(read(t, p)))
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(13))
	var specs []string
	for _, k := range cloud.KindsOf(cloud.Kubernetes) {
		b, err := os.ReadFile(filepath.Join("..", "..", "internal", "cloud", "testdata", "kubernetes", string(k)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		specs = append(specs, string(k)+"="+ta.export(t, string(k)+".json", strings.ReplaceAll(string(b), "@SECRET@", secret)))
	}
	if c := ta.do(append([]string{"import-cloud", "kubernetes", "--account", uid}, specs...)...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	reportFiles(t, ta)
	for name, body := range underHome(t, ta) {
		for _, probe := range pl.probes() {
			if strings.Contains(body, probe) {
				t.Errorf("%s holds a planted secret", name)
			}
		}
	}
}

func TestCloudDiffNamesTheAccount(t *testing.T) {
	ta := cloudTenant(t)
	specs := ta.awsSpecs(t, "x", nil)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-05"}, specs...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	// A newer complete export without one agent removes it.
	for _, s := range specs {
		if path, ok := strings.CutPrefix(s, "aws-agents="); ok {
			var keep []string
			for _, line := range strings.Split(string(read(t, path)), "\n") {
				if !strings.Contains(line, "AGENT00002") {
					keep = append(keep, line)
				}
			}
			write(t, path, strings.Join(keep, "\n"))
		}
	}
	ta.later(time.Hour)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-07"}, specs...); c != exitOK {
		t.Fatalf("second import: exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("second census: %d %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("diff"); c != exitOK {
		t.Fatalf("diff: %d %s", c, ta.err.String())
	}
	if d := ta.out.String(); !strings.Contains(d, "of cloud account") || !strings.Contains(d, "cloud accounts read") {
		t.Errorf("diff.md does not name the cloud account:\n%s", d)
	}
}

func TestCloudCensusLeavesOutAnImportOlderThanWhatItRead(t *testing.T) {
	ta := cloudTenant(t)
	specs := ta.awsSpecs(t, "x", nil)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-05"}, specs...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-07"}, specs...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	var newest string
	for _, f := range ta.storedCloudFiles(t) {
		if strings.Contains(gunzipFile(t, f), `"exported_at":"2027-01-07`) {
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

func TestCloudLimitsRefused(t *testing.T) {
	ta := cloudTenant(t)
	var specs []string
	for i := 0; i <= cloud.MaxFiles; i++ {
		specs = append(specs, "aws-agents="+filepath.Join(ta.dir, "exports", "none.json"))
	}
	if c := ta.importAWS(t, nil, specs...); c != exitRefused || !strings.Contains(ta.err.String(), "33 files") {
		t.Errorf("too many files: exit %d: %s", c, ta.err.String())
	}
	var places []string
	for i := 0; i <= cloud.MaxLocations; i++ {
		places = append(places, "--location", "p")
	}
	ta.err.Reset()
	if c := ta.importAWS(t, places, "aws-agents="+ta.export(t, "a.json", "{}")); c != exitRefused || !strings.Contains(ta.err.String(), "places") {
		t.Errorf("too many places: exit %d: %s", c, ta.err.String())
	}
}

func TestCloudForeignImportInTheFolderIsSkipped(t *testing.T) {
	ta := cloudTenant(t)
	specs := ta.awsSpecs(t, "x", nil)
	if c := ta.importAWS(t, []string{"--exported-at", "2027-01-07"}, specs...); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
		t.Fatalf("init: %s", ta.err.String())
	}
	home := ta.env["MUSTER_HOME"] + "/tenants/globex"
	write(t, home+"/tenant.toml", "cloud_accounts = [\"aws:"+cloudAcct+"\"]\n"+string(read(t, home+"/tenant.toml")))
	if c := ta.do(append([]string{"import-cloud", "aws", "--tenant", "globex", "--account", cloudAcct, "--exported-at", "2027-01-05"}, ta.awsSpecs(t, "y", nil)...)...); c != exitOK {
		t.Fatalf("globex import: exit %d: %s", c, ta.err.String())
	}
	src := ta.storedCloudFiles(t)[0]
	if err := os.WriteFile(filepath.Join(home, "cloud", filepath.Base(src)), read(t, src), 0o400); err != nil {
		t.Fatal(err)
	}
	ta.out.Reset()
	ta.err.Reset()
	c := ta.do("census", "--tenant", "globex")
	if c == exitOK || !strings.Contains(ta.err.String(), "another tenant") {
		t.Errorf("the foreign file was not reported: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "1 cloud account(s)") {
		t.Errorf("the tenant's own import was not read: %s", ta.out.String())
	}
}
