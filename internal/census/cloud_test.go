package census

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/repo"
)

const awsAcct = "123456789012"

var awsKinds = []cloud.Kind{cloud.AWSAgents, cloud.AWSAgentAliases, cloud.AWSActionGroups, cloud.AWSAgentKBs, cloud.AWSAgentCollabs,
	cloud.AWSRuntimes, cloud.AWSGateways, cloud.AWSGatewayTargets, cloud.AWSLambdaFunctions, cloud.AWSRoles, cloud.AWSTags, cloud.AWSEvents}

// k8sFixtureAccount is the uid of kube-system in the fixture.
const k8sFixtureAccount = "0b2c4d6e-1a2b-4c3d-8e9f-a1b2c3d4e5f6"

var k8sKinds = []cloud.Kind{cloud.K8sNamespaces, cloud.K8sWorkloads, cloud.K8sServiceAccounts, cloud.K8sRBAC, cloud.K8sNetwork, cloud.K8sCustom,
	cloud.K8sPodIdentity}

func fixtureImport(t *testing.T, p cloud.Provider, dir string, kinds []cloud.Kind, account string, at time.Time) *cloud.Import {
	t.Helper()
	var files []cloud.File
	for _, k := range kinds {
		b, err := os.ReadFile(filepath.Join("..", "cloud", "testdata", dir, string(k)+".json"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, cloud.File{Name: string(k) + ".json", Kind: k, ModTime: at,
			Data: []byte(strings.ReplaceAll(strings.ReplaceAll(string(b), "@SECRET@", "ghp_"+strings.Repeat("aB3dE5gH7j", 3)+"k9LmN1"), k8sFixtureAccount, account))})
	}
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	key, err := redact.NewKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	imp, _, err := cloud.Read(files, cloud.Options{Tenant: tn, Provider: p, Account: account, ExportedAt: at, Now: at,
		Catalog: cat, Engine: eng, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return imp
}

func cloudBundle(t *testing.T, account string, at time.Time) Bundle {
	t.Helper()
	return cloudBundleOf(t, fixtureImport(t, cloud.AWS, "aws", awsKinds, account, at), at)
}

func k8sBundle(t *testing.T, account string, at time.Time) Bundle {
	t.Helper()
	return cloudBundleOf(t, fixtureImport(t, cloud.Kubernetes, "kubernetes", k8sKinds, account, at), at)
}

func cloudBundleOf(t *testing.T, imp *cloud.Import, at time.Time) Bundle {
	t.Helper()
	account := imp.Account
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	res := cloud.Records(imp, cat, nil)
	sum := sha256.Sum256([]byte(account + at.String()))
	return Bundle{Name: string(imp.Provider) + "-" + account, SHA256: hex.EncodeToString(sum[:]), Cloud: &CloudRef{Provider: string(imp.Provider), Account: account, Locations: cloud.Locations(imp)},
		CollectedAt: at, Records: res.Records, Notes: res.Notes, Collectors: map[string]string{"cloud-" + string(imp.Provider): cloud.Schema}}
}

func cloudAgents(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.Modes[model.ModeCloudProvider].Raw() != "" {
			out = append(out, a)
		}
	}
	return out
}

func cloudAgent(t *testing.T, s *Snapshot, name string) *model.Agent {
	t.Helper()
	for _, a := range cloudAgents(s) {
		if a.Name.Raw() == name {
			return a
		}
	}
	t.Fatalf("no cloud agent %q", name)
	return nil
}

func refusedIn(s *Snapshot) int {
	n := 0
	for _, in := range s.Inputs {
		n += in.Refused
	}
	return n
}

func TestCloudScopeIsNotAHost(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	snap := take(t, opts(at), []Bundle{cloudBundle(t, awsAcct, at)}, nil)
	if len(cloudAgents(snap)) == 0 {
		t.Fatal("no cloud agents")
	}
	if snap.Coverage.CloudAccounts != 1 || snap.Coverage.HostsCollected != 0 {
		t.Errorf("coverage %+v", snap.Coverage)
	}
	if snap.Schema != "muster.snapshot/1.6" {
		t.Errorf("schema %s", snap.Schema)
	}
	if n := refusedIn(snap); n != 0 {
		t.Errorf("%d records of a good import were refused", n)
	}
	in := snap.Inputs[0]
	if in.Cloud == nil || in.Cloud.Provider != "aws" || in.Cloud.Account != awsAcct || in.Host != CloudScope(tn, "aws", awsAcct) || in.Repo != "" {
		t.Errorf("input %+v", in)
	}
	for _, r := range snap.Records {
		if h, ok := r.(*model.Host); ok {
			t.Errorf("a cloud scope became a host record: %s", h.ID)
		}
	}
}

func TestCloudTenantIsolation(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	b := k8sBundle(t, k8sFixtureAccount, at)
	other := opts(at)
	other.Tenant = "other"
	if _, err := Take(other, []Bundle{b}, nil); err == nil {
		t.Error("a cloud import of one tenant entered another tenant's census")
	}
	// The same resources under another account are other agents.
	b2 := k8sBundle(t, "1b2c4d6e-1a2b-4c3d-8e9f-a1b2c3d4e5f6", at)
	snap := take(t, opts(at), []Bundle{b, b2}, nil)
	one := take(t, opts(at), []Bundle{b}, nil)
	if len(cloudAgents(snap)) != 2*len(cloudAgents(one)) || snap.Coverage.CloudAccounts != 2 {
		t.Errorf("two accounts gave %d agents, one gave %d", len(cloudAgents(snap)), len(cloudAgents(one)))
	}
}

func TestCloudBundleCannotClaimMoreThanItsAccount(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	good := cloudBundle(t, awsAcct, at)
	mk := func(mut func(b *Bundle)) *Snapshot {
		b := good
		b.Records = slices.Clone(good.Records)
		for i, r := range b.Records {
			b.Records[i] = clone(r)
		}
		mut(&b)
		snap, err := Take(opts(at), []Bundle{b}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	if n := refusedIn(mk(func(*Bundle) {})); n != 0 {
		t.Fatalf("a good import had %d records refused", n)
	}
	each := func(f func(a *model.Agent)) func(b *Bundle) {
		return func(b *Bundle) {
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					f(a)
				}
			}
		}
	}
	cases := map[string]func(b *Bundle){
		"another account's agent":  each(func(a *model.Agent) { a.Modes[model.ModeCloudAccount] = model.T("999999999999") }),
		"another provider's agent": each(func(a *model.Agent) { a.Modes[model.ModeCloudProvider] = model.T("gcp") }),
		"another resource": each(func(a *model.Agent) {
			a.Modes[model.ModeCloudResource] = model.T("arn:aws:bedrock:us-east-1:999999999999:agent/OTHER")
		}),
		"an agent with a host":     each(func(a *model.Agent) { a.Host = model.HostID(tn, "host-1") }),
		"an agent with an OS user": each(func(a *model.Agent) { a.OSUser = model.T("root") }),
		"a setting the importer never writes": each(func(a *model.Agent) {
			a.Modes["managed.permission_mode"] = model.T("bypassPermissions")
		}),
		"a CI agent": each(func(a *model.Agent) { a.AgentKind = model.CIAgent }),
		"a host record": func(b *Bundle) {
			h := &model.Host{Common: model.Common{ID: CloudScope(tn, "aws", awsAcct), Kind: model.KindHost, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Pointer: model.T("x")}}}}
			b.Records = append(b.Records, h)
		},
		"a local server": func(b *Bundle) {
			m := &model.McpServer{Name: model.T("local"), Transport: model.TransportStdio, Command: model.T("node")}
			m.Common = model.Common{ID: model.NewID(tn, model.KindMcpServer, "cloud", "local"), Kind: model.KindMcpServer, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Pointer: model.T("x")}}}
			b.Records = append(b.Records, m)
		},
		"a context with a project": func(b *Bundle) {
			for _, r := range b.Records {
				if c, ok := r.(*model.Context); ok {
					c.Project = model.T("/srv/app")
					return
				}
			}
		},
		"a credential of another kind": func(b *Bundle) {
			c := &model.Credential{Place: model.PlaceFile, KeyName: model.T("K")}
			for _, r := range b.Records {
				if a, ok := r.(*model.Agent); ok {
					c.Agent = a.ID
					break
				}
			}
			c.Common = model.Common{ID: model.CredentialID(tn, c.Agent, c.Place, "", "K"), Kind: model.KindCredential, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Pointer: model.T("x")}}}
			b.Records = append(b.Records, c)
		},
		"a permission that is not a cloud one": func(b *Bundle) {
			for _, r := range b.Records {
				if p, ok := r.(*model.Permission); ok {
					p.Rule = model.T("Bash")
					p.ID = model.PermissionID(tn, p.Context, string(p.Scope)+":"+p.ToolPattern.Raw(), p.Decision, p.Rule.Raw())
					return
				}
			}
		},
		"a permission of another scope": func(b *Bundle) {
			for _, r := range b.Records {
				if p, ok := r.(*model.Permission); ok {
					p.Scope = model.ScopeUser
					p.ID = model.PermissionID(tn, p.Context, string(p.Scope)+":"+p.ToolPattern.Raw(), p.Decision, p.Rule.Raw())
					return
				}
			}
		},
		"a permission with another resource": func(b *Bundle) {
			for _, r := range b.Records {
				if p, ok := r.(*model.Permission); ok {
					p.ToolPattern = model.T("arn:aws:s3:::someone-elses-bucket")
					return
				}
			}
		},
	}
	for name, mut := range cases {
		if s := mk(mut); refusedIn(s) == 0 {
			t.Errorf("%s: nothing was refused", name)
		}
	}
	if len(cloudAgents(mk(cases["another account's agent"]))) != 0 {
		t.Error("a refused agent is in the census")
	}
}

func TestCloudBundleNeedsAProviderAndAnAccount(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	for name, mut := range map[string]func(b *Bundle){
		"no account":       func(b *Bundle) { b.Cloud.Account = "" },
		"unknown provider": func(b *Bundle) { b.Cloud.Provider = "oracle" },
		"a repo too":       func(b *Bundle) { b.Repo = "x" },
		"a host too":       func(b *Bundle) { b.Host = "acme:host:x" },
		"a SaaS scope too": func(b *Bundle) { b.SaaS = "microsoft:x" },
	} {
		b := cloudBundle(t, awsAcct, at)
		ref := *b.Cloud
		b.Cloud = &ref
		mut(&b)
		if _, err := Take(opts(at), []Bundle{b}, nil); err == nil {
			t.Errorf("%s: the bundle was taken", name)
		}
	}
}

func TestCloudOlderImportRefusedAndStale(t *testing.T) {
	t1 := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	first := take(t, opts(t1), []Bundle{cloudBundle(t, awsAcct, t1)}, nil)
	if _, err := Take(opts(t1.Add(time.Hour)), []Bundle{cloudBundle(t, awsAcct, t1.Add(-24*time.Hour))}, first); err == nil {
		t.Error("an import older than the one before was taken")
	}
	later := t1.Add(40 * 24 * time.Hour)
	snap := take(t, opts(later), nil, first)
	if len(snap.Coverage.StaleCloud) != 1 || !strings.HasPrefix(snap.Coverage.StaleCloud[0], "aws:") || snap.Coverage.CloudAccounts != 0 {
		t.Errorf("a scope older than host_stale_days is stale: %+v", snap.Coverage)
	}
	if len(cloudAgents(snap)) != 0 {
		t.Error("a stale scope kept its agents")
	}
}

func TestCloudRulesRunInTheCensus(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	snap := take(t, opts(at), []Bundle{cloudBundle(t, awsAcct, at)}, nil)
	seen := map[string]bool{}
	for _, f := range snap.Findings {
		seen[f.Rule] = true
	}
	for _, r := range []string{"MS-083"} {
		if !seen[r] {
			t.Errorf("%s never fired on the AWS fixture", r)
		}
	}
}

func frameworkRepo(t *testing.T, name, dep string, at time.Time) Bundle {
	t.Helper()
	scan := repo.Scan(repo.Input{Tenant: tn, Repo: name, Files: []repo.File{{Path: "requirements.txt", Data: []byte(dep + "==0.3\n")}}})
	sum := sha256.Sum256([]byte(name + at.String() + dep))
	return Bundle{Name: "acme-" + name, SHA256: hex.EncodeToString(sum[:]), Repo: name, CollectedAt: at, Records: scan.Records, Notes: scan.Notes,
		FilesRead: 1, Collectors: map[string]string{"repo": repo.Version}}
}

func frameworkApps(s *Snapshot) []*model.Agent {
	var out []*model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && a.AgentKind == model.FrameworkApp {
			out = append(out, a)
		}
	}
	return out
}

func TestCloudAndCodeAreOneRecord(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	cb := cloudBundle(t, awsAcct, at)
	rb := frameworkRepo(t, "support-bot", "langchain", at)
	if len(frameworkApps(take(t, opts(at), []Bundle{rb}, nil))) == 0 {
		t.Fatal("the repository gave no framework app")
	}
	snap := take(t, opts(at), []Bundle{cb, rb}, nil)
	if n := len(frameworkApps(snap)); n != 0 {
		t.Errorf("the code of a linked repository is still its own record (%d)", n)
	}
	var linked []*model.Agent
	for _, a := range cloudAgents(snap) {
		if a.Modes[model.ModeCloudCode].Raw() == "support-bot" {
			linked = append(linked, a)
		}
	}
	if len(linked) != 1 {
		t.Fatalf("%d cloud agents took the code", len(linked))
	}
	a := linked[0]
	if a.Modes[model.ModeCloudFramework].Raw() != "langchain" {
		t.Errorf("framework %q", a.Modes[model.ModeCloudFramework].Raw())
	}
	if !strings.Contains(string(a.ID), "") || !slices.ContainsFunc(a.Evidence, func(e model.Evidence) bool { return e.Path.Raw() == "requirements.txt" }) {
		t.Error("the evidence of the code is not on the cloud agent")
	}
	// The order of bundles never decides.
	rev := take(t, opts(at), []Bundle{rb, cb}, nil)
	if len(rev.Records) != len(snap.Records) {
		t.Errorf("order changed the record count: %d, %d", len(rev.Records), len(snap.Records))
	}
	for i := range rev.Records {
		if rev.Records[i].Rec().ID != snap.Records[i].Rec().ID {
			t.Fatalf("order changed record %d", i)
		}
	}
}

func TestCloudLinksFromCodeLinksFile(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	cb := cloudBundle(t, awsAcct, at)
	plain := take(t, opts(at), []Bundle{cb}, nil)
	var target *model.Agent
	for _, a := range cloudAgents(plain) {
		if a.Modes[model.ModeCloudRepo].Raw() == "" {
			target = a
			break
		}
	}
	if target == nil {
		t.Skip("no agent without a repository tag")
	}
	key := cloudKey(target)
	o := opts(at)
	o.CodeLinks = []CodeLink{{Agent: key, Repo: "orders-agent"}}
	rb := frameworkRepo(t, "orders-agent", "crewai", at)
	snap := take(t, o, []Bundle{cb, rb}, nil)
	if got := cloudAgent(t, snap, target.Name.Raw()).Modes[model.ModeCloudCode].Raw(); got != "orders-agent" {
		t.Errorf("code-links.csv did not link: %q", got)
	}
	if len(frameworkApps(snap)) != 0 {
		t.Error("the repository code stayed a record of its own")
	}
	// A row naming a repository that was not scanned gives a notice and changes nothing.
	o.CodeLinks = []CodeLink{{Agent: key, Repo: "never-scanned"}}
	snap = take(t, o, []Bundle{cb}, nil)
	if !hasNotice(snap, NoticeCloudLink) {
		t.Error("a link to an unscanned repository gave no notice")
	}
	if cloudAgent(t, snap, target.Name.Raw()).Modes[model.ModeCloudCode].Raw() != "" {
		t.Error("an unscanned repository was recorded as the code")
	}
}

func hasNotice(s *Snapshot, reason string) bool {
	return slices.ContainsFunc(s.Notices, func(n Notice) bool { return n.Reason == reason })
}

func TestCloudNameAloneNeverMerges(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	cb := cloudBundle(t, awsAcct, at)
	plain := take(t, opts(at), []Bundle{cb}, nil)
	var name string
	for _, a := range cloudAgents(plain) {
		if a.Modes[model.ModeCloudRepo].Raw() == "" && a.Name.Raw() != "" {
			name = a.Name.Raw()
			break
		}
	}
	if name == "" {
		t.Skip("no untagged agent")
	}
	snap := take(t, opts(at), []Bundle{cb, frameworkRepo(t, name, "langchain", at)}, nil)
	if len(frameworkApps(snap)) == 0 {
		t.Error("a name match folded the repository code into the cloud agent")
	}
	for _, a := range cloudAgents(snap) {
		if a.Modes[model.ModeCloudCode].Raw() != "" {
			t.Errorf("%s took code by name", a.Name.Raw())
		}
	}
	if !hasNotice(snap, NoticeCloudLink) {
		t.Error("a name match gave no notice")
	}
}

func TestCloudCIAgentsNeverFold(t *testing.T) {
	at := time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	cb := cloudBundle(t, awsAcct, at)
	rb := repoBundle(t, "support-bot", "name: triage\non: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: anthropics/claude-code-action@v1\n", at)
	before := len(ciAgents(take(t, opts(at), []Bundle{rb}, nil)))
	if before == 0 {
		t.Fatal("the workflow gave no CI agent")
	}
	// The resource names the repository of the CI agent; the CI agent stays its own record.
	for _, a := range cloudAgents(take(t, opts(at), []Bundle{cb}, nil)) {
		if a.Modes[model.ModeCloudRepo].Raw() == "support-bot" {
			snap := take(t, opts(at), []Bundle{cb, rb}, nil)
			if got := len(ciAgents(snap)); got != before {
				t.Errorf("CI agents went from %d to %d beside a cloud import", before, got)
			}
			if cloudAgent(t, snap, a.Name.Raw()).Modes[model.ModeCloudFramework].Raw() != "" || !hasNotice(snap, NoticeCloudLink) {
				t.Error("a CI agent was taken for the code of a cloud agent")
			}
			return
		}
	}
	t.Fatal("no cloud agent names the repository")
}

func TestParseCodeLinks(t *testing.T) {
	links, notes, err := ParseCodeLinks([]byte("agent,repo,team\ncloud:aws:123:arn:aws:bedrock:us-east-1:123:agent/A,support-bot,x\n,orders,\ncloud:gcp:p:r,\nplain-name,orders\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 1 || links[0].Repo != "support-bot" || !strings.HasPrefix(links[0].Agent, "cloud:aws:123:arn:") {
		t.Errorf("links %+v", links)
	}
	if len(notes) != 4 {
		t.Errorf("notes %q", notes)
	}
	for _, bad := range []string{"", "agent\nx\n", "agent,agent,repo\n"} {
		if _, _, err := ParseCodeLinks([]byte(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func FuzzParseCodeLinks(f *testing.F) {
	f.Add([]byte("agent,repo\ncloud:aws:1:x,r\n"))
	f.Add([]byte("\xef\xbb\xbfrepo,agent\n\"a\"\"b\",c\n"))
	f.Add([]byte("agent,repo\n=1+1,@x\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		links, _, err := ParseCodeLinks(data)
		if err != nil && len(links) != 0 {
			t.Fatal("rows with an error")
		}
		for _, l := range links {
			if !strings.HasPrefix(l.Agent, "cloud:") || l.Repo == "" {
				t.Fatalf("a bad row was kept: %+v", l)
			}
		}
	})
}
