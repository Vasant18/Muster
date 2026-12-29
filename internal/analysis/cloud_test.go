package analysis

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// cp is one permission of a cloud agent as the importer writes it.
type cp struct {
	rule    string
	pattern string
	dec     model.Decision
}

func allow(rule, pattern string) cp { return cp{rule, pattern, model.DecisionAllow} }

func cloudModes(provider string, extra map[string]string) map[string]string {
	m := map[string]string{"cloud_provider": provider, "cloud_account": "acct-1", "cloud_resource": "res-1", "cloud_state": "enabled"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// cloudAgent is a cloud agent with one context and the given permissions.
func cloudAgent(b *bld, provider, name string, modes map[string]string, perms ...cp) (*model.Agent, *model.Context) {
	a := b.agent("bedrock-agent", model.CloudAgent, "", modes)
	a.Host, a.OSUser = "", model.Text{}
	a.ID = model.AgentID(tenant, "", "bedrock-agent", "", "acct-1:"+name)
	a.Name = model.T(name)
	a.Confidence = model.Observed
	a.Evidence = []model.Evidence{ev(provider+":acct-1/"+provider+"-agents", 0, "")}
	c := b.ctx(a, "", "")
	for _, p := range perms {
		pr := b.perm(c, model.ScopeManaged, p.dec, p.rule)
		pr.ToolPattern = model.T(p.pattern)
		pr.ID = model.PermissionID(tenant, c.ID, "managed:"+p.pattern, p.dec, p.rule)
	}
	return a, c
}

func ownedCloud(b *bld, a *model.Agent) { a.Modes["cloud_owner"] = model.T("alice@example.com") }

func cloudOne(provider, name string, modes map[string]string, perms ...cp) *bld {
	b := &bld{}
	a, _ := cloudAgent(b, provider, name, cloudModes(provider, modes), perms...)
	ownedCloud(b, a)
	return b
}

const (
	azSub  = "/subscriptions/11111111-1111-4111-8111-111111111111"
	azVlt  = azSub + "/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/v1"
	awsArn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:one-AbCdEf"
)

func cloudAdminPositive() *bld {
	return cloudOne("aws", "ops", nil, allow("cloud:role:*", "*"))
}

func cloudAdminNegative() *bld {
	return cloudOne("aws", "reader", nil, allow("cloud:role:bedrock:Get*", "*"), allow("cloud:role:s3:GetObject", "arn:aws:s3:::docs/*"))
}

func cloudEndpointPositive() *bld {
	return cloudOne("aws", "gw", map[string]string{"cloud_endpoint_auth": "none", "cloud_exposure": "public"})
}

func cloudEndpointNegative() *bld {
	return cloudOne("aws", "rt", map[string]string{"cloud_endpoint_auth": "iam", "cloud_exposure": "public"})
}

func cloudSecretsPositive() *bld {
	return cloudOne("aws", "vault", nil, allow("cloud:role:secretsmanager:GetSecretValue", "*"))
}

func cloudSecretsNegative() *bld {
	return cloudOne("aws", "one", nil, allow("cloud:role:secretsmanager:GetSecretValue", awsArn))
}

func TestCloudRulesByProvider(t *testing.T) {
	type c struct {
		name     string
		provider string
		perms    []cp
		rule     string
		want     bool
	}
	cases := []c{
		{"aws admin policy", "aws", []cp{allow("cloud:role:*", "*")}, "MS-083", true},
		{"aws iam star on all", "aws", []cp{allow("cloud:role:iam:*", "*")}, "MS-083", true},
		{"aws iam star on one role", "aws", []cp{allow("cloud:role:iam:*", "arn:aws:iam::123456789012:role/x")}, "MS-083", false},
		{"aws read only", "aws", []cp{allow("cloud:role:bedrock:Get*", "*")}, "MS-083", false},
		{"aws admin through a tool", "aws", []cp{allow("cloud:tool:*", "*")}, "MS-083", true},
		{"azure owner", "azure", []cp{allow("cloud:role:Owner", azSub)}, "MS-083", true},
		{"azure uaa on a group", "azure", []cp{allow("cloud:role:User Access Administrator", azSub+"/resourceGroups/rg")}, "MS-083", true},
		{"azure reader", "azure", []cp{allow("cloud:role:Reader", azSub)}, "MS-083", false},
		{"azure foundry user", "azure", []cp{allow("cloud:role:Foundry User", azSub)}, "MS-083", false},
		{"gcp owner", "gcp", []cp{allow("cloud:role:roles/owner", "projects/p")}, "MS-083", true},
		{"gcp editor", "gcp", []cp{allow("cloud:role:roles/editor", "projects/p")}, "MS-083", true},
		{"gcp viewer", "gcp", []cp{allow("cloud:role:roles/viewer", "projects/p")}, "MS-083", false},
		{"gcp aiplatform user", "gcp", []cp{allow("cloud:role:roles/aiplatform.user", "projects/p")}, "MS-083", false},
		{"k8s cluster admin", "kubernetes", []cp{allow("cloud:role:* *", "cluster")}, "MS-083", true},
		{"k8s privileged", "kubernetes", []cp{allow("cloud:role:pod.privileged", "namespace/a")}, "MS-083", true},
		{"k8s escalate", "kubernetes", []cp{allow("cloud:role:escalate clusterroles", "cluster")}, "MS-083", true},
		{"k8s edit in a namespace", "kubernetes", []cp{allow("cloud:role:create pods", "namespace/a"), allow("cloud:role:update configmaps", "namespace/a")}, "MS-083", false},
		{"workload identity admin", "kubernetes", []cp{allow("cloud:workload-identity:aws:*", "*")}, "MS-083", true},
		{"workload identity reader", "kubernetes", []cp{allow("cloud:workload-identity:aws:s3:GetObject", "*")}, "MS-083", false},

		{"aws secrets on all", "aws", []cp{allow("cloud:role:secretsmanager:GetSecretValue", "*")}, "MS-085", true},
		{"aws secrets by prefix wildcard of the account", "aws", []cp{allow("cloud:role:secretsmanager:GetSecretValue", "arn:aws:secretsmanager:us-east-1:123456789012:secret:*")}, "MS-085", true},
		{"aws secrets one arn", "aws", []cp{allow("cloud:role:secretsmanager:GetSecretValue", awsArn)}, "MS-085", false},
		{"aws ssm parameters on all", "aws", []cp{allow("cloud:role:ssm:GetParameter", "*")}, "MS-085", true},
		{"azure secrets user at a vault", "azure", []cp{allow("cloud:role:Key Vault Secrets User", azVlt)}, "MS-085", true},
		{"azure secrets user at a group", "azure", []cp{allow("cloud:role:Key Vault Secrets User", azSub+"/resourceGroups/rg")}, "MS-085", true},
		{"azure secrets user at a subscription", "azure", []cp{allow("cloud:role:Key Vault Secrets User", azSub)}, "MS-085", true},
		{"azure secrets user on one secret", "azure", []cp{allow("cloud:role:Key Vault Secrets User", azVlt+"/secrets/db")}, "MS-085", false},
		{"azure key vault reader", "azure", []cp{allow("cloud:role:Key Vault Reader", azVlt)}, "MS-085", false},
		{"gcp secret accessor", "gcp", []cp{allow("cloud:role:roles/secretmanager.secretAccessor", "projects/p")}, "MS-085", true},
		{"gcp object viewer", "gcp", []cp{allow("cloud:role:roles/storage.objectViewer", "projects/p")}, "MS-085", false},
		{"k8s list secrets cluster wide", "kubernetes", []cp{allow("cloud:role:list secrets", "cluster")}, "MS-085", true},
		{"k8s list secrets in a namespace", "kubernetes", []cp{allow("cloud:role:list secrets", "namespace/a")}, "MS-085", true},
		{"k8s get one named secret", "kubernetes", []cp{allow("cloud:role:get secrets", "namespace/a#token")}, "MS-085", false},
		{"k8s get configmaps", "kubernetes", []cp{allow("cloud:role:get configmaps", "namespace/a")}, "MS-085", false},
		{"ask permission still reads secrets", "aws", []cp{{"cloud:role:secretsmanager:GetSecretValue", "*", model.DecisionAsk}}, "MS-085", true},
	}
	for _, tc := range cases {
		b := cloudOne(tc.provider, "agent", nil, tc.perms...)
		if got := fired(b.run(), tc.rule); got != tc.want {
			t.Errorf("%s: %s fired = %v, want %v", tc.name, tc.rule, got, tc.want)
		}
	}
}

func TestCloudEndpointRule(t *testing.T) {
	for auth, want := range map[string]bool{"none": true, "iam": false, "oauth": false, "unknown": false, "": false} {
		modes := map[string]string{"cloud_exposure": "public"}
		if auth != "" {
			modes["cloud_endpoint_auth"] = auth
		}
		if got := fired(cloudOne("aws", "gw", modes).run(), "MS-084"); got != want {
			t.Errorf("endpoint auth %q: MS-084 fired = %v, want %v", auth, got, want)
		}
	}
}

func TestCloudDisabledAgentFiresNothing(t *testing.T) {
	b := cloudOne("aws", "off", map[string]string{"cloud_state": "disabled", "cloud_endpoint_auth": "none"},
		allow("cloud:role:*", "*"), allow("cloud:role:secretsmanager:GetSecretValue", "*"))
	r := b.run()
	for _, rule := range []string{"MS-083", "MS-084", "MS-085", "MS-001", "MS-002"} {
		if fired(r, rule) {
			t.Errorf("%s fired for a disabled agent", rule)
		}
	}
	if len(r.Capabilities) == 0 {
		t.Error("a disabled agent is still listed with its capabilities")
	}
	for _, c := range r.Capabilities {
		if c.Autonomy != model.Deny {
			t.Errorf("a disabled agent has %s autonomy %s", c.Class, c.Autonomy)
		}
	}
}

func TestCloudUnknownStateCountsAsEnabled(t *testing.T) {
	if !fired(cloudOne("aws", "x", map[string]string{"cloud_state": "unknown"}, allow("cloud:role:*", "*")).run(), "MS-083") {
		t.Error("an unknown state counts as enabled")
	}
}

func TestCloudCapabilitiesFromPermissions(t *testing.T) {
	b := cloudOne("aws", "x", nil,
		allow("cloud:role:s3:GetObject", "*"),
		allow("cloud:role:ses:SendEmail", "*"),
		allow("cloud:role:logs:PutLogEvents", "*"),
		allow("cloud:role:s3:*", "*"),
		allow("cloud:role:brand:NewAction", "*"),
		allow("cloud:role:unresolved", "res"),
		cp{"cloud:tool:ANTHROPIC.Bash", "shell", model.DecisionAsk})
	r := b.run()
	type got struct {
		class model.Class
		aut   model.Autonomy
	}
	var seen []got
	for _, c := range r.Capabilities {
		seen = append(seen, got{c.Class, c.Autonomy})
		if c.Reach != model.ReachAccount && c.Class != model.UnknownTools {
			t.Errorf("capability %s has reach %s", c.Class, c.Reach)
		}
		if len(c.DerivedFrom) != 1 || c.DerivedFrom[0].Kind() != model.KindPermission {
			t.Errorf("capability %s derived from %v", c.Class, c.DerivedFrom)
		}
	}
	for _, want := range []got{{model.ReadPrivateData, model.Autonomous}, {model.CommunicateOut, model.Autonomous}, {model.UnknownTools, model.Autonomous},
		{model.ExecuteCode, model.Ask}} {
		if !slices.Contains(seen, want) {
			t.Errorf("no capability %v in %v", want, seen)
		}
	}
	for _, c := range r.Capabilities {
		if strings.Contains(string(c.Class), "log") {
			t.Errorf("a log write gave a capability: %v", c)
		}
	}
}

func TestCloudPermissionWithoutClassGivesNothing(t *testing.T) {
	r := cloudOne("aws", "x", nil, allow("cloud:role:logs:PutLogEvents", "*"), allow("cloud:role:bedrock:InvokeModel", "*")).run()
	if len(r.Capabilities) != 0 {
		t.Errorf("an action with no class and a known entry is no capability: %v", r.Capabilities)
	}
}

func TestCloudRulesNeverMatchToolRules(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range cat.Tools {
		names = append(names, tl.Name)
	}
	for _, p := range cat.CloudPermissions {
		for _, how := range []string{"role", "tool", "workload-identity"} {
			text := cloudRulePrefix + how + ":" + p.Action
			if broadAllow(text) {
				t.Errorf("%q is read as an allow rule for every tool", text)
			}
			if parseRule(text).matches(names, true) || parseRule(text).matches(names, false) {
				t.Errorf("%q matches a coding tool", text)
			}
		}
	}
	// And patterns written for coding tools change nothing about a cloud permission.
	b := cloudOne("aws", "x", nil, allow("cloud:role:s3:GetObject", "*"))
	var c *model.Context
	for _, r := range b.recs {
		if x, ok := r.(*model.Context); ok {
			c = x
		}
	}
	for _, rule := range []string{"*", "mcp__*", "Bash", "Read", "cloud:*", "cloud:role:*"} {
		b.perm(c, model.ScopeManaged, model.DecisionDeny, rule)
	}
	r := b.run()
	found := false
	for _, cp := range r.Capabilities {
		if cp.Class == model.ReadPrivateData {
			found = true
			if cp.Autonomy == model.Deny {
				t.Error("a deny rule written for coding tools denied a cloud permission")
			}
		}
	}
	if !found {
		t.Error("the cloud capability disappeared")
	}
	if len(r.Unparsed) != 0 {
		t.Errorf("cloud permissions counted as unparsed rules: %v", r.Unparsed)
	}
}

func TestCloudPermissionsWithSpacesAreNotUnparsed(t *testing.T) {
	r := cloudOne("azure", "x", nil, allow("cloud:role:Key Vault Secrets User", azVlt), allow("cloud:role:* *", "cluster")).run()
	if len(r.Unparsed) != 0 {
		t.Errorf("unparsed: %v", r.Unparsed)
	}
}

func TestCloudKnownImageKeepsToolCapabilities(t *testing.T) {
	b := &bld{}
	a, _ := cloudAgent(b, "kubernetes", "claw", cloudModes("kubernetes", nil))
	a.AgentKind, a.Tool = model.LocalAssistant, "openclaw"
	ownedCloud(b, a)
	found := false
	for _, c := range b.run().Capabilities {
		if c.Class == model.ExecuteCode {
			found = true
		}
	}
	if !found {
		t.Error("a workload that runs a known agent keeps what that agent can do")
	}
}

func TestCloudGatewayRuleReadsUnknownAuthentication(t *testing.T) {
	mk := func(auth string) Result {
		b := &bld{}
		a, _ := cloudAgent(b, "kubernetes", "claw", cloudModes("kubernetes", map[string]string{"gateway_bind": "0.0.0.0", "gateway_auth": auth}))
		a.AgentKind, a.Tool = model.LocalAssistant, "openclaw"
		ownedCloud(b, a)
		return b.run()
	}
	r := mk("unknown")
	if !fired(r, "MS-090") {
		t.Fatal("a gateway reachable from outside fires MS-090")
	}
	for _, f := range r.Findings {
		if f.Rule == "MS-090" && strings.Contains(f.Explanation.Raw(), "no authentication") {
			t.Errorf("an unknown authentication is not no authentication: %s", f.Explanation.Raw())
		}
	}
	r = mk("absent")
	for _, f := range r.Findings {
		if f.Rule == "MS-090" && !strings.Contains(f.Explanation.Raw(), "no authentication") {
			t.Errorf("absent authentication is reported: %s", f.Explanation.Raw())
		}
	}
}

func cloudOwnerOf(r Result, name string) (model.OwnerSource, string) {
	for _, a := range r.Agents {
		if a.Name.Raw() == name {
			for _, o := range r.Owners {
				if o.ID == a.Owner {
					return a.OwnerSource, o.Principal.Raw()
				}
			}
			return a.OwnerSource, ""
		}
	}
	return "?", ""
}

func TestCloudOwnerOrder(t *testing.T) {
	mk := func(modes map[string]string, csv ...OwnerEntry) Result {
		b := &bld{}
		cloudAgent(b, "aws", "x", cloudModes("aws", modes))
		b.owners = csv
		return b.run()
	}
	key := "cloud:aws:acct-1:res-1"
	csv := OwnerEntry{Account: key, Principal: model.T("csv@example.com")}
	cases := []struct {
		name  string
		modes map[string]string
		csv   []OwnerEntry
		src   model.OwnerSource
		who   string
	}{
		{"declared first", map[string]string{"cloud_owner": "dee@example.com", "cloud_creator": "cr@example.com"}, []OwnerEntry{csv}, model.OwnerCloudDeclared, "account:dee@example.com"},
		{"csv before creator", map[string]string{"cloud_creator": "cr@example.com"}, []OwnerEntry{csv}, model.OwnerFileOwner, "csv@example.com"},
		{"creator last", map[string]string{"cloud_creator": "cr@example.com"}, nil, model.OwnerCloudCreator, "account:cr@example.com"},
		{"a team name does not count", map[string]string{"cloud_owner": "platform-team"}, nil, model.OwnerNone, ""},
		{"a GUID is not a person", map[string]string{"cloud_owner": "bbbbbbbb-0000-4000-8000-000000000001"}, nil, model.OwnerNone, ""},
		{"an ARN is not a person", map[string]string{"cloud_owner": "arn:aws:iam::123456789012:user/x"}, nil, model.OwnerNone, ""},
		{"a service account is not a person", map[string]string{"cloud_owner": "agent@proj.iam.gserviceaccount.com", "cloud_creator": "svc-deploy@example.com"}, nil, model.OwnerNone, ""},
		{"second declared value", map[string]string{"cloud_owner": "platform-team\nsecond@example.com"}, nil, model.OwnerCloudDeclared, "account:second@example.com"},
		{"a shared account listed in the csv", nil, []OwnerEntry{{Account: key, Principal: model.T("pat@example.com"), Shared: true}}, model.OwnerNone, ""},
	}
	for _, tc := range cases {
		r := mk(tc.modes, tc.csv...)
		src, who := cloudOwnerOf(r, "x")
		if src != tc.src || who != tc.who {
			t.Errorf("%s: owner %q (%s), want %q (%s)", tc.name, who, src, tc.who, tc.src)
		}
		if got := fired(r, "MS-100"); got != (tc.src == model.OwnerNone) {
			t.Errorf("%s: MS-100 fired = %v", tc.name, got)
		}
	}
}

func TestCloudOwnerlessNamesTheDeclaredValue(t *testing.T) {
	b := &bld{}
	cloudAgent(b, "aws", "x", cloudModes("aws", map[string]string{"cloud_owner": "platform-team"}))
	r := b.run()
	for _, f := range r.Findings {
		if f.Rule == "MS-100" && strings.Contains(f.Explanation.Raw(), "platform-team") && strings.Contains(f.Explanation.Raw(), "not a person") {
			return
		}
	}
	t.Error("MS-100 says why a declared owner did not count")
}

func TestCloudServiceIdentityNeverOwner(t *testing.T) {
	for _, v := range []string{"agent@proj.iam.gserviceaccount.com", "svc-agent", "ci-bot", "noreply@example.com", "root", "admin@example.com",
		"arn:aws:sts::123456789012:assumed-role/r/s", "aaaaaaaa-1111-4111-8111-bbbbbbbbbbbb"} {
		if cloudPerson(v) {
			t.Errorf("%q counts as a person", v)
		}
	}
	for _, v := range []string{"alice@example.com", "bob.smith", "carol-j@example.co.uk"} {
		if !cloudPerson(v) {
			t.Errorf("%q does not count as a person", v)
		}
	}
}

func TestCloudOwnerFromLinkedRepositoryAuthor(t *testing.T) {
	b := &bld{}
	a, _ := cloudAgent(b, "aws", "x", cloudModes("aws", nil))
	a.Evidence = append(a.Evidence, ev("repo/agent.py", 1, ""))
	b.authors = []Commit{{Email: "dev@example.com", Count: 3, Files: []string{"repo/agent.py"}}}
	src, who := cloudOwnerOf(b.run(), "x")
	if src != model.OwnerCommitAuthor || who != "account:dev@example.com" {
		t.Errorf("owner %q (%s)", who, src)
	}
}

func TestCloudDeniedGrantRaisesNothing(t *testing.T) {
	b := cloudOne("aws", "x", nil, cp{"cloud:role:*", "*", model.DecisionDeny})
	if r := b.run(); fired(r, "MS-083") {
		t.Error("a denied grant raised MS-083")
	}
}

func TestCloudStarOnStarIsAdministratorWhateverTheCatalogueSays(t *testing.T) {
	for _, provider := range []string{"aws", "azure", "gcp", "kubernetes"} {
		if !fired(cloudOne(provider, "x", nil, allow("cloud:role:*", "*")).run(), "MS-083") {
			t.Errorf("%s: a wildcard action on a wildcard resource is not administrator access", provider)
		}
	}
}
