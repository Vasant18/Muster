package cloud

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

type recCase struct {
	p   Provider
	acc string
	set func(testing.TB) []File
}

var recCases = []recCase{
	{AWS, awsAccount, func(t testing.TB) []File { return awsSet(t) }},
	{Azure, azSub, func(t testing.TB) []File { return azSet(t) }},
	{GCP, gcpProject, func(t testing.TB) []File { return gcpSet(t) }},
	{Kubernetes, k8sAccount, func(t testing.TB) []File { return k8sSet(t) }},
}

func importOf(t testing.TB, c recCase) *Import {
	t.Helper()
	imp, _, err := Read(c.set(t), opts(t, c.p, c.acc))
	if err != nil {
		t.Fatal(err)
	}
	return imp
}

// view is the records of one import, indexed by agent name.
type view struct {
	res     Result
	agents  map[string]*model.Agent
	perms   map[string][]*model.Permission
	servers []*model.McpServer
}

func recordsOf(t testing.TB, imp *Import, links *Links) view {
	t.Helper()
	res := Records(imp, testCatalog(t), links)
	v := view{res: res, agents: map[string]*model.Agent{}, perms: map[string][]*model.Permission{}}
	byCtx := map[model.ID]string{}
	for _, r := range res.Records {
		if a, ok := r.(*model.Agent); ok {
			v.agents[a.Name.Raw()] = a
			byCtx[a.Contexts[0]] = a.Name.Raw()
		}
	}
	for _, r := range res.Records {
		switch x := r.(type) {
		case *model.Permission:
			v.perms[byCtx[x.Context]] = append(v.perms[byCtx[x.Context]], x)
		case *model.McpServer:
			v.servers = append(v.servers, x)
		}
	}
	return v
}

func (v view) rules(name string) []string {
	var out []string
	for _, p := range v.perms[name] {
		out = append(out, string(p.Decision)+" "+p.Rule.Raw()+" @"+p.ToolPattern.Raw())
	}
	slices.Sort(out)
	return out
}

func (v view) has(t testing.TB, name, want string) {
	t.Helper()
	if !slices.Contains(v.rules(name), want) {
		t.Errorf("%s: no permission %q in %q", name, want, v.rules(name))
	}
}

func (v view) lacks(t testing.TB, name, prefix string) {
	t.Helper()
	for _, r := range v.rules(name) {
		if strings.Contains(r, prefix) {
			t.Errorf("%s: unexpected permission %q", name, r)
		}
	}
}

func mode(a *model.Agent, k string) string { return a.Modes[k].Raw() }

func TestCloudRecordsAWS(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[0]), nil)
	for _, n := range []string{"support-bot", "ops-agent", "rt_one", "gw-one", "gw-two"} {
		if v.agents[n] == nil {
			t.Fatalf("no agent %s in %v", n, len(v.agents))
		}
	}
	if a := v.agents["ops-agent"]; a.AgentKind != model.CloudAgent || a.Tool != "bedrock-agent" || a.Confidence != model.Observed || a.Host != "" || a.OSUser.Raw() != "" {
		t.Errorf("ops-agent: %+v", a)
	}
	v.has(t, "ops-agent", "allow cloud:role:* @*")
	v.has(t, "ops-agent", "allow cloud:tool:ANTHROPIC.Bash @shell")
	v.has(t, "ops-agent", "allow cloud:tool:return-control @caller-handled")
	v.has(t, "support-bot", "allow cloud:tool:knowledge-base @KB00000001")
	v.has(t, "support-bot", "ask cloud:tool:dynamodb:PutItem @*")
	v.has(t, "support-bot", "allow cloud:role:secretsmanager:GetSecretValue @arn:aws:secretsmanager:us-east-1:123456789012:secret:support-api-AbCdEf")
}

func TestCloudRecordsEndpointsAndServers(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[0]), nil)
	if got := mode(v.agents["gw-one"], model.ModeCloudEndpointAuth); got != "none" {
		t.Errorf("gw-one endpoint auth %q", got)
	}
	if got := mode(v.agents["gw-two"], model.ModeCloudEndpointAuth); got != "oauth" {
		t.Errorf("gw-two endpoint auth %q", got)
	}
	if got := mode(v.agents["rt_one"], model.ModeCloudEndpointAuth); got != "iam" {
		t.Errorf("a runtime with no authorizer is signed: %q", got)
	}
	var open *model.McpServer
	for _, s := range v.servers {
		if s.Auth == model.AuthNone {
			open = s
		}
	}
	if open == nil || !open.Transport.Remote() || len(open.UsedBy) == 0 {
		t.Fatalf("no unauthenticated MCP server record: %+v", v.servers)
	}
}

func TestCloudRecordsAzure(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[1]), nil)
	v.has(t, "ops-own-admin", "allow cloud:role:User Access Administrator @/subscriptions/11111111-1111-4111-8111-111111111111/resourceGroups/rg-foundry")
	v.has(t, "ops-admin-via-tool", "allow cloud:tool:Owner @/subscriptions/11111111-1111-4111-8111-111111111111")
	v.lacks(t, "ops-no-tools-own", "cloud:tool:Owner")
	v.has(t, "ghost-role-agent", "allow cloud:role:unresolved @bbbbbbbb-0000-4000-8000-000000000027")
	if a := v.agents["helper-agent"]; mode(a, model.ModeCloudState) != "disabled" {
		t.Errorf("helper-agent state %q", mode(a, model.ModeCloudState))
	}
	v.has(t, "support-bot", "allow cloud:tool:code_interpreter @code_interpreter")
	v.has(t, "toolbox-agent", "allow cloud:tool:toolbox @tb")
}

func TestCloudRecordsGCP(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[2]), nil)
	for n, a := range v.agents {
		v.has(t, n, "allow cloud:role:unlisted @tools are not listed")
		if mode(a, model.ModeCloudProvider) != "gcp" || mode(a, model.ModeCloudAccount) != gcpProject {
			t.Errorf("%s: provider or account missing", n)
		}
	}
	if mode(v.agents["default-bot"], model.ModeCloudShared) != "true" {
		t.Error("the default identity is shared and the agent must say so")
	}
	if mode(v.agents["ops-admin"], model.ModeCloudShared) != "" {
		t.Error("an agent with its own service account is not marked shared")
	}
	v.has(t, "ghost-bot", "allow cloud:role:unreadable @agent row")
}

func TestCloudRecordsKubernetes(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[3]), nil)
	if a := v.agents["n8n"]; a == nil || a.Tool != "n8n" || a.AgentKind != model.WorkflowAgent || a.Confidence != model.Observed {
		t.Errorf("n8n: %+v", a)
	}
	if a := v.agents["langchain-worker"]; a == nil || a.Confidence != model.Inferred || a.Tool != "langchain" || mode(a, model.ModeCloudWhy) != "signal:env:langchain" {
		t.Errorf("langchain-worker: %+v", a)
	}
	if a := v.agents["secrets-ns"]; a == nil || a.Confidence != model.Inferred || mode(a, model.ModeCloudRepo) != "orders-agent" {
		t.Errorf("a repository link makes a workload an agent: %+v", a)
	}
	if a := v.agents["support-agent"]; a == nil || a.Tool != "kagent" || a.Confidence != model.Observed {
		t.Errorf("support-agent: %+v", a)
	}
	if a := v.agents["code-box"]; a == nil || a.Tool != "agent-sandbox" || a.Confidence != model.Presumed {
		t.Errorf("code-box: %+v", a)
	}
	if v.agents["model-key-only"] != nil {
		t.Error("a model API key alone does not make an agent")
	}
	if !slices.ContainsFunc(v.res.Info, func(s string) bool { return strings.Contains(s, "model API key") }) {
		t.Errorf("the workload with only a model key is counted: %q", v.res.Info)
	}
	for _, n := range []string{"ReplicaSet", "owned-demo-7d9f", "nightly-29000"} {
		if v.agents[n] != nil {
			t.Errorf("%s is owned by an examined workload and must not be a second agent", n)
		}
	}
}

func TestCloudKubernetesPrivilegedBelongsToOneWorkload(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[3]), nil)
	v.has(t, "privileged-agent", "allow cloud:role:pod.privileged @namespace/agents")
	v.lacks(t, "unprivileged-agent", "pod.privileged")
	v.has(t, "n8n", "allow cloud:role:* * @cluster")
	v.has(t, "ns-admin-agent", "allow cloud:role:* * @namespace/agents")
	v.has(t, "secrets-cluster", "allow cloud:role:list secrets @cluster")
	v.has(t, "secrets-one", "allow cloud:role:get secrets @namespace/agents#agent-token,bot-token")
	if mode(v.agents["unmounted-admin"], model.ModeCloudToken) != "not-mounted" {
		t.Error("the token state is recorded")
	}
	v.lacks(t, "unmounted-admin", "* *")
}

func TestCloudKubernetesExposure(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[3]), nil)
	for _, n := range []string{"openclaw-public", "openclaw-nodeport", "openclaw-ingress"} {
		a := v.agents[n]
		if a == nil || mode(a, model.ModeGatewayBind) == "" || mode(a, model.ModeCloudExposure) != "public" || mode(a, model.ModeGatewayAuth) != "unknown" {
			t.Errorf("%s: %+v", n, a)
		}
	}
	for _, n := range []string{"openclaw-internal", "openclaw-noservice"} {
		if a := v.agents[n]; a == nil || mode(a, model.ModeGatewayBind) != "" {
			t.Errorf("%s must not claim a public gateway: %+v", n, a)
		}
	}
	if mode(v.agents["node-agent"], model.ModeCloudExposure) != "host-network" {
		t.Error("host networking is recorded as exposure")
	}
}

func TestCloudKubernetesMCP(t *testing.T) {
	v := recordsOf(t, importOf(t, recCases[3]), nil)
	v.has(t, "support-agent", "allow cloud:role:no-address @mcp tool internal-mcp")
	var open int
	for _, s := range v.servers {
		if s.Auth == model.AuthNone {
			open++
		}
	}
	if open == 0 {
		t.Error("a kagent remote server without credentials is an unauthenticated MCP server")
	}
}

func TestCloudIDsStable(t *testing.T) {
	for _, c := range recCases {
		imp := importOf(t, c)
		a, b := recordsOf(t, imp, nil), recordsOf(t, imp, nil)
		for n, x := range a.agents {
			if b.agents[n] == nil || b.agents[n].ID != x.ID {
				t.Errorf("%s: %s changed ID", c.p, n)
			}
		}
		other := *imp
		other.Tenant = "other"
		o := recordsOf(t, &other, nil)
		for n, x := range a.agents {
			if o.agents[n] != nil && o.agents[n].ID == x.ID {
				t.Errorf("%s: %s has the same ID for another tenant", c.p, n)
			}
		}
	}
}

func canon(t testing.TB, res Result) string {
	t.Helper()
	var lines []string
	for _, r := range res.Records {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		lines = append(lines, string(b))
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

func TestCloudRecordsOrderIndependent(t *testing.T) {
	for _, c := range recCases {
		files := c.set(t)
		imp, _, err := Read(files, opts(t, c.p, c.acc))
		if err != nil {
			t.Fatal(err)
		}
		want := canon(t, Records(imp, testCatalog(t), nil))
		rev := slices.Clone(imp.Rows.Agents)
		slices.Reverse(rev)
		imp.Rows.Agents = rev
		slices.Reverse(imp.Rows.Grants)
		slices.Reverse(imp.Rows.Tools)
		slices.Reverse(imp.Rows.Secrets)
		if got := canon(t, Records(imp, testCatalog(t), nil)); got != want {
			t.Errorf("%s: the order of rows changes the records", c.p)
		}
		slices.Reverse(files)
		imp2, _, err := Read(files, opts(t, c.p, c.acc))
		if err != nil {
			t.Fatal(err)
		}
		if got := canon(t, Records(imp2, testCatalog(t), nil)); got != want {
			t.Errorf("%s: the order of files changes the records", c.p)
		}
	}
}

func TestCloudSourcesAreEvidence(t *testing.T) {
	for _, c := range recCases {
		res := Records(importOf(t, c), testCatalog(t), nil)
		src := map[model.ID]bool{}
		for _, r := range res.Records {
			if s, ok := r.(*model.Source); ok {
				src[s.ID] = true
				if s.Collector != Collector || !strings.HasPrefix(s.Path.Raw(), string(c.p)+":"+c.acc+"/") {
					t.Errorf("%s: source %+v", c.p, s)
				}
			}
		}
		if len(src) == 0 {
			t.Fatalf("%s: no source records", c.p)
		}
		for _, r := range res.Records {
			if _, ok := r.(*model.Source); ok {
				continue
			}
			for _, e := range r.Evidences() {
				if !src[e.Source] {
					t.Errorf("%s: %s has evidence from a file that is no source", c.p, r.RecordID())
				}
			}
		}
	}
}

func TestCloudSecretsAreCredentialsWithoutValues(t *testing.T) {
	for _, c := range recCases {
		res := Records(importOf(t, c), testCatalog(t), nil)
		creds := 0
		for _, r := range res.Records {
			if cr, ok := r.(*model.Credential); ok {
				creds++
				if cr.Fingerprint == "" || cr.LengthClass == "" || cr.Place != model.PlaceEnvLiteral {
					t.Errorf("%s: credential %+v", c.p, cr)
				}
			}
		}
		b, _ := json.Marshal(res.Records)
		if strings.Contains(string(b), secretValue()) {
			t.Errorf("%s: a secret value reached the records", c.p)
		}
		if creds == 0 && (c.p == AWS || c.p == Azure) {
			t.Errorf("%s: no credential records", c.p)
		}
	}
}

func TestCloudHostileStringsStayOneLine(t *testing.T) {
	imp := importOf(t, recCases[0])
	imp.Rows.Agents[0].OwnerTags = []OwnerTag{{Name: "owner", Value: "a@x.example\n\x1b[31mred\nline", From: "resource"}}
	v := recordsOf(t, imp, nil)
	for _, a := range v.agents {
		if got := mode(a, model.ModeCloudOwner); got != "" && strings.ContainsAny(got, "\x1b\r") {
			t.Errorf("control characters kept in %q", got)
		}
		if got := mode(a, model.ModeCloudOwner); strings.Count(got, "\n") > 0 {
			t.Errorf("a declared value must stay one line: %q", got)
		}
	}
}

func TestCloudWorkloadIdentityLinks(t *testing.T) {
	k := importOf(t, recCases[3])
	role := "arn:aws:iam::123456789012:role/agent-role"
	aws := &Import{Tenant: "acme", Provider: AWS, Account: "123456789012", Rows: Rows{Grants: []Grant{
		{Identity: role, Action: "s3:GetObject", Resource: "arn:aws:s3:::acme-docs/*"},
		{Identity: "arn:aws:iam::123456789012:role/other", Action: "iam:*", Resource: "*"},
	}}}
	v := recordsOf(t, k, NewLinks("acme", aws))
	v.has(t, "irsa-agent", "allow cloud:workload-identity:aws:s3:GetObject @arn:aws:s3:::acme-docs/*")
	v.lacks(t, "irsa-agent", "iam:*")
	if got := mode(v.agents["irsa-agent"], model.ModeCloudLinked); !strings.Contains(got, "aws:123456789012 "+role) {
		t.Errorf("linked identities are listed: %q", got)
	}
	if rules := v.rules("irsa-agent"); slices.Contains(rules, "allow cloud:role:unresolved @"+role) {
		t.Errorf("a linked identity is resolved: %v", rules)
	}
}

func TestCloudWorkloadIdentityNeverCrossesTenants(t *testing.T) {
	k := importOf(t, recCases[3])
	role := "arn:aws:iam::123456789012:role/agent-role"
	foreign := &Import{Tenant: "rival", Provider: AWS, Account: "123456789012", Rows: Rows{Grants: []Grant{{Identity: role, Action: "*", Resource: "*"}}}}
	v := recordsOf(t, k, NewLinks("acme", foreign))
	v.lacks(t, "irsa-agent", "workload-identity")
	v.has(t, "irsa-agent", "allow cloud:role:unresolved @"+role)
	// Links built for another tenant are ignored even when passed to this one.
	v = recordsOf(t, k, NewLinks("rival", foreign))
	v.lacks(t, "irsa-agent", "workload-identity")
}

func TestCloudPartialNeverProvesAbsence(t *testing.T) {
	full := recordsOf(t, importOf(t, recCases[0]), nil).res
	imp := importOf(t, recCases[0])
	imp.Partial = true
	imp.Rows.Agents = slices.DeleteFunc(imp.Rows.Agents, func(a Agent) bool { return a.Name == "ops-agent" })
	part := Records(imp, testCatalog(t), nil)
	merged, msg := Carry(part, full)
	if !strings.Contains(msg, "1 agents") {
		t.Errorf("message %q", msg)
	}
	var carried *model.Agent
	for _, r := range merged.Records {
		if a, ok := r.(*model.Agent); ok && a.Name.Raw() == "ops-agent" {
			carried = a
		}
	}
	if carried == nil || mode(carried, model.ModeCloudCarried) != "true" {
		t.Fatalf("the agent the partial import lacks must stay, marked carried: %+v", carried)
	}
	perms := 0
	for _, r := range merged.Records {
		if p, ok := r.(*model.Permission); ok && p.Context == carried.Contexts[0] {
			perms++
		}
	}
	if perms == 0 {
		t.Error("a carried agent keeps its permissions")
	}
}

func TestCloudPartialKeepsPermissionsAndOwnerOfPresentAgent(t *testing.T) {
	full := recordsOf(t, importOf(t, recCases[0]), nil).res
	imp := importOf(t, recCases[0])
	imp.Partial = true
	for i := range imp.Rows.Grants {
		if imp.Rows.Grants[i].Action == "iam:*" || imp.Rows.Grants[i].Action == "*" {
			imp.Rows.Grants[i].Action = "bedrock:InvokeModel"
		}
	}
	for i := range imp.Rows.Agents {
		imp.Rows.Agents[i].OwnerTags = nil
	}
	merged, _ := Carry(Records(imp, testCatalog(t), nil), full)
	var perm, owner bool
	for _, r := range merged.Records {
		if p, ok := r.(*model.Permission); ok && p.Rule.Raw() == "cloud:role:*" {
			perm = true
		}
		if a, ok := r.(*model.Agent); ok && a.Name.Raw() == "support-bot" && mode(a, model.ModeCloudOwner) != "" {
			owner = true
		}
	}
	if !perm {
		t.Error("a permission the partial import lacks is carried")
	}
	if !owner {
		t.Error("an owner declaration the partial import lacks is carried")
	}
}

func TestCloudFilterKeepsOtherLocationsOut(t *testing.T) {
	imp := importOf(t, recCases[3])
	res := Records(imp, testCatalog(t), nil)
	only := Filter(res, func(loc string) bool { return loc == "team-a" })
	agents := 0
	for _, r := range only.Records {
		switch x := r.(type) {
		case *model.Agent:
			agents++
			if mode(x, model.ModeCloudLocation) != "team-a" {
				t.Errorf("%s is not in team-a", x.Name.Raw())
			}
		case *model.Permission, *model.Context:
		}
	}
	if agents != 2 {
		t.Errorf("want the two team-a agents, got %d", agents)
	}
	ctx := map[model.ID]bool{}
	for _, r := range only.Records {
		if c, ok := r.(*model.Context); ok {
			ctx[c.ID] = true
		}
	}
	for _, r := range only.Records {
		if p, ok := r.(*model.Permission); ok && !ctx[p.Context] {
			t.Error("a permission of a filtered agent stayed")
		}
		if s, ok := r.(*model.McpServer); ok {
			for _, u := range s.UsedBy {
				if !ctx[u] {
					t.Error("a server keeps a user that was filtered out")
				}
			}
		}
	}
}

func TestCloudRulesNeverUseUnknownMarkersAsKnown(t *testing.T) {
	cat := testCatalog(t)
	for _, m := range []string{markerUnlisted, markerUnresolved, markerUnreadable, markerNegated, markerNoAddress} {
		for _, p := range []string{"aws", "azure", "gcp", "kubernetes"} {
			if g := cat.CloudLookup(p, m); g.Known {
				t.Errorf("the catalogue knows the marker %q for %s", m, p)
			}
		}
	}
}
