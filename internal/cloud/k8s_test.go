package cloud

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/parse"
)

const k8sAccount = "0b2c4d6e-1a2b-4c3d-8e9f-a1b2c3d4e5f6"

var k8sAll = []Kind{K8sNamespaces, K8sWorkloads, K8sServiceAccounts, K8sRBAC, K8sNetwork, K8sCustom, K8sPodIdentity}

func k8sOpts(t testing.TB) Options { return opts(t, Kubernetes, k8sAccount) }

func k8sSet(t testing.TB) []File { return fixtures(t, "kubernetes", k8sAll...) }

func k8sRead(t testing.TB, files []File) (*Import, []string) { return readOK(t, files, k8sOpts(t)) }

func k8sReadErr(t testing.TB, files []File) error {
	t.Helper()
	_, _, err := Read(files, k8sOpts(t))
	if err == nil {
		t.Fatal("the set was accepted")
	}
	return err
}

func (imp *Import) endpointOf(res string) *Endpoint {
	for i := range imp.Rows.Endpoints {
		if strings.HasSuffix(imp.Rows.Endpoints[i].Agent, res) {
			return &imp.Rows.Endpoints[i]
		}
	}
	return nil
}

func (a *Agent) identity(id string) *Identity {
	for i := range a.Identities {
		if a.Identities[i].ID == id {
			return &a.Identities[i]
		}
	}
	return nil
}

func (imp *Import) hasRuleNotEvaluated(rule string) bool {
	return slices.ContainsFunc(imp.RulesNotEvaluated, func(n NotEvaluated) bool { return n.Rule == rule })
}

func TestK8sReadsTheSet(t *testing.T) {
	imp, notices := k8sRead(t, k8sSet(t))
	if imp.Provider != Kubernetes || imp.Account != k8sAccount || imp.Partial || len(imp.Files) != len(k8sAll) {
		t.Fatalf("%+v", imp)
	}
	if !slices.Equal(imp.Locations, []string{"agents", "default", "ghost", "kube-system", "team-a"}) {
		t.Errorf("locations %v", imp.Locations)
	}
	n := imp.agent("agents/Deployment/n8n")
	if n == nil || n.Type != TypeWorkload || n.WorkloadKind != "Deployment" || n.Namespace != "agents" || n.Location != "agents" || n.Name != "n8n" || n.State != StateEnabled {
		t.Fatalf("n8n: %+v", n)
	}
	if !slices.Equal(n.SecretRefs, []string{"n8n-key", "n8n-extra"}) || !slices.Equal(n.EnvNames, []string{"N8N_HOST", "N8N_ENCRYPTION_KEY"}) {
		t.Errorf("n8n refs %v %v", n.SecretRefs, n.EnvNames)
	}
	if !strings.HasPrefix(n.Images[0], "docker.io/n8nio/n8n@sha256:") || len(n.Images[0]) != len("docker.io/n8nio/n8n@sha256:")+64 {
		t.Errorf("the image is not kept as written: %v", n.Images)
	}
	if len(n.OwnerTags) != 1 || n.OwnerTags[0].From != "resource" || n.OwnerTags[0].Value != "carol@example.com" {
		t.Errorf("owner tags %+v", n.OwnerTags)
	}
	if s := imp.agent("secrets-ns"); s.Repo != "orders-agent" || !slices.Equal(s.SecretRefs, []string{"orders-token"}) {
		t.Errorf("repo or secret refs: %+v", s)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "name no cluster") {
		t.Errorf("no statement about missing cluster: %v", notices)
	}
	for _, c := range imp.Rows.Creators {
		t.Errorf("creator %+v", c)
	}
}

func TestK8sOrderIndependent(t *testing.T) {
	a, _ := k8sRead(t, k8sSet(t))
	files := k8sSet(t)
	slices.Reverse(files)
	b, _ := k8sRead(t, files)
	if !equalImports(a, b) {
		t.Error("the order of files changed the import")
	}
}

func TestK8sWrongClusterRefused(t *testing.T) {
	other := "00000000-0000-4000-8000-000000000999"
	err := k8sReadErr(t, replace(t, k8sSet(t), K8sNamespaces, k8sAccount, other))
	refusedWith(t, err, CodeAccount)
	// A kube-system namespace that is not the first item is still checked.
	o := k8sOpts(t)
	o.Account = other
	_, _, err = Read(k8sSet(t), o)
	refusedWith(t, err, CodeAccount)
	// Two namespaces files that disagree.
	extra := file(K8sNamespaces, `{"kind":"Namespace","metadata":{"name":"kube-system","uid":"`+other+`"}}`)
	refusedWith(t, k8sReadErr(t, append(k8sSet(t), extra)), CodeAccount)
	// No kube-system namespace, or one with no uid: the cluster cannot be checked.
	refusedWith(t, k8sReadErr(t, replace(t, k8sSet(t), K8sNamespaces, `"name":"kube-system"`, `"name":"kube-public"`)), CodeMissingField)
	refusedWith(t, k8sReadErr(t, replace(t, k8sSet(t), K8sNamespaces, `"name":"kube-system","uid":"`+k8sAccount+`"`, `"name":"kube-system"`)), CodeMissingField)
}

func TestK8sLastAppliedNeverStored(t *testing.T) {
	secret := secretValue()
	files := k8sSet(t)
	// Only the last-applied annotations hold the secret once the plain value is gone.
	files = replace(t, files, K8sWorkloads, `"value":"`+secret+`"`, `"value":""`)
	if n := bytes.Count(files[1].Data, []byte(secret)) + bytes.Count(files[0].Data, []byte(secret)) + bytes.Count(files[2].Data, []byte(secret)); n == 0 {
		t.Fatal("the fixture has no last-applied annotation with the secret")
	}
	imp, notices := k8sRead(t, files)
	raw := stored(t, provCase{}, imp)
	for _, part := range []string{secret, secret[:12], secret[len(secret)-12:]} {
		if bytes.Contains(raw, []byte(part)) || strings.Contains(strings.Join(notices, "\n"), part) {
			t.Error("part of the secret is in the stored import or the notices")
		}
	}
	if len(imp.Rows.Secrets) != 0 {
		t.Errorf("a secret row came from somewhere: %+v", imp.Rows.Secrets)
	}
	if strings.Contains(string(raw), lastApplied) {
		t.Error("the annotation name is in the stored import")
	}
}

func TestK8sTagsSkipLastApplied(t *testing.T) {
	doc := `{"labels":{"owner":"a@example.com"},"annotations":{"` + lastApplied + `":"{\"owner\":\"x\"}","contact":"b@example.com","n":null,"bad":5}}`
	f := &fileData{seen: map[node]bool{}, used: map[node]bool{}}
	res := parse.Parse(parse.JSON, []byte(doc), parse.Limits{MaxBytes: len(doc) + 1, MaxNodes: 100, MaxString: MaxString})
	c := f.cur()
	got := c.k8sTags(res.Tree.Root)
	want := []pair{{"owner", "a@example.com"}, {"contact", "b@example.com"}}
	if !slices.Equal(got, want) {
		t.Errorf("tags %v", got)
	}
	if !slices.Equal(c.bad, []string{"annotations"}) {
		t.Errorf("unreadable %v", c.bad)
	}
}

func TestK8sOwnedPodSkippedOnlyWithOwner(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	for _, gone := range []string{"agents/ReplicaSet/owned-demo-7d9f", "agents/Pod/owned-demo-7d9f-abcde", "agents/Job/nightly-29000", "agents/Pod/nightly-29000-xyz12"} {
		if imp.agent(gone) != nil {
			t.Errorf("%s stands for an examined owner and is listed", gone)
		}
	}
	for _, kept := range []string{"agents/Deployment/owned-demo", "agents/CronJob/nightly", "agents/Pod/orphan-pod", "agents/Pod/rollout-pod", "agents/Pod/loop-a", "agents/ReplicaSet/loop-b"} {
		if imp.agent(kept) == nil {
			t.Errorf("%s was left out", kept)
		}
	}
	// A deployment is examined whoever owns it: the kagent agent that made it is a record of its own.
	if imp.agent("agents/Deployment/owned-demo") == nil || imp.agent("agents/Agent/support-agent") == nil {
		t.Error("a deployment owned by an agent was left out")
	}
	// A pod whose owner reference names another uid than the object in the export is an orphan.
	files := replace(t, k8sSet(t), K8sWorkloads, `"name":"owned-demo-7d9f","uid":"rs-owned-demo"`, `"name":"owned-demo-7d9f","uid":"rs-other"`)
	imp, _ = k8sRead(t, files)
	if imp.agent("agents/Pod/owned-demo-7d9f-abcde") == nil {
		t.Error("a pod of an owner with another uid was skipped")
	}
	if imp.agent("agents/ReplicaSet/owned-demo-7d9f") != nil {
		t.Error("the replica set of the examined deployment was listed")
	}
	// An owner that is not in the export leaves the pod examined.
	files = replace(t, k8sSet(t), K8sWorkloads, `"kind":"Deployment","name":"owned-demo"`, `"kind":"Deployment","name":"owned-demo-gone"`)
	imp, _ = k8sRead(t, files)
	if imp.agent("agents/ReplicaSet/owned-demo-7d9f") == nil || imp.agent("agents/Pod/owned-demo-7d9f-abcde") != nil {
		t.Error("a replica set of an owner outside the export is examined, and its pod is skipped")
	}
}

func TestK8sOwnerLoopsAreBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"kind":"List","items":[`)
	const n = 3000
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"kind":"Pod","metadata":{"name":"p%d","namespace":"agents","ownerReferences":[{"kind":"Pod","name":"p%d"},{"kind":"Pod","name":"p%d"},{"kind":"Pod","name":"p%d"}]},"spec":{"containers":[{"name":"c","image":"n8nio/n8n"}]}}`,
			i, (i+1)%n, i, (i+7)%n)
	}
	b.WriteString(`]}`)
	files := replace(t, k8sSet(t), K8sWorkloads, string(k8sSet(t)[1].Data), b.String())
	imp, _ := k8sRead(t, files)
	if len(imp.Rows.Agents) < n {
		t.Errorf("the objects of a loop were not all examined: %d agents", len(imp.Rows.Agents))
	}
}

func TestK8sUnmountedToken(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	for _, c := range []struct{ res, id string }{{"unmounted-admin", "agents/admin-sa"}, {"unmounted-by-sa", "agents/sa-off"}} {
		a := imp.agent("Deployment/" + c.res)
		id := a.identity(c.id)
		if id == nil || id.Mounted != No || id.Resolved != Yes {
			t.Errorf("%s: %+v", c.res, a.Identities)
		}
		if g := imp.grantsOf(c.id); len(g) != 0 {
			t.Errorf("%s has grants without a token: %+v", c.res, g)
		}
	}
	// The same binding with a mounted token is administrator-wide.
	n8n := imp.agent("Deployment/n8n").identity("agents/n8n-sa")
	if n8n.Mounted != Yes || !hasGrant(imp.grantsOf("agents/n8n-sa"), "* *", "cluster") {
		t.Errorf("a mounted token bound to cluster-admin: %+v %+v", n8n, imp.grantsOf("agents/n8n-sa"))
	}
	// A projected token volume mounts the token whatever the pod setting says.
	if id := imp.agent("Deployment/projected-admin").identity("agents/projected-sa"); id.Mounted != Yes || !hasGrant(imp.grantsOf("agents/projected-sa"), "* *", "cluster") {
		t.Errorf("projected: %+v", id)
	}
	// The pod setting wins over the account's.
	files := replace(t, k8sSet(t), K8sWorkloads, `"serviceAccountName":"sa-off"`, `"serviceAccountName":"sa-off","automountServiceAccountToken":true`)
	imp, _ = k8sRead(t, files)
	if id := imp.agent("Deployment/unmounted-by-sa").identity("agents/sa-off"); id.Mounted != Yes || !hasGrant(imp.grantsOf("agents/sa-off"), "* *", "cluster") {
		t.Errorf("pod setting: %+v", id)
	}
	// Without the accounts file the setting of the account is not known: the token is read as mounted, and the row says unknown.
	imp, _ = k8sRead(t, without(k8sSet(t), K8sServiceAccounts))
	if id := imp.agent("Deployment/unmounted-by-sa").identity("agents/sa-off"); id.Mounted != Unknown || !hasGrant(imp.grantsOf("agents/sa-off"), "* *", "cluster") {
		t.Errorf("no accounts file: %+v", id)
	}
	if id := imp.agent("Deployment/unmounted-admin").identity("agents/admin-sa"); id.Mounted != No {
		t.Errorf("the pod says no even without the accounts file: %+v", id)
	}
}

func TestK8sAdministratorGrants(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	// Positive: cluster-admin is read as everything on the cluster although the export has no such role.
	if !hasGrant(imp.grantsOf("agents/n8n-sa"), "* *", "cluster") {
		t.Error("cluster-admin is not read as * *")
	}
	// A RoleBinding to cluster-admin is limited to its namespace.
	if g := imp.grantsOf("agents/ns-admin-sa"); !hasGrant(g, "* *", "namespace/agents") || hasGrant(g, "* *", "cluster") {
		t.Errorf("namespaced binding: %+v", g)
	}
	// A privileged container is a grant of its own, once per account.
	p := imp.grantsOf("agents/priv-sa")
	n := 0
	for _, g := range p {
		if g.Action == "pod.privileged" {
			n++
			if g.Resource != "namespace/agents" {
				t.Errorf("%+v", g)
			}
		}
	}
	if n != 1 {
		t.Errorf("privileged grants: %d", n)
	}
	if hasGrant(imp.grantsOf("agents/plain-sa"), "pod.privileged", "") {
		t.Error("privileged: false gives a grant")
	}
	// Negative: edit in one namespace has no wildcard and no administrator verb.
	for _, g := range imp.grantsOf("agents/lc-sa") {
		if strings.Contains(g.Action, "*") || g.Resource == "cluster" && g.Policy != "ClusterRole/basic-user" {
			t.Errorf("edit gives %+v", g)
		}
	}
	if !hasGrant(imp.grantsOf("agents/lc-sa"), "create deployments", "namespace/agents") {
		t.Error("the grants of edit are missing")
	}
	// Administrator verbs are kept as written, through the namespace group.
	for _, v := range []string{"escalate", "bind", "impersonate"} {
		if !hasGrant(imp.grantsOf("team-a/team-sa"), v+" clusterroles", "cluster") {
			t.Errorf("%s is missing", v)
		}
	}
	if hasGrant(imp.grantsOf("agents/default"), "escalate clusterroles", "") {
		t.Error("a group of another namespace gave grants")
	}
}

func TestK8sSecretGrants(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	if g := imp.grantsOf("agents/secrets-cluster-sa"); !hasGrant(g, "list secrets", "cluster") {
		t.Errorf("list on secrets cluster-wide: %+v", g)
	}
	if g := imp.grantsOf("agents/secrets-ns-sa"); !hasGrant(g, "list secrets", "namespace/agents") {
		t.Errorf("list on secrets in a namespace: %+v", g)
	}
	// Negative: get on one secret named in resourceNames carries the names.
	one := imp.grantsOf("agents/secrets-one-sa")
	if !hasGrant(one, "get secrets", "namespace/agents#agent-token,bot-token") {
		t.Errorf("names are not on the grant: %+v", one)
	}
	if hasGrant(one, "get secrets", "namespace/agents") || hasGrant(one, "list secrets", "") {
		t.Errorf("a grant on named secrets reads as all: %+v", one)
	}
}

func TestK8sResourceNamesAreBounded(t *testing.T) {
	st := &k8sState{}
	long := strings.Repeat("n", 20000)
	got := st.namesSuffix([]string{long + "a", long + "b", long + "c", long + "a"})
	if len(got) > MaxString || !strings.HasPrefix(got, "#"+long+"a") || st.cutNames != 2 {
		t.Errorf("%d bytes, %d names cut", len(got), st.cutNames)
	}
	if got := st.namesSuffix([]string{"b", "a", "b"}); got != "#a,b" {
		t.Errorf("%q", got)
	}
	if st.namesSuffix(nil) != "" {
		t.Error("no names, no suffix")
	}
}

func TestK8sUnresolvedRoleKept(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	a := imp.agent("Deployment/missing-role")
	if a == nil || a.identity("agents/vanished-sa").Resolved != No {
		t.Fatalf("%+v", a)
	}
	if imp.agent("Deployment/n8n").identity("agents/n8n-sa").Resolved != Yes {
		t.Error("an account whose roles are all known is unresolved")
	}
	imp, _ = k8sRead(t, without(k8sSet(t), K8sRBAC))
	if id := imp.agent("Deployment/n8n").identity("agents/n8n-sa"); id.Resolved != Unknown || len(imp.Rows.Grants) != 1 {
		t.Errorf("without k8s-rbac: %+v %d grants", id, len(imp.Rows.Grants))
	}
}

func TestK8sRulesNotEvaluated(t *testing.T) {
	imp, notices := k8sRead(t, k8sSet(t))
	if len(imp.RulesNotEvaluated) != 1 || !imp.hasRuleNotEvaluated("MS-084") {
		t.Errorf("full set: %+v", imp.RulesNotEvaluated)
	}
	for _, c := range []struct {
		drop []Kind
		want []string
	}{
		{[]Kind{K8sRBAC}, []string{"MS-083", "MS-085", "MS-084"}},
		{[]Kind{K8sNetwork}, []string{"MS-090", "MS-084"}},
		{[]Kind{K8sCustom}, []string{"MS-022", "MS-023", "MS-084"}},
		{[]Kind{K8sServiceAccounts, K8sPodIdentity}, []string{"MS-084"}},
	} {
		imp, notices = k8sRead(t, without(k8sSet(t), c.drop...))
		var got []string
		for _, n := range imp.RulesNotEvaluated {
			got = append(got, n.Rule)
		}
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("without %v: %v", c.drop, got)
		}
	}
	_ = notices
	imp, _ = k8sRead(t, without(k8sSet(t), K8sNetwork))
	if len(imp.Rows.Endpoints) != 0 {
		t.Error("endpoints without a network file")
	}
}

func TestK8sExposure(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	want := map[string]string{
		"openclaw-public": "public", "openclaw-nodeport": "public", "openclaw-ingress": "public",
		"openclaw-internal": "cluster", "n8n": "cluster",
	}
	for name, exp := range want {
		e := imp.endpointOf("Deployment/" + name)
		if e == nil || e.Exposure != exp || e.Authentication != AuthUnknown {
			t.Errorf("%s: %+v", name, e)
		}
	}
	// No Service selects it: no row, and nothing says it is open.
	if e := imp.endpointOf("openclaw-noservice"); e != nil {
		t.Errorf("%+v", e)
	}
	if len(imp.Rows.Endpoints) != len(want) {
		t.Errorf("%d endpoints: %+v", len(imp.Rows.Endpoints), imp.Rows.Endpoints)
	}
	// A Service of another namespace never selects it.
	files := replace(t, k8sSet(t), K8sNetwork, `"name":"openclaw-lb","namespace":"agents"`, `"name":"openclaw-lb","namespace":"default"`)
	imp, _ = k8sRead(t, files)
	if imp.endpointOf("openclaw-public") != nil {
		t.Error("a Service selected a workload of another namespace")
	}
	// Without the Ingress the ClusterIP Service keeps the workload inside the cluster.
	files = replace(t, k8sSet(t), K8sNetwork, `"name":"openclaw-ing","port"`, `"name":"other","port"`)
	imp, _ = k8sRead(t, files)
	if e := imp.endpointOf("openclaw-ingress"); e == nil || e.Exposure != "cluster" {
		t.Errorf("%+v", e)
	}
	// The Ingress of the older API names its Service in serviceName.
	files = replace(t, k8sSet(t), K8sNetwork, `"backend":{"service":{"name":"openclaw-ing","port":{"number":80}}}`, `"backend":{"serviceName":"openclaw-ing"}`)
	imp, _ = k8sRead(t, files)
	if e := imp.endpointOf("openclaw-ingress"); e == nil || e.Exposure != "public" {
		t.Errorf("%+v", e)
	}
	// A type of another kind is read as the riskier one.
	files = replace(t, k8sSet(t), K8sNetwork, `"type":"ClusterIP"`, `"type":5`)
	imp, _ = k8sRead(t, files)
	if e := imp.endpointOf("Deployment/n8n"); e == nil || e.Exposure != "public" {
		t.Errorf("%+v", e)
	}
	// host network is on the agent.
	if a := imp.agent("DaemonSet/node-agent"); a.HostNetwork != Yes || imp.agent("Deployment/n8n").HostNetwork != No {
		t.Errorf("host network: %v %v", a.HostNetwork, imp.agent("Deployment/n8n").HostNetwork)
	}
}

func TestK8sSelectorWorkIsBounded(t *testing.T) {
	old := maxSelectorWork
	maxSelectorWork = 10
	defer func() { maxSelectorWork = old }()
	err := k8sReadErr(t, k8sSet(t))
	refusedWith(t, err, CodeTooLarge)
	if !strings.Contains(err.Error(), "10") {
		t.Errorf("the refusal gives no count: %v", err)
	}
}

func TestK8sAgentsByImageSignalAndLink(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	for _, c := range []struct {
		res    string
		signal string
	}{
		{"Deployment/langchain-worker", "env:langchain"}, {"Deployment/langgraph-cmd", "word:langchain"}, {"Deployment/secrets-cluster", "env:crewai"},
		{"Deployment/n8n", "word:n8n"}, {"CronJob/nightly", "word:langchain"},
	} {
		if a := imp.agent(c.res); a == nil || !slices.Contains(a.Signals, c.signal) {
			t.Errorf("%s: %+v", c.res, a)
		}
	}
	// The command is matched and never stored.
	raw := stored(t, provCase{}, imp)
	for _, arg := range []string{"--port=8123", "langgraph.cli", "8123"} {
		if bytes.Contains(raw, []byte(arg)) {
			t.Errorf("command text %q is stored", arg)
		}
	}
	// A framework command given by path or as an option value is a signal.
	files := replace(t, k8sSet(t), K8sWorkloads, `"command":["python","-m","langgraph.cli"],"args":["dev","--port=8123"]`, `"command":["/opt/venv/bin/openai-agents"],"args":["--entry=x"]`)
	imp, _ = k8sRead(t, files)
	if a := imp.agent("Deployment/langgraph-cmd"); !slices.Contains(a.Signals, "word:openai-agents") {
		t.Errorf("%+v", a.Signals)
	}
	// By repository link, with no signal or known image.
	if a := imp.agent("Deployment/secrets-ns"); a.Repo != "orders-agent" || len(a.Signals) != 0 {
		t.Errorf("%+v", a)
	}
	// Annotations of the namespace give a repository when the workload names none.
	if a := imp.agent("team-a/Deployment/team-other"); a.Repo != "team-a-repo" {
		t.Errorf("%+v", a)
	}
}

func TestK8sModelKeyAloneNotAnAgent(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	a := imp.agent("Deployment/model-key-only")
	if a == nil || !slices.Equal(a.EnvNames, []string{"OPENAI_API_KEY"}) || len(a.Signals) != 0 || a.Repo != "" {
		t.Fatalf("%+v", a)
	}
	for _, img := range a.Images {
		if _, ok := testCatalog(t).MatchImage(img); ok {
			t.Errorf("the image %s is in the catalogue", img)
		}
	}
	var s *Secret
	for i := range imp.Rows.Secrets {
		if imp.Rows.Secrets[i].Agent == a.Resource {
			s = &imp.Rows.Secrets[i]
		}
	}
	if s == nil || s.KeyName != "OPENAI_API_KEY" || s.Fingerprint == "" {
		t.Errorf("%+v", s)
	}
}

func TestK8sKagentAndSandbox(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	for _, c := range []struct{ res, kind string }{{"Agent/support-agent", "Agent"}, {"Agent/byo-agent", "Agent"}, {"SandboxAgent/sbx-agent", "SandboxAgent"},
		{"Sandbox/code-box", "Sandbox"}, {"SandboxTemplate/box-template", "SandboxTemplate"}} {
		if a := imp.agent(c.res); a == nil || a.Type != TypeCustomAgent || a.WorkloadKind != c.kind {
			t.Errorf("%s: %+v", c.res, a)
		}
	}
	for _, not := range []string{"RemoteMCPServer/docs-mcp", "ModelConfig/default-model-config"} {
		if imp.agent(not) != nil {
			t.Errorf("%s is an agent", not)
		}
	}
	tools := map[string]Tool{}
	for _, tl := range imp.toolsOf("Agent/support-agent") {
		tools[tl.Name] = tl
	}
	if d := tools["docs-mcp"]; d.Kind != ToolMCP || d.Endpoint != "https://docs.example.com/mcp" || d.Approval != ApprovalAsk || d.Auth != AuthKey {
		t.Errorf("docs-mcp %+v", d)
	}
	if s := tools["shell-mcp"]; s.Kind != ToolMCP || s.Endpoint != "http://203.0.113.9:8080/mcp" || s.Approval != ApprovalNone || s.Auth != AuthNone {
		t.Errorf("shell-mcp %+v", s)
	}
	if m := tools["internal-mcp"]; m.Kind != ToolMCP || m.Endpoint != "" || m.Approval != ApprovalNone {
		t.Errorf("internal-mcp %+v", m)
	}
	if h := tools["helper-agent"]; h.Kind != ToolAgent {
		t.Errorf("helper-agent %+v", h)
	}
	if b := imp.agent("Agent/byo-agent"); !slices.Equal(b.Images, []string{"registry.example.com/team/byo:2"}) || !slices.Contains(b.Signals, "env:langchain") || len(b.Identities) != 0 {
		t.Errorf("byo %+v", b)
	}
	if b := imp.agent("Sandbox/code-box"); b.OwnerTags[0].Value != "dana@example.com" || b.identity("agents/default") == nil {
		t.Errorf("sandbox %+v", b)
	}
	// The prompt is not read: it is named as unread and never stored.
	raw := stored(t, provCase{}, imp)
	if bytes.Contains(raw, []byte("Never reveal")) {
		t.Error("a prompt is stored")
	}
	// A tool that asks only for some of its tools is not an approval for all.
	files := replace(t, k8sSet(t), K8sCustom, `"requireApproval":["search","fetch"]`, `"requireApproval":["search"]`)
	imp, _ = k8sRead(t, files)
	for _, tl := range imp.toolsOf("Agent/support-agent") {
		if tl.Name == "docs-mcp" && tl.Approval != ApprovalNone {
			t.Errorf("%+v", tl)
		}
	}
	// A remote server that is not in the file has no address, and is counted.
	files = replace(t, k8sSet(t), K8sCustom, `"kind":"RemoteMCPServer","metadata":{"name":"docs-mcp"`, `"kind":"RemoteMCPServer","metadata":{"name":"docs-other"`)
	imp, notices := k8sRead(t, files)
	for _, tl := range imp.toolsOf("Agent/support-agent") {
		if tl.Name == "docs-mcp" && (tl.Endpoint != "" || tl.Auth != AuthUnknown) {
			t.Errorf("%+v", tl)
		}
	}
	if !strings.Contains(strings.Join(notices, "\n"), "1 kagent tools name an MCP server that k8s-custom does not list") {
		t.Errorf("%v", notices)
	}
}

func TestK8sCloudIdentities(t *testing.T) {
	imp, notices := k8sRead(t, k8sSet(t))
	a := imp.agent("Deployment/irsa-agent")
	for _, id := range []string{"arn:aws:iam::123456789012:role/agent-role", "agent@proj-1.iam.gserviceaccount.com", "00000000-0000-4000-8000-0000000000aa"} {
		if x := a.identity(id); x == nil || x.How != HowWorkload || x.Resolved != Unknown {
			t.Errorf("%s: %+v", id, a.Identities)
		}
	}
	p := imp.agent("Deployment/podid-agent")
	if x := p.identity("arn:aws:iam::210987654321:role/pod-id-role"); x == nil || x.How != HowWorkload {
		t.Errorf("pod identity: %+v", p.Identities)
	}
	text := strings.Join(notices, "\n")
	if !strings.Contains(text, "the account of an EKS pod identity role is not checked against --account here; it must be in cloud_accounts for its import") || !strings.Contains(text, "210987654321") {
		t.Errorf("%v", notices)
	}
	// A role that is not an ARN is flagged, and its text is not an identity.
	files := replace(t, k8sSet(t), K8sPodIdentity, `"roleArn":"arn:aws:iam::210987654321:role/pod-id-role"`, `"roleArn":"not-an-arn"`)
	imp, _ = k8sRead(t, files)
	if p := imp.agent("Deployment/podid-agent"); len(p.Identities) != 1 {
		t.Errorf("%+v", p.Identities)
	}
}

func TestK8sUnlistedNamespaceNoted(t *testing.T) {
	_, notices := k8sRead(t, k8sSet(t))
	if !strings.Contains(strings.Join(notices, "\n"), "1 objects are in a namespace that k8s-namespaces does not list") {
		t.Errorf("%v", notices)
	}
	imp, _ := k8sRead(t, k8sSet(t))
	if imp.agent("ghost/Deployment/ghost-agent") == nil || !slices.Contains(imp.Locations, "ghost") {
		t.Error("the workload or its location is missing")
	}
}

func TestK8sOwnersOfWorkloadThenNamespace(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	tags := imp.agent("team-a/Deployment/team-app").OwnerTags
	if len(tags) != 2 || tags[0].From != "resource" || tags[0].Value != "bo@example.com" || tags[1].From != "namespace" || tags[1].Name != "muster-owner" {
		t.Errorf("%+v", tags)
	}
	var many strings.Builder
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&many, `"%sowner":"p%d@example.com",`, strings.Repeat(" ", i), i)
	}
	files := replace(t, k8sSet(t), K8sWorkloads, `"labels":{"app":"team-app"}`, `"labels":{`+many.String()+`"app":"team-app"}`)
	imp, notices := k8sRead(t, files)
	if n := len(imp.agent("team-a/Deployment/team-app").OwnerTags); n != 100 {
		t.Errorf("%d owner tags", n)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "beyond the limit of one agent") {
		t.Errorf("%v", notices)
	}
	if _, err := roundTrip(t, imp); err != nil {
		t.Error(err)
	}
}

func roundTrip(t testing.TB, imp *Import) (*Import, error) {
	gz, _, err := Encode(imp, testEngine(t), testKey(t))
	if err != nil {
		return nil, err
	}
	return Decode(gz)
}

func TestK8sSecretInRepoLinkRedacted(t *testing.T) {
	secret := secretValue()
	files := replace(t, k8sSet(t), K8sWorkloads, `"muster-repo":"orders-agent"`, `"muster-repo":"`+secret+`"`)
	imp, _ := k8sRead(t, files)
	if bytes.Contains(stored(t, provCase{}, imp), []byte(secret)) {
		t.Error("a secret in a link annotation is stored")
	}
}

func TestK8sPartialMarkers(t *testing.T) {
	read := func(files []File) (*Import, error) {
		_, _, err := Read(files, k8sOpts(t))
		o := k8sOpts(t)
		o.Partial = true
		imp, _, err2 := Read(files, o)
		if err2 != nil {
			t.Fatalf("--partial: %v", err2)
		}
		return imp, err
	}
	for name, meta := range map[string]string{"continue": `"continue":"tok"`, "remaining": `"remainingItemCount":12`, "remaining as text": `"remainingItemCount":"12"`, "continue of another kind": `"continue":5`, "continue as bool": `"continue":true`, "continue as list": `"continue":["x"]`, "remaining as map": `"remainingItemCount":{}`} {
		files := replace(t, k8sSet(t), K8sWorkloads, `"resourceVersion":"list-123"`, meta)
		imp, err := read(files)
		refusedWith(t, err, CodePartial)
		if !imp.Partial {
			t.Errorf("%s: not partial", name)
		}
	}
	for name, meta := range map[string]string{"empty continue": `"continue":""`, "zero remaining": `"remainingItemCount":0`} {
		files := replace(t, k8sSet(t), K8sWorkloads, `"resourceVersion":"list-123"`, meta)
		if _, err := read(files); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A later page of the same kind closes the chain; the next marker opens it again.
	page2 := file(K8sWorkloads, `{"kind":"List","items":[],"metadata":{}}`)
	files := append(replace(t, k8sSet(t), K8sWorkloads, `"resourceVersion":"list-123"`, `"continue":"tok"`), page2)
	if _, err := read(files); err != nil {
		t.Errorf("closed chain: %v", err)
	}
	page2 = file(K8sWorkloads, `{"kind":"List","items":[],"metadata":{"continue":"more"}}`)
	files = append(replace(t, k8sSet(t), K8sWorkloads, `"resourceVersion":"list-123"`, `"continue":"tok"`), page2)
	_, err := read(files)
	refusedWith(t, err, CodePartial)
	// Pod identity lists have their own marker.
	files = replace(t, k8sSet(t), K8sPodIdentity, `{"associations":[`, `{"nextToken":"x","associations":[`)
	_, err = read(files)
	refusedWith(t, err, CodePartial)
	// Every kind is checked.
	for _, k := range []Kind{K8sNamespaces, K8sRBAC, K8sNetwork, K8sCustom, K8sServiceAccounts} {
		files := replace(t, k8sSet(t), k, `"resourceVersion":"list-123"`, `"continue":"tok"`)
		_, err := read(files)
		refusedWith(t, err, CodePartial)
	}
}

func TestK8sFileShapes(t *testing.T) {
	// One object alone, and a typed list whose items name no kind.
	one := file(K8sWorkloads, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"solo","namespace":"agents"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"n8nio/n8n"}]}}}}`)
	typed := file(K8sWorkloads, `{"kind":"DaemonSetList","items":[{"metadata":{"name":"typed","namespace":"agents"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"letta/letta"}]}}}}]}`)
	files := append(without(k8sSet(t), K8sWorkloads), one, typed)
	imp, _ := k8sRead(t, files)
	if imp.agent("Deployment/solo") == nil || imp.agent("DaemonSet/typed") == nil {
		t.Errorf("%+v", imp.Rows.Agents)
	}
	// Something that is not a workload kind is counted and not read; a member of another kind never hides the element.
	odd := file(K8sWorkloads, `{"kind":"List","items":[{"kind":"Service","metadata":{"name":"s","namespace":"agents"}},{"kind":"Pod","metadata":{"name":5,"namespace":"agents"}},
		{"kind":"Pod","metadata":{"name":"a/b","namespace":"agents"}},{"kind":"Pod","metadata":{"name":"`+strings.Repeat("n", 254)+`","namespace":"agents"}},{"kind":"Pod","metadata":{"name":"a\nb","namespace":"agents"}},7,{"kind":"Pod","metadata":{"name":"ok","namespace":"agents","labels":{"a":1},"annotations":"x"},"spec":{"containers":"c","hostNetwork":"yes"}}]}`)
	imp, notices := k8sRead(t, append(without(k8sSet(t), K8sWorkloads), odd))
	text := strings.Join(notices, "\n")
	if !strings.Contains(text, "1 objects are of a kind that their file does not hold") || !strings.Contains(text, "5 k8s-workloads elements had no identifier") {
		t.Errorf("%v", notices)
	}
	a := imp.agent("Pod/ok")
	if a == nil || a.HostNetwork != Unknown || !slices.Contains(a.Unreadable, "labels") || !slices.Contains(a.Unreadable, "annotations") || !slices.Contains(a.Unreadable, "containers") {
		t.Errorf("%+v", a)
	}
	// An object of another kind in the namespaces file is not a namespace.
	ns := file(K8sNamespaces, `{"items":[{"kind":"Namespace","metadata":{"name":"kube-system","uid":"`+k8sAccount+`"}},{"kind":"ServiceAccount","metadata":{"name":"stray","namespace":"x"}}]}`)
	imp, notices = k8sRead(t, append(without(k8sSet(t), K8sNamespaces), ns))
	if slices.Contains(imp.Locations, "stray") || !strings.Contains(strings.Join(notices, "\n"), "1 objects are of a kind that their file does not hold") {
		t.Errorf("%v %v", imp.Locations, notices)
	}
	// An error answer and a file with no kind in any element are refused.
	status := `{"kind":"Status","apiVersion":"v1","status":"Failure","message":"forbidden","reason":"Forbidden","code":403}`
	for _, k := range k8sAll {
		files := append(without(k8sSet(t), k), file(k, status))
		refusedWith(t, k8sReadErr(t, files), CodeNotExport)
		files = append(without(k8sSet(t), k), file(k, `{"items":[{"foo":1}]}`))
		refusedWith(t, k8sReadErr(t, files), CodeMissingField)
	}
}

func TestK8sDuplicateObjectsJoined(t *testing.T) {
	cron := func(suspend bool) string {
		return fmt.Sprintf(`{"kind":"CronJob","metadata":{"name":"dup","namespace":"agents","labels":{"owner":"a@example.com"}},"spec":{"suspend":%v,"jobTemplate":{"spec":{"template":{"spec":{"serviceAccountName":"sa%v","containers":[{"name":"c","image":"img-%v"}]}}}}}}`, suspend, suspend, suspend)
	}
	set := func(a, b bool) []File {
		return append(without(k8sSet(t), K8sWorkloads), file(K8sWorkloads, `{"items":[`+cron(a)+`]}`), file(K8sWorkloads, `{"items":[`+cron(b)+`]}`))
	}
	imp, _ := k8sRead(t, set(true, false))
	n := 0
	var a *Agent
	for i := range imp.Rows.Agents {
		if strings.HasSuffix(imp.Rows.Agents[i].Resource, "CronJob/dup") {
			n++
			a = &imp.Rows.Agents[i]
		}
	}
	if n != 1 || a.State != StateEnabled || len(a.Images) != 2 || len(a.Identities) != 2 || len(a.OwnerTags) != 1 {
		t.Errorf("%d rows, %+v", n, a)
	}
	both := set(true, true)
	both[len(both)-1].Data = append(both[len(both)-1].Data, ' ')
	imp, _ = k8sRead(t, both)
	if a := imp.agent("CronJob/dup"); a.State != StateDisabled {
		t.Errorf("%+v", a)
	}
}

func TestK8sRoleExpansionIsBounded(t *testing.T) {
	var verbs strings.Builder
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&verbs, `"v%d",`, i)
	}
	vs := strings.TrimSuffix(verbs.String(), ",")
	role := `{"kind":"ClusterRole","metadata":{"name":"big"},"rules":[{"verbs":[` + vs + `],"resources":[` + vs + `]}]}`
	bind := `{"kind":"ClusterRoleBinding","metadata":{"name":"bb"},"roleRef":{"kind":"ClusterRole","name":"big"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}`
	files := append(without(k8sSet(t), K8sRBAC), file(K8sRBAC, `{"items":[`+role+`,`+bind+`]}`))
	err := k8sReadErr(t, files)
	refusedWith(t, err, CodeTooLarge)
	if !strings.Contains(err.Error(), "160000") || !strings.Contains(err.Error(), "100000") {
		t.Errorf("the refusal gives no count: %v", err)
	}
	// Many accounts under one broad binding end at the row limit.
	var sas strings.Builder
	for i := 0; i < 700; i++ {
		fmt.Fprintf(&sas, `{"kind":"Pod","metadata":{"name":"p%d","namespace":"agents"},"spec":{"serviceAccountName":"s%d","containers":[{"name":"c","image":"n8nio/n8n"}]}},`, i, i)
	}
	var ruleVerbs strings.Builder
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&ruleVerbs, `"w%d",`, i)
	}
	rv := strings.TrimSuffix(ruleVerbs.String(), ",")
	role = `{"kind":"ClusterRole","metadata":{"name":"mid"},"rules":[{"verbs":[` + rv + `],"resources":["pods","secrets","nodes"]}]}`
	bind = `{"kind":"ClusterRoleBinding","metadata":{"name":"bb"},"roleRef":{"kind":"ClusterRole","name":"mid"},"subjects":[{"kind":"Group","name":"system:serviceaccounts"}]}`
	files = append(without(k8sSet(t), K8sRBAC, K8sWorkloads), file(K8sRBAC, `{"items":[`+role+`,`+bind+`]}`),
		file(K8sWorkloads, `{"items":[`+strings.TrimSuffix(sas.String(), ",")+`]}`))
	err = k8sReadErr(t, files)
	refusedWith(t, err, CodeTooLarge)
	if !strings.Contains(err.Error(), "grants in the bindings") {
		t.Errorf("the grants are not bounded where they are made: %v", err)
	}
}

func TestK8sRuleNamesThatAreNotNames(t *testing.T) {
	role := `{"kind":"ClusterRole","metadata":{"name":"odd"},"rules":[{"verbs":["get","bad verb",5],"resources":["pods","` + strings.Repeat("r", 300) + `"]}]}`
	bind := `{"kind":"ClusterRoleBinding","metadata":{"name":"b"},"roleRef":{"kind":"ClusterRole","name":"odd"},"subjects":[{"kind":"User","name":"system:serviceaccount:agents:default"}]}`
	files := append(without(k8sSet(t), K8sRBAC), file(K8sRBAC, `{"items":[`+role+`,`+bind+`]}`))
	imp, notices := k8sRead(t, files)
	g := imp.grantsOf("agents/default")
	if len(g) != 1 || g[0].Action != "get pods" || !slices.Contains(g[0].Unreadable, "verbs") || !slices.Contains(g[0].Unreadable, "resources") {
		t.Errorf("%+v", g)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "2 verbs or resources of RBAC rules were not valid names") {
		t.Errorf("%v", notices)
	}
}

func TestK8sSecretsAreNotRepeated(t *testing.T) {
	one := func() File {
		return file(K8sWorkloads, `{"items":[{"kind":"Deployment","metadata":{"name":"d","namespace":"agents"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"n8nio/n8n","env":[{"name":"API_KEY","value":"`+secretValue()+`"}]}]}}}}]}`)
	}
	two := one()
	two.Data = append(two.Data, ' ')
	imp, _ := k8sRead(t, append(without(k8sSet(t), K8sWorkloads), one(), two))
	n := 0
	for _, s := range imp.Rows.Secrets {
		if strings.HasSuffix(s.Agent, "Deployment/d") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d secret rows", n)
	}
}

func TestK8sTokens(t *testing.T) {
	var got []string
	k8sTokens("/opt/v/bin/openai-agents --opt=langgraph.cli ghcr.io/x/llama_index:1.2@sha256:ab", func(w string) { got = append(got, w) })
	for _, want := range []string{"openai-agents", "openai", "agents", "langgraph", "cli", "llama_index", "llama", "index", "ghcr.io", "x"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is missing from %v", want, got)
		}
	}
}

func init() {
	provCases = append(provCases, provCase{
		name: "kubernetes", provider: Kubernetes, account: k8sAccount, set: k8sSet, hostKind: K8sWorkloads,
		foreign: func(t testing.TB, f []File) []File {
			return replace(t, f, K8sNamespaces, k8sAccount, "00000000-0000-4000-8000-000000000999")
		},
		partial: func(t testing.TB, f []File) []File {
			return replace(t, f, K8sWorkloads, `"resourceVersion":"list-123"`, `"continue":"tok"`)
		},
		wrongKind: func(t testing.TB, f []File) []File {
			return replace(t, f, K8sWorkloads, `"hostNetwork":true`, `"hostNetwork":"yes"`)
		},
		errorBody: `{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"pods is forbidden","reason":"Forbidden","code":403}`,
	})
}

// FuzzReadKubernetes gives one kind arbitrary bytes while the other six are the
// clean fixtures, so that the reader gets past the namespaces check.
func FuzzReadKubernetes(f *testing.F) {
	for i, k := range k8sAll {
		for _, file := range k8sSet(f) {
			if file.Kind == k {
				f.Add(byte(i), file.Data)
			}
		}
	}
	f.Add(byte(1), []byte(`{"kind":"List","items":[{"kind":"Pod","metadata":{"name":"a","namespace":"agents","ownerReferences":[{"kind":"Pod","name":"a"}]}}]}`))
	f.Add(byte(3), []byte(`{"items":[{"kind":"ClusterRoleBinding","roleRef":{"kind":"ClusterRole","name":"cluster-admin"},"subjects":[{"kind":"Group","name":"system:authenticated"}]}]}`))
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		kind := k8sAll[int(k)%len(k8sAll)]
		files := append(without(k8sSet(t), kind), File{Name: "a.json", Kind: kind, Data: data, ModTime: older})
		o := k8sOpts(t)
		imp, _, err := Read(files, o)
		if err != nil {
			return
		}
		gz, _, err := Encode(imp, o.Engine, o.Key)
		if err != nil {
			t.Fatalf("a read set cannot be stored: %v", err)
		}
		if _, err := Decode(gz); err != nil {
			t.Fatalf("a stored import cannot be read back: %v", err)
		}
	})
}

func TestK8sLargeSetStaysFast(t *testing.T) {
	var w, svc, rb strings.Builder
	const n = 4000
	for i := 0; i < n; i++ {
		if i > 0 {
			w.WriteString(",")
			svc.WriteString(",")
			rb.WriteString(",")
		}
		fmt.Fprintf(&w, `{"kind":"Deployment","metadata":{"name":"d%d","namespace":"agents","labels":{"owner":"o%d","muster-repo":"r"}},"spec":{"template":{"metadata":{"labels":{"app":"a%d","tier":"x"}},"spec":{"serviceAccountName":"s%d","containers":[{"name":"c","image":"n8nio/n8n","env":[{"name":"E%d","valueFrom":{"secretKeyRef":{"name":"k%d"}}}]}]}}}}`, i, i, i%50, i, i, i)
		fmt.Fprintf(&svc, `{"kind":"Service","metadata":{"name":"v%d","namespace":"agents"},"spec":{"type":"LoadBalancer","selector":{"app":"a%d","tier":"x"}}}`, i, i%50)
		fmt.Fprintf(&rb, `{"kind":"ClusterRoleBinding","metadata":{"name":"b%d"},"roleRef":{"kind":"ClusterRole","name":"basic-user"},"subjects":[{"kind":"Group","name":"system:authenticated"},{"kind":"ServiceAccount","name":"s%d","namespace":"agents"}]}`, i, i)
	}
	files := append(without(k8sSet(t), K8sWorkloads, K8sNetwork, K8sRBAC),
		file(K8sWorkloads, `{"items":[`+w.String()+`]}`), file(K8sNetwork, `{"items":[`+svc.String()+`]}`),
		file(K8sRBAC, `{"items":[{"kind":"ClusterRole","metadata":{"name":"basic-user"},"rules":[{"verbs":["get"],"resources":["pods"]}]},`+rb.String()+`]}`))
	start := time.Now()
	imp, _ := k8sRead(t, files)
	if len(imp.Rows.Agents) < n || time.Since(start) > 20*time.Second {
		t.Errorf("%d agents in %v", len(imp.Rows.Agents), time.Since(start))
	}
}

func TestK8sPrivilegedOfAnotherKindIsRead(t *testing.T) {
	files := replace(t, k8sSet(t), K8sWorkloads, `"securityContext":{"privileged":false}`, `"securityContext":{"privileged":"false"}`)
	imp, _ := k8sRead(t, files)
	if !hasGrant(imp.grantsOf("agents/plain-sa"), "pod.privileged", "namespace/agents") {
		t.Error("a privileged flag of another kind is read as off")
	}
	if a := imp.agent("Deployment/unprivileged-agent"); !slices.Contains(a.Unreadable, "privileged") {
		t.Errorf("%+v", a.Unreadable)
	}
}

func TestK8sListsOfOneWorkloadAreBounded(t *testing.T) {
	var env strings.Builder
	for i := 0; i <= MaxRows; i++ {
		if i > 0 {
			env.WriteString(",")
		}
		fmt.Fprintf(&env, `{"name":"E%d"}`, i)
	}
	big := file(K8sWorkloads, `{"items":[{"kind":"Deployment","metadata":{"name":"big","namespace":"agents"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"n8nio/n8n","env":[`+env.String()+`]}]}}}}]}`)
	imp, notices := k8sRead(t, append(without(k8sSet(t), K8sWorkloads), big))
	if n := len(imp.agent("Deployment/big").EnvNames); n != MaxRows {
		t.Errorf("%d env names", n)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "1 names or images beyond 100000 per workload were left out") {
		t.Errorf("%v", notices)
	}
	// One workload that is listed with a thousand and more service accounts keeps a thousand identities.
	var dup []string
	for i := 0; i < 1100; i++ {
		dup = append(dup, fmt.Sprintf(`{"kind":"Deployment","metadata":{"name":"many","namespace":"agents"},"spec":{"template":{"spec":{"serviceAccountName":"s%d","containers":[{"name":"c","image":"n8nio/n8n"}]}}}}`, i))
	}
	many := file(K8sWorkloads, `{"items":[`+strings.Join(dup, ",")+`]}`)
	imp, _ = k8sRead(t, append(without(k8sSet(t), K8sWorkloads), many))
	if n := len(imp.agent("Deployment/many").Identities); n != 1000 {
		t.Errorf("%d identities", n)
	}
}

func TestK8sNamespaceOwnersAreBounded(t *testing.T) {
	var ann strings.Builder
	for i := 0; i < 150; i++ {
		fmt.Fprintf(&ann, `"%scontact":"p%d@example.com",`, strings.Repeat(" ", i), i)
	}
	files := replace(t, k8sSet(t), K8sNamespaces, `"annotations":{"muster-repo":"team-a-repo"}`, `"annotations":{`+ann.String()+`"muster-repo":"team-a-repo"}`)
	imp, notices := k8sRead(t, files)
	if n := len(imp.agent("team-a/Deployment/team-other").OwnerTags); n != 100 {
		t.Errorf("%d owner tags", n)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "52 owner declarations") {
		t.Errorf("%v", notices)
	}
}

func TestK8sAccountListedTwiceTakesTheMounted(t *testing.T) {
	more := file(K8sServiceAccounts, `{"kind":"ServiceAccount","metadata":{"name":"sa-off","namespace":"agents"},"automountServiceAccountToken":true}`)
	imp, _ := k8sRead(t, append(k8sSet(t), more))
	if id := imp.agent("Deployment/unmounted-by-sa").identity("agents/sa-off"); id.Mounted != Yes {
		t.Errorf("%+v", id)
	}
}

func TestK8sRingBelowAnExaminedOwnerIsSkipped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"kind":"List","items":[{"kind":"ReplicaSet","metadata":{"name":"root","namespace":"agents"},"spec":{"template":{"spec":{"containers":[{"name":"c","image":"n8nio/n8n"}]}}}}`)
	const n = 2000
	for i := 0; i < n; i++ {
		extra := ""
		if i == 0 {
			extra = `,{"kind":"ReplicaSet","name":"root"}`
		}
		fmt.Fprintf(&b, `,{"kind":"Pod","metadata":{"name":"p%d","namespace":"agents","ownerReferences":[{"kind":"Pod","name":"p%d"},{"kind":"Pod","name":"p%d"}%s]},"spec":{"containers":[{"name":"c","image":"n8nio/n8n"}]}}`, i, (i+1)%n, (i+5)%n, extra)
	}
	b.WriteString(`]}`)
	imp, _ := k8sRead(t, append(without(k8sSet(t), K8sWorkloads), file(K8sWorkloads, b.String())))
	count := 0
	for _, a := range imp.Rows.Agents {
		if a.Type == TypeWorkload {
			count++
		}
	}
	if count != 1 {
		t.Errorf("%d workloads are examined; only the root should be", count)
	}
}

func TestK8sWorkloadDetails(t *testing.T) {
	imp, _ := k8sRead(t, k8sSet(t))
	if a := imp.agent("Deployment/init-agent"); a == nil || !slices.Equal(a.Images, []string{"busybox:1.36", "n8nio/n8n:1.9"}) || !slices.Contains(a.Signals, "word:n8n") {
		t.Errorf("an init container is not read: %+v", a)
	}
	files := replace(t, k8sSet(t), K8sWorkloads, `"command":["python","-m","langgraph.cli"],"args":["dev","--port=8123"]`, `"command":["python"],"args":["-m","langgraph"]`)
	imp, _ = k8sRead(t, files)
	if a := imp.agent("Deployment/langgraph-cmd"); !slices.Contains(a.Signals, "word:langchain") {
		t.Errorf("a word in the arguments is not a signal: %+v", a.Signals)
	}
	pod := func(host string) string {
		return `{"items":[{"kind":"Deployment","metadata":{"name":"h","namespace":"agents"},"spec":{"template":{"spec":{"hostNetwork":` + host + `,"containers":[{"name":"c","image":"n8nio/n8n"}]}}}}]}`
	}
	two := append(without(k8sSet(t), K8sWorkloads), file(K8sWorkloads, pod("false")), file(K8sWorkloads, pod("true")))
	imp, _ = k8sRead(t, two)
	if a := imp.agent("Deployment/h"); a.HostNetwork != Yes {
		t.Errorf("%v", a.HostNetwork)
	}
}

func TestK8sSubjectsWithoutNamespace(t *testing.T) {
	rb := `{"kind":"RoleBinding","metadata":{"name":"nons","namespace":"agents"},"roleRef":{"kind":"Role","name":"secret-lister"},"subjects":[{"kind":"ServiceAccount","name":"lc-sa"}]}`
	crb := `{"kind":"ClusterRoleBinding","metadata":{"name":"nons2"},"roleRef":{"kind":"ClusterRole","name":"all-secrets"},"subjects":[{"kind":"ServiceAccount","name":"plain-sa"}]}`
	more := file(K8sRBAC, `{"items":[`+rb+`,`+crb+`]}`)
	imp, _ := k8sRead(t, append(k8sSet(t), more))
	if !hasGrant(imp.grantsOf("agents/lc-sa"), "list secrets", "namespace/agents") {
		t.Error("a RoleBinding subject with no namespace is its own namespace's account")
	}
	if hasGrant(imp.grantsOf("agents/plain-sa"), "list secrets", "") {
		t.Error("a ClusterRoleBinding subject with no namespace matched")
	}
}

func TestK8sIngressOfAnotherNamespace(t *testing.T) {
	files := replace(t, k8sSet(t), K8sNetwork, `"name":"claw","namespace":"agents"`, `"name":"claw","namespace":"default"`)
	imp, _ := k8sRead(t, files)
	if e := imp.endpointOf("openclaw-ingress"); e == nil || e.Exposure != "cluster" {
		t.Errorf("%+v", e)
	}
}
