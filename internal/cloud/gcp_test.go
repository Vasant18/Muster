package cloud

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	gcpProject = "acme-agents"
	gcpNumber  = "424242424242"
	gcpPrefix  = "projects/" + gcpNumber + "/locations/us-central1/reasoningEngines/"
	gcpDefault = "service-" + gcpNumber + "@gcp-sa-aiplatform-re.iam.gserviceaccount.com"
)

var gcpAll = []Kind{GCPProject, GCPAgents, GCPAssets, GCPPolicy, GCPRoles, GCPEvents}

func gcpOpts(t testing.TB) Options { return opts(t, GCP, gcpProject) }

func gcpSet(t testing.TB) []File { return fixtures(t, "gcp", gcpAll...) }

func gcpRead(t testing.TB, files []File) (*Import, []string) { return readOK(t, files, gcpOpts(t)) }

func gcpRefused(t *testing.T, files []File, code string) error {
	t.Helper()
	_, _, err := Read(files, gcpOpts(t))
	refusedWith(t, err, code)
	return err
}

func gcpIdentity(a *Agent, suffix string) bool {
	return a != nil && slices.ContainsFunc(a.Identities, func(i Identity) bool { return strings.HasSuffix(i.ID, suffix) })
}

func hasNotice(notices []string, part string) bool {
	return slices.ContainsFunc(notices, func(n string) bool { return strings.Contains(n, part) })
}

func notEvaluated(imp *Import) []string {
	var out []string
	for _, n := range imp.RulesNotEvaluated {
		out = append(out, n.Rule)
	}
	slices.Sort(out)
	return out
}

// gcpAdmin lists the identities with a grant the catalogue marks as administrator.
func gcpAdmin(t testing.TB, imp *Import) []string {
	t.Helper()
	cat := testCatalog(t)
	var out []string
	for _, g := range imp.Rows.Grants {
		if cat.CloudLookup("gcp", g.Action).Admin && !slices.Contains(out, g.Identity) {
			out = append(out, g.Identity)
		}
	}
	slices.Sort(out)
	return out
}

// gcpSecrets lists the identities that can read every secret of the project.
func gcpSecrets(t testing.TB, imp *Import) []string {
	t.Helper()
	cat := testCatalog(t)
	var out []string
	for _, g := range imp.Rows.Grants {
		if cat.CloudLookup("gcp", g.Action).Secrets && g.Resource == "projects/"+gcpProject && !slices.Contains(out, g.Identity) {
			out = append(out, g.Identity)
		}
	}
	slices.Sort(out)
	return out
}

func TestGCPReadsTheSet(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	if imp.Provider != GCP || imp.Account != gcpProject || imp.Partial || len(imp.Files) != len(gcpAll) {
		t.Fatalf("%+v", imp)
	}
	if !slices.Equal(imp.Locations, []string{"europe-west4", "us-central1", "us-east1"}) {
		t.Errorf("locations %v", imp.Locations)
	}
	names := map[string]string{}
	for _, a := range imp.Rows.Agents {
		if a.Type != TypeVertexEngine || !strings.HasPrefix(a.Resource, "projects/"+gcpNumber+"/locations/") {
			t.Errorf("%+v", a)
		}
		names[a.Name] = a.State
	}
	for _, n := range []string{"ops-admin", "support-bot", "editor-bot", "default-bot", "vault-bot", "identity-bot", "identity-twin"} {
		if names[n] != StateEnabled {
			t.Errorf("%s: %v", n, names)
		}
	}
	if len(imp.Rows.Agents) != 8 || len(imp.Rows.Tools) != 0 {
		t.Errorf("%d agents, %d tools", len(imp.Rows.Agents), len(imp.Rows.Tools))
	}
	s := imp.agent("/5002")
	if s.Location != "us-central1" || !gcpIdentity(s, "support@acme-agents.iam.gserviceaccount.com") || s.Identities[0].How != HowRole || s.Identities[0].Resolved != Yes {
		t.Errorf("support-bot: %+v", s)
	}
	if s.Repo != "support-bot" || len(s.OwnerTags) != 1 || s.OwnerTags[0] != (OwnerTag{Name: "owner", Value: "ana@acme.example", From: "resource"}) {
		t.Errorf("support-bot owner: %+v", s)
	}
	if !slices.Equal(s.EnvNames, []string{"MODEL", "API_TOKEN"}) || !slices.Equal(s.SecretRefs, []string{"DB_PASSWORD"}) {
		t.Errorf("support-bot env: %+v", s)
	}
	if o := imp.agent("/5001"); len(o.OwnerTags) != 1 || o.OwnerTags[0].Value != "ops-lead@acme.example" {
		t.Errorf("ops-admin owners: %+v", o.OwnerTags)
	}
	if len(imp.Rows.Secrets) != 1 || imp.Rows.Secrets[0].KeyName != "API_TOKEN" || imp.Rows.Secrets[0].Agent != gcpPrefix+"5002" {
		t.Errorf("secrets %+v", imp.Rows.Secrets)
	}
	if len(imp.Rows.Creators) != 1 {
		t.Fatalf("creators %+v", imp.Rows.Creators)
	}
	if c := imp.Rows.Creators[0]; c.Resource != gcpPrefix+"5002" || c.User != "ana@acme.example" || c.Time != "2026-03-02T09:59:58Z" {
		t.Errorf("creator %+v", c)
	}
	if got, want := notEvaluated(imp), []string{"MS-022", "MS-023"}; !slices.Equal(got, want) {
		t.Errorf("not evaluated %v", got)
	}
	for _, part := range []string{"names no project", "groups were not examined", "principalSet", "condition", "not in gcp-roles", "share the permissions", "not in gcp-agents"} {
		if !hasNotice(notices, part) {
			t.Errorf("no notice with %q: %q", part, notices)
		}
	}
}

func TestGCPRuleFixtures(t *testing.T) {
	imp, _ := gcpRead(t, gcpSet(t))
	sa := func(n string) string { return n + "@acme-agents.iam.gserviceaccount.com" }
	t.Run("administrator", func(t *testing.T) {
		got := gcpAdmin(t, imp)
		want := []string{sa("editor"), sa("ops-admin")}
		if !slices.Equal(got, want) {
			t.Errorf("admin identities %v, want %v (owner for a group, viewer and aiplatform.user must not count)", got, want)
		}
	})
	t.Run("secrets", func(t *testing.T) {
		if got := gcpSecrets(t, imp); !slices.Equal(got, []string{sa("vault")}) {
			t.Errorf("secret readers %v", got)
		}
	})
	t.Run("public endpoint", func(t *testing.T) {
		if len(imp.Rows.Endpoints) != len(imp.Rows.Agents) {
			t.Fatalf("%d endpoints for %d agents", len(imp.Rows.Endpoints), len(imp.Rows.Agents))
		}
		for _, e := range imp.Rows.Endpoints {
			if e.Authentication != AuthNone || e.Exposure != "public" || imp.agent(e.Agent) == nil {
				t.Errorf("%+v", e)
			}
		}
	})
	t.Run("named group does not open an endpoint", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPPolicy, `"serviceAccount:support@acme-agents.iam.gserviceaccount.com", "allUsers"`, `"serviceAccount:support@acme-agents.iam.gserviceaccount.com", "group:agents@acme.example"`)
		files = replace(t, files, GCPPolicy, `"allAuthenticatedUsers"`, `"group:everyone@acme.example"`)
		imp, _ := gcpRead(t, files)
		if len(imp.Rows.Endpoints) != 0 {
			t.Errorf("%+v", imp.Rows.Endpoints)
		}
	})
	t.Run("public role that cannot query an agent", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPPolicy, `"allUsers"`, `"group:agents@acme.example"`)
		files = replace(t, files, GCPPolicy, `{"role": "roles/aiplatform.viewer", "members": ["allAuthenticatedUsers"]}`,
			`{"role": "roles/storage.objectViewer", "members": ["allUsers", "allAuthenticatedUsers"]}`)
		imp, _ := gcpRead(t, files)
		if len(imp.Rows.Endpoints) != 0 {
			t.Errorf("%+v", imp.Rows.Endpoints)
		}
	})
	t.Run("each query role opens it", func(t *testing.T) {
		for _, role := range []string{"roles/aiplatform.user", "roles/aiplatform.admin", "roles/aiplatform.viewer", "roles/owner", "roles/editor", "roles/viewer"} {
			files := replace(t, gcpSet(t), GCPPolicy, `{"role": "roles/aiplatform.viewer", "members": ["allAuthenticatedUsers"]}`,
				`{"role": "`+role+`", "members": ["allAuthenticatedUsers"]}`)
			files = replace(t, files, GCPPolicy, `, "allUsers"`, ``)
			imp, _ := gcpRead(t, files)
			if len(imp.Rows.Endpoints) != len(imp.Rows.Agents) {
				t.Errorf("%s: %d endpoints", role, len(imp.Rows.Endpoints))
			}
		}
	})
	t.Run("a role without secret access", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPPolicy, `"roles/secretmanager.secretAccessor"`, `"roles/storage.objectViewer"`)
		imp, _ := gcpRead(t, files)
		if got := gcpSecrets(t, imp); len(got) != 0 {
			t.Errorf("%v", got)
		}
	})
	t.Run("an identity the policy does not bind", func(t *testing.T) {
		files := append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":[{"role":"roles/viewer","members":["serviceAccount:support@acme-agents.iam.gserviceaccount.com"]}]}`))
		imp, _ := gcpRead(t, files)
		if id := imp.agent("/5002").Identities[0]; id.Resolved != Yes {
			t.Errorf("%+v", id)
		}
		if id := imp.agent("/5003").Identities[0]; id.Resolved != No {
			t.Errorf("%+v", id)
		}
	})
	t.Run("another project's principals", func(t *testing.T) {
		member := func(m string) []File {
			return append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":[{"role":"roles/owner","members":["`+m+`"]}]}`))
		}
		for _, m := range []string{
			"principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/999999999999/locations/us-central1/reasoningEngines/7001",
			"principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/424242424242/locations/us-central1/reasoningEngines/7001x",
			"principalSet://agents.global.proj-999999999999.system.id.goog/attribute.platform/aiplatform",
			"principalSet://agents.global.proj-4242424242421.system.id.goog/attribute.platform/aiplatform",
			"principalSet://agents.global.org-1.system.id.goog/project/acme-agents-two",
		} {
			if imp, _ := gcpRead(t, member(m)); len(imp.Rows.Grants) != 0 {
				t.Errorf("%s: %+v", m, imp.Rows.Grants)
			}
		}
		for _, m := range []string{
			"principal://agents.global.org-1.system.id.goog/resources/aiplatform/projects/acme-agents/locations/us-central1/reasoningEngines/7001",
			"principalSet://agents.global.org-1.system.id.goog/project/acme-agents",
		} {
			if imp, _ := gcpRead(t, member(m)); len(imp.Rows.Grants) == 0 {
				t.Errorf("%s: no grant", m)
			}
		}
	})
	t.Run("no policy", func(t *testing.T) {
		imp, notices := gcpRead(t, without(gcpSet(t), GCPPolicy))
		if len(imp.Rows.Grants) != 0 || len(imp.Rows.Endpoints) != 0 {
			t.Errorf("%d grants, %d endpoints", len(imp.Rows.Grants), len(imp.Rows.Endpoints))
		}
		if got, want := notEvaluated(imp), []string{"MS-022", "MS-023", "MS-083", "MS-084", "MS-085"}; !slices.Equal(got, want) {
			t.Errorf("not evaluated %v", got)
		}
		if !hasNotice(notices, "no gcp-policy file") {
			t.Errorf("%q", notices)
		}
		for _, a := range imp.Rows.Agents {
			for _, id := range a.Identities {
				if id.Resolved != Unknown {
					t.Errorf("%s: %+v", a.Name, id)
				}
			}
		}
	})
}

func TestGCPGrants(t *testing.T) {
	imp, _ := gcpRead(t, gcpSet(t))
	res := "projects/" + gcpProject
	support := imp.grantsOf("support@acme-agents.iam.gserviceaccount.com")
	for _, role := range []string{"roles/viewer", "roles/aiplatform.user", "projects/acme-agents/roles/unlisted"} {
		if !hasGrant(support, role, res) {
			t.Errorf("no grant %s: %+v", role, support)
		}
	}
	if !hasGrant(support, "storage.objects.create", res) || !hasGrant(support, "logging.logEntries.create", res) {
		t.Errorf("the permissions of a custom role are not listed: %+v", support)
	}
	if hasGrant(support, "projects/acme-agents/roles/ticketWriter", "") {
		t.Error("a custom role that gcp-roles defines keeps its name")
	}
	editor := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
	if !hasGrant(editor, "roles/editor", res) || !hasGrant(editor, "projects/acme-agents/roles/retired", res) || hasGrant(editor, "storage.objects.delete", "") {
		t.Errorf("a deleted role is read as defined: %+v", editor)
	}
	vault := imp.grantsOf("vault@acme-agents.iam.gserviceaccount.com")
	for _, g := range vault {
		if g.Action == "roles/storage.objectAdmin" != g.Conditional {
			t.Errorf("a condition is not kept: %+v", g)
		}
	}
	for _, g := range imp.Rows.Grants {
		if g.Resource != res || g.Policy != "" || g.Negated {
			t.Errorf("%+v", g)
		}
	}
	for _, g := range imp.Rows.Grants {
		if strings.Contains(g.Identity, "agents@acme.example") || strings.Contains(g.Identity, "alice@") {
			t.Errorf("a group or user got an identity row: %+v", g)
		}
	}
}

func TestGCPAgentIdentity(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	one, twin := imp.agent("/7001"), imp.agent("/70011")
	want := "principal://.../resources/aiplatform/" + gcpPrefix + "7001"
	if len(one.Identities) != 1 || one.Identities[0].ID != want || one.Identities[0].How != HowRole {
		t.Fatalf("%+v", one.Identities)
	}
	g := imp.grantsOf(want)
	if !hasGrant(g, "roles/storage.objectViewer", "") || slices.ContainsFunc(g, func(g Grant) bool { return g.Action == "roles/storage.objectViewer" && g.Conditional }) {
		t.Errorf("the binding of the agent's own path: %+v", g)
	}
	if slices.ContainsFunc(imp.grantsOf(twin.Identities[0].ID), func(g Grant) bool { return g.Action == "roles/storage.objectViewer" }) {
		t.Error("an engine whose ID starts with the ID of another got its binding")
	}
	for _, id := range []string{one.Identities[0].ID, twin.Identities[0].ID} {
		bq := slices.IndexFunc(imp.grantsOf(id), func(g Grant) bool { return g.Action == "roles/bigquery.dataViewer" })
		if bq < 0 || !imp.grantsOf(id)[bq].Conditional {
			t.Errorf("principalSet binding of %s: %+v", id, imp.grantsOf(id))
		}
	}
	for _, name := range []string{"/5002", "/5004"} {
		if slices.ContainsFunc(imp.Rows.Grants, func(g Grant) bool {
			return g.Action == "roles/bigquery.dataViewer" && gcpIdentity(imp.agent(name), g.Identity)
		}) {
			t.Errorf("a principalSet binding went to %s, which has its own service account or the shared one", name)
		}
	}
	if !hasNotice(notices, "unconfirmed") {
		t.Errorf("%q", notices)
	}
}

func TestGCPGroupsAreNotExpanded(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	for _, g := range imp.Rows.Grants {
		if g.Action == "roles/owner" && !strings.HasPrefix(g.Identity, "ops-admin@") {
			t.Errorf("the owner role of a group or user went to %s", g.Identity)
		}
	}
	if !hasNotice(notices, "groups were not examined") {
		t.Errorf("%q", notices)
	}
	imp, notices = gcpRead(t, replace(t, gcpSet(t), GCPPolicy, `"group:agents@acme.example"`, `"user:bob@acme.example"`))
	if hasNotice(notices, "groups were not examined") {
		t.Errorf("a notice about groups without a group: %q", notices)
	}
}

func TestGCPDefaultIdentityShared(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	a := imp.agent("/5004")
	if len(a.Identities) != 1 || a.Identities[0].ID != gcpDefault || a.Identities[0].How != HowRole || a.Identities[0].Resolved != Yes {
		t.Fatalf("%+v", a.Identities)
	}
	g := imp.grantsOf(gcpDefault)
	if !hasGrant(g, "roles/aiplatform.reasoningEngineServiceAgent", "") || !hasGrant(g, "roles/storage.objectViewer", "") {
		t.Errorf("the bindings of the shared service agent: %+v", g)
	}
	for _, o := range imp.Rows.Agents {
		if o.Resource != a.Resource && gcpIdentity(&o, "@gcp-sa-aiplatform-re.iam.gserviceaccount.com") {
			t.Errorf("%s has the shared identity", o.Name)
		}
	}
	if !hasNotice(notices, "share the permissions of the Agent Engine service agent") {
		t.Errorf("%q", notices)
	}
	imp, _ = gcpRead(t, replace(t, gcpSet(t), GCPAgents, `"displayName":"default-bot","spec":{"agentFramework":"langgraph"}`, `"displayName":"default-bot"`))
	if a := imp.agent("/5004"); a == nil || a.Identities[0].ID != gcpDefault {
		t.Errorf("an agent without a spec: %+v", a)
	}
}

func TestGCPIDAndNumberAreOneAgent(t *testing.T) {
	imp, _ := gcpRead(t, gcpSet(t))
	n := 0
	for _, a := range imp.Rows.Agents {
		if strings.HasSuffix(a.Resource, "/5001") {
			n++
			if a.Resource != gcpPrefix+"5001" {
				t.Errorf("the project ID was not replaced by the number: %s", a.Resource)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d rows for one engine seen under both name forms", n)
	}
	if o := imp.agent("/5001"); o.State != StateEnabled || len(o.Unreadable) != 0 {
		t.Errorf("the asset row spoiled the agent row: %+v", o)
	}
	// The same engine twice in one export, once under each form.
	both := replace(t, gcpSet(t), GCPAgents, `"displayName":"editor-bot",`, `"displayName":"editor-bot","labels":{"contact":"eve@acme.example"},`)
	both = append(both, file(GCPAgents, `{"of":"us-central1","response":{"reasoningEngines":[{"name":"projects/acme-agents/locations/us-central1/reasoningEngines/5003","displayName":"editor-bot","spec":{"serviceAccount":"editor@acme-agents.iam.gserviceaccount.com"}}]}}`))
	imp, _ = gcpRead(t, both)
	n = 0
	for _, a := range imp.Rows.Agents {
		if strings.HasSuffix(a.Resource, "/5003") {
			n++
			if len(a.Identities) != 1 || len(a.OwnerTags) != 1 {
				t.Errorf("joined row: %+v", a)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d rows", n)
	}
	// The same agent listed twice has its secret once.
	dup := append(gcpSet(t), file(GCPAgents, `{"of":"us-central1","response":{"reasoningEngines":[{"name":"projects/acme-agents/locations/us-central1/reasoningEngines/5002","spec":{"serviceAccount":"support@acme-agents.iam.gserviceaccount.com","deploymentSpec":{"env":[{"name":"API_TOKEN","value":"`+secretValue()+`"}]}}}]}}`))
	if imp, _ = gcpRead(t, dup); len(imp.Rows.Secrets) != 1 {
		t.Errorf("secrets %+v", imp.Rows.Secrets)
	}
	// An event under the ID form names the agent by its number.
	if c := imp.Rows.Creators; len(c) != 1 || c[0].Resource != gcpPrefix+"5002" {
		t.Errorf("creators %+v", c)
	}
}

func TestGCPAssetOnlyAgentKept(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	a := imp.agent("/9001")
	if a == nil {
		t.Fatal("the engine seen only by the asset search was dropped")
	}
	if a.Resource != "projects/"+gcpNumber+"/locations/us-east1/reasoningEngines/9001" || a.Type != TypeVertexEngine || a.Name != "ghost-bot" ||
		a.Location != "us-east1" || a.State != StateUnknown || !slices.Contains(a.Unreadable, "gcp-agents") {
		t.Errorf("%+v", a)
	}
	if len(a.OwnerTags) != 1 || a.OwnerTags[0].Value != "ghost-owner@acme.example" || a.OwnerTags[0].From != "resource" {
		t.Errorf("owner %+v", a.OwnerTags)
	}
	for _, o := range imp.Rows.Agents {
		if o.Resource != a.Resource && slices.Contains(o.Unreadable, "gcp-agents") {
			t.Errorf("%s is marked as seen only by the asset search", o.Name)
		}
	}
	if len(imp.Rows.Tools) != 0 || !hasNotice(notices, "1 reasoning engines are in gcp-assets and not in gcp-agents") {
		t.Errorf("%d tools, %q", len(imp.Rows.Tools), notices)
	}
	// With no gcp-agents file every engine is such an engine.
	imp, notices = gcpRead(t, without(gcpSet(t), GCPAgents))
	if len(imp.Rows.Agents) != 2 || !hasNotice(notices, "no gcp-agents file") {
		t.Fatalf("%d agents, %q", len(imp.Rows.Agents), notices)
	}
	for _, a := range imp.Rows.Agents {
		if a.State != StateUnknown || !slices.Contains(a.Unreadable, "gcp-agents") || len(a.Identities) != 0 {
			t.Errorf("%+v", a)
		}
	}
	// Only the asset search: the same agent listed in both is not marked.
	only := []File{fixture(t, "gcp", GCPProject), fixture(t, "gcp", GCPAssets)}
	if imp, _ = gcpRead(t, only); len(imp.Rows.Agents) != 2 {
		t.Errorf("%d agents", len(imp.Rows.Agents))
	}
}

func TestGCPForeignProjectRefused(t *testing.T) {
	cases := map[string]struct {
		kind     Kind
		from, to string
	}{
		"an agent number":                {GCPAgents, "projects/424242424242/locations/us-central1/reasoningEngines/5003", "projects/999999999999/locations/us-central1/reasoningEngines/5003"},
		"an agent ID":                    {GCPAgents, "projects/acme-agents/locations/us-central1/reasoningEngines/5001", "projects/other-project/locations/us-central1/reasoningEngines/5001"},
		"the wildcard":                   {GCPAgents, "projects/424242424242/locations/us-central1/reasoningEngines/5003", "projects/_/locations/us-central1/reasoningEngines/5003"},
		"the project":                    {GCPProject, `"projectId": "acme-agents"`, `"projectId": "other-project"`},
		"an asset name":                  {GCPAssets, "//aiplatform.googleapis.com/projects/424242424242/locations/us-east1", "//aiplatform.googleapis.com/projects/999999999999/locations/us-east1"},
		"an asset project":               {GCPAssets, `"project":"projects/424242424242","displayName":"ghost-bot"`, `"project":"projects/999999999999","displayName":"ghost-bot"`},
		"another asset":                  {GCPAssets, "//storage.googleapis.com/projects/_/buckets/acme-agent-files", "//storage.googleapis.com/projects/other-project/buckets/acme-agent-files"},
		"an event":                       {GCPEvents, `"resourceName":"projects/acme-agents/locations/us-central1/reasoningEngines/5001"`, `"resourceName":"projects/other-project/locations/us-central1/reasoningEngines/5001"`},
		"another event":                  {GCPEvents, `"resourceName":"projects/424242424242/locations/us-central1/reasoningEngines/5003"`, `"resourceName":"projects/999999999999/locations/us-central1/reasoningEngines/5003"`},
		"an event response":              {GCPEvents, `"name":"projects/424242424242/locations/us-central1/reasoningEngines/5002/operations/77"`, `"name":"projects/999999999999/locations/us-central1/reasoningEngines/5002/operations/77"`},
		"an event of a wildcard project": {GCPEvents, `"resourceName":"projects/acme-agents/locations/us-central1/reasoningEngines/5001"`, `"resourceName":"projects/_/locations/us-central1/reasoningEngines/5001"`},
		"a custom role":                  {GCPRoles, "projects/acme-agents/roles/ticketWriter", "projects/other-project/roles/ticketWriter"},
		"a role in a policy":             {GCPPolicy, `"projects/acme-agents/roles/unlisted"`, `"projects/other-project/roles/unlisted"`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			err := gcpRefused(t, replace(t, gcpSet(t), c.kind, c.from, c.to), CodeAccount)
			if strings.Contains(err.Error(), "other-project") || strings.Contains(err.Error(), "999999999999") {
				t.Errorf("the message repeats the foreign name: %v", err)
			}
		})
	}
	t.Run("two project numbers", func(t *testing.T) {
		other := strings.Replace(string(fixture(t, "gcp", GCPProject).Data), gcpNumber, "999999999999", 1)
		gcpRefused(t, append(gcpSet(t), file(GCPProject, other)), CodeAccount)
	})
	t.Run("the account is not the project", func(t *testing.T) {
		_, _, err := Read(gcpSet(t), opts(t, GCP, "other-project"))
		refusedWith(t, err, CodeAccount)
	})
	t.Run("an odd name is not a project", func(t *testing.T) {
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, "reasoningEngines/5003", "reasoningEngines/50 03"), CodeMalformed)
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, "projects/424242424242/locations/us-central1/reasoningEngines/5003", "folders/1/locations/us-central1/reasoningEngines/5003"), CodeMalformed)
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, "reasoningEngines/5003", "reasoningEngines/5003/operations/1"), CodeMalformed)
	})
}

func TestGCPErrorResponseRefused(t *testing.T) {
	const body = `{"error":{"code":403,"message":"Permission denied on resource project acme-agents.","status":"PERMISSION_DENIED"}}`
	for _, k := range gcpAll {
		t.Run(string(k), func(t *testing.T) {
			files := append(without(gcpSet(t), k), file(k, body))
			gcpRefused(t, files, CodeNotExport)
		})
	}
	t.Run("in a response", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":`+body)
		gcpRefused(t, files, CodeNotExport)
	})
	t.Run("an empty region is none", func(t *testing.T) {
		imp, _ := gcpRead(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":{"reasoningEngines":[]}`))
		if len(imp.Rows.Agents) != 8 || !slices.Contains(imp.Locations, "europe-west4") {
			t.Errorf("%d agents, %v", len(imp.Rows.Agents), imp.Locations)
		}
	})
	t.Run("an answer that is no list", func(t *testing.T) {
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":{"agents":[]}`), CodeMissingField)
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":{"reasoningEngines":"none"}`), CodeMalformed)
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":[]`), CodeMalformed)
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"response":{}`), CodeEnvelope)
	})
}

func TestGCPPagesAndCoverage(t *testing.T) {
	t.Run("a closed chain", func(t *testing.T) {
		imp, _ := gcpRead(t, gcpSet(t))
		if imp.Partial {
			t.Error("the set is partial")
		}
	})
	t.Run("the last page lost", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPAgents, "]}}\n{\"of\":\"europe-west4\"", "],\"nextPageToken\":\"three\"}}\n{\"of\":\"europe-west4\"")
		gcpRefused(t, files, CodePartial)
	})
	t.Run("another region closes nothing", func(t *testing.T) {
		files := replace(t, gcpSet(t), GCPAgents, `{"of":"us-central1","response":{"reasoningEngines":[
 {"name":"projects/424242424242/locations/us-central1/reasoningEngines/7001"`, `{"of":"asia-east1","response":{"reasoningEngines":[
 {"name":"projects/424242424242/locations/us-central1/reasoningEngines/7001"`)
		gcpRefused(t, files, CodePartial)
	})
	t.Run("assets and events", func(t *testing.T) {
		wrap := func(kind Kind, key string) []File {
			f := fixture(t, "gcp", kind)
			return append(without(gcpSet(t), kind), file(kind, `{"`+key+`":`+string(f.Data)+`,"nextPageToken":"more"}`))
		}
		gcpRefused(t, wrap(GCPAssets, "results"), CodePartial)
		gcpRefused(t, wrap(GCPEvents, "entries"), CodePartial)
	})
	t.Run("a token of the wrong kind is a token", func(t *testing.T) {
		gcpRefused(t, replace(t, gcpSet(t), GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":{"nextPageToken":7}`), CodePartial)
		wrapped := append(without(gcpSet(t), GCPAssets), file(GCPAssets, `{"results":`+string(fixture(t, "gcp", GCPAssets).Data)+`,"nextPageToken":{}}`))
		gcpRefused(t, wrapped, CodePartial)
	})
	t.Run("an empty region is covered only by name", func(t *testing.T) {
		files := without(gcpSet(t), GCPAgents)
		files = append(files, file(GCPAgents, `{"of":"asia-east1","response":{}}`))
		o := gcpOpts(t)
		imp, _, err := Read(files, o)
		if err != nil || !slices.Contains(imp.Locations, "asia-east1") {
			t.Fatalf("%v %v", imp, err)
		}
		files = without(gcpSet(t), GCPAgents)
		imp, _, err = Read(files, o)
		if err != nil || slices.Contains(imp.Locations, "asia-east1") || slices.Contains(imp.Locations, "europe-west4") {
			t.Errorf("%v %v", imp.Locations, err)
		}
		o.Locations = []string{"asia-east1"}
		if imp, _, _ = Read(files, o); !slices.Contains(imp.Locations, "asia-east1") {
			t.Errorf("%v", imp.Locations)
		}
	})
}

func TestGCPCreators(t *testing.T) {
	imp, notices := gcpRead(t, gcpSet(t))
	for _, c := range imp.Rows.Creators {
		if strings.Contains(c.User, "gserviceaccount") || c.User == "bob@acme.example" {
			t.Errorf("%+v", c)
		}
	}
	if hasNotice(notices, "no create event") {
		t.Errorf("%q", notices)
	}
	// The same event on two pages is one creator.
	twice := append(gcpSet(t), file(GCPEvents, `[{"timestamp":"2026-03-02T09:59:58Z","protoPayload":{"methodName":"x.CreateReasoningEngine","resourceName":"projects/424242424242/locations/us-central1/reasoningEngines/5002","authenticationInfo":{"principalEmail":"ana@acme.example"}}}]`))
	imp, _ = gcpRead(t, twice)
	if len(imp.Rows.Creators) != 1 {
		t.Errorf("%+v", imp.Rows.Creators)
	}
	// An event that names no engine, or a user, gives no creator.
	none := []File{fixture(t, "gcp", GCPProject), fixture(t, "gcp", GCPAgents), file(GCPEvents, `[
	 {"protoPayload":{"methodName":"CreateReasoningEngine","resourceName":"projects/424242424242/locations/us-central1","authenticationInfo":{"principalEmail":"ana@acme.example"}}},
	 {"protoPayload":{"methodName":"CreateReasoningEngine","resourceName":"projects/424242424242/locations/us-central1/reasoningEngines/5002","authenticationInfo":{}}},
	 {"protoPayload":{"methodName":"CreateReasoningEngine","resourceName":"projects/424242424242/locations/us-central1/reasoningEngines/5002","authenticationInfo":{"principalEmail":"Build@Acme-Agents.IAM.GServiceAccount.com"}}},
	 {"protoPayload":{"methodName":"CreateReasoningEngine","resourceName":"projects/424242424242/locations/us-central1/reasoningEngines/5002","authenticationInfo":{"principalEmail":"build@developer.gserviceaccount.com"}}}]`)}
	imp, notices = gcpRead(t, none)
	if len(imp.Rows.Creators) != 0 {
		t.Errorf("%+v", imp.Rows.Creators)
	}
	// The method name is unconfirmed: a file with none of it says so.
	other := []File{fixture(t, "gcp", GCPProject), fixture(t, "gcp", GCPAgents), file(GCPEvents, `[{"protoPayload":{"methodName":"Other","resourceName":"projects/424242424242"}}]`)}
	if _, notices = gcpRead(t, other); !hasNotice(notices, "no create event") {
		t.Errorf("%q", notices)
	}
	// A single entry, as one object, is read.
	one := []File{fixture(t, "gcp", GCPProject), fixture(t, "gcp", GCPAgents), file(GCPEvents, `{"timestamp":"t","protoPayload":{"methodName":"CreateReasoningEngine","resourceName":"projects/acme-agents/locations/us-central1/reasoningEngines/5002","authenticationInfo":{"principalEmail":"ana@acme.example"}}}`)}
	if imp, _ = gcpRead(t, one); len(imp.Rows.Creators) != 1 || imp.Rows.Creators[0].Time != "t" {
		t.Errorf("%+v", imp.Rows.Creators)
	}
}

func TestGCPCustomRoles(t *testing.T) {
	policy := func(role, members string) []File {
		return append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":[{"role":"`+role+`","members":[`+members+`]}]}`))
	}
	editor := `"serviceAccount:editor@acme-agents.iam.gserviceaccount.com"`
	t.Run("permissions replace the name", func(t *testing.T) {
		files := append(without(policy("projects/acme-agents/roles/ticketWriter", editor), GCPRoles), file(GCPRoles, `{"name":"projects/acme-agents/roles/ticketWriter","includedPermissions":["secretmanager.versions.access"]}`))
		imp, _ := gcpRead(t, files)
		g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
		if len(g) != 1 || g[0].Action != "secretmanager.versions.access" {
			t.Errorf("%+v", g)
		}
		if got := gcpSecrets(t, imp); !slices.Equal(got, []string{"editor@acme-agents.iam.gserviceaccount.com"}) {
			t.Errorf("a secret permission of a custom role: %v", got)
		}
	})
	t.Run("a role the catalogue knows keeps its name", func(t *testing.T) {
		files := append(without(policy("roles/editor", editor), GCPRoles), file(GCPRoles, `{"name":"roles/editor","includedPermissions":["a.b.c"]}`))
		g := func() []Grant {
			imp, _ := gcpRead(t, files)
			return imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
		}()
		if len(g) != 2 || g[0].Action != "roles/editor" || g[1].Action != "a.b.c" {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a role that is not exported keeps its name", func(t *testing.T) {
		imp, _ := gcpRead(t, without(policy("projects/acme-agents/roles/gone", editor), GCPRoles))
		if g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com"); len(g) != 1 || g[0].Action != "projects/acme-agents/roles/gone" {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a role of which a permission cannot be read keeps its name", func(t *testing.T) {
		files := append(without(policy("projects/acme-agents/roles/x", editor), GCPRoles), file(GCPRoles, `{"name":"projects/acme-agents/roles/x","includedPermissions":["a.b.c",7]}`))
		imp, _ := gcpRead(t, files)
		g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
		if len(g) != 2 || g[0].Action != "projects/acme-agents/roles/x" || g[1].Action != "a.b.c" {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a role without permissions allows nothing", func(t *testing.T) {
		files := append(without(policy("projects/acme-agents/roles/x", editor), GCPRoles), file(GCPRoles, `{"name":"projects/acme-agents/roles/x","includedPermissions":[]}`))
		imp, _ := gcpRead(t, files)
		if g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com"); len(g) != 0 {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a role without its permission list", func(t *testing.T) {
		files := append(without(policy("projects/acme-agents/roles/x", editor), GCPRoles), file(GCPRoles, `[{"name":"projects/acme-agents/roles/x"},{"name":"projects/acme-agents/roles/y","includedPermissions":[]}]`))
		imp, _ := gcpRead(t, files)
		if g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com"); len(g) != 1 || g[0].Action != "projects/acme-agents/roles/x" {
			t.Errorf("%+v", g)
		}
		gcpRefused(t, append(without(gcpSet(t), GCPRoles), file(GCPRoles, `{"name":"projects/acme-agents/roles/x"}`)), CodeMissingField)
	})
	t.Run("roles in a list object", func(t *testing.T) {
		files := append(without(policy("projects/acme-agents/roles/x", editor), GCPRoles), file(GCPRoles, `{"roles":[{"name":"projects/acme-agents/roles/x","includedPermissions":["a.b.c"]}],"nextPageToken":"more"}`))
		gcpRefused(t, files, CodePartial)
	})
}

func TestGCPWrongKindsKeepBindings(t *testing.T) {
	policy := func(binding string) []File {
		return append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":[`+binding+`]}`))
	}
	t.Run("a role of the wrong kind", func(t *testing.T) {
		imp, _ := gcpRead(t, policy(`{"role":5,"members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com"]},{"role":"roles/viewer","members":["user:a@acme.example"]}`))
		g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
		if len(g) != 1 || g[0].Action != "policy-unreadable" || !slices.Contains(g[0].Unreadable, "role") {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a member of the wrong kind may be anybody", func(t *testing.T) {
		imp, _ := gcpRead(t, policy(`{"role":"roles/owner","members":["user:a@acme.example",{"x":1}]}`))
		for _, id := range []string{"editor@acme-agents.iam.gserviceaccount.com", "support@acme-agents.iam.gserviceaccount.com", gcpDefault} {
			g := imp.grantsOf(id)
			if len(g) != 1 || g[0].Action != "roles/owner" || !g[0].Conditional || !slices.Contains(g[0].Unreadable, "members") {
				t.Errorf("%s: %+v", id, g)
			}
		}
		imp, _ = gcpRead(t, policy(`{"role":"roles/owner","members":"serviceAccount:editor@acme-agents.iam.gserviceaccount.com"}`))
		if g := imp.grantsOf("support@acme-agents.iam.gserviceaccount.com"); len(g) != 1 || !g[0].Conditional {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a condition of the wrong kind is a condition", func(t *testing.T) {
		imp, _ := gcpRead(t, policy(`{"role":"roles/owner","members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com"],"condition":"yes"}`))
		if g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com"); len(g) != 1 || !g[0].Conditional {
			t.Errorf("%+v", g)
		}
	})
	t.Run("a binding that is no object", func(t *testing.T) {
		imp, _ := gcpRead(t, policy(`"roles/owner",{"role":"roles/viewer","members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com"]}`))
		g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")
		if len(g) != 2 || g[0].Action != "policy-unreadable" || !g[0].Conditional || g[1].Action != "roles/viewer" {
			t.Errorf("an element that cannot be read may be anybody's: %+v", g)
		}
		gcpRefused(t, policy(`"roles/owner"`), CodeMissingField)
	})
	t.Run("policy shapes", func(t *testing.T) {
		gcpRefused(t, append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"etag":"x"}`)), CodeMissingField)
		gcpRefused(t, append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":"x"}`)), CodeMalformed)
		gcpRefused(t, append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `"x"`)), CodeMalformed)
		imp, _ := gcpRead(t, append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `[{"bindings":[]}]`)))
		if len(imp.Rows.Grants) != 0 {
			t.Error("an empty policy gave grants")
		}
		imp, _ = gcpRead(t, append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `[{"bindings":[{"role":"roles/owner","members":["serviceAccount:EDITOR@acme-agents.iam.gserviceaccount.com"]}]}]`)))
		if g := imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com"); len(g) != 1 {
			t.Errorf("a service account is not matched without case: %+v", g)
		}
	})
}

func TestGCPLimits(t *testing.T) {
	t.Run("grants", func(t *testing.T) {
		var perms strings.Builder
		for i := 0; i <= MaxRows; i++ {
			fmt.Fprintf(&perms, `"svc.thing.p%d",`, i)
		}
		role := `{"name":"projects/acme-agents/roles/big","includedPermissions":[` + strings.TrimSuffix(perms.String(), ",") + `]}`
		files := append(without(gcpSet(t), GCPRoles, GCPPolicy), file(GCPRoles, role),
			file(GCPPolicy, `{"bindings":[{"role":"projects/acme-agents/roles/big","members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com"]}]}`))
		err := gcpRefused(t, files, CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(MaxRows)) || !strings.Contains(err.Error(), "in the policy") {
			t.Errorf("the policy is not refused at the limit, with a count: %v", err)
		}
	})
	t.Run("a big role bound again and again", func(t *testing.T) {
		var perms strings.Builder
		for i := 0; i < 3000; i++ {
			fmt.Fprintf(&perms, `"svc.thing.p%d",`, i)
		}
		role := `{"name":"projects/acme-agents/roles/big","includedPermissions":[` + strings.TrimSuffix(perms.String(), ",") + `]}`
		var b strings.Builder
		for i := 0; i < 20000; i++ {
			b.WriteString(`{"role":"projects/acme-agents/roles/big","members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com","principalSet://x/project/424242424242"]},`)
		}
		files := append(without(gcpSet(t), GCPRoles, GCPPolicy), file(GCPRoles, role), file(GCPPolicy, `{"bindings":[`+strings.TrimSuffix(b.String(), ",")+`]}`))
		start := time.Now()
		imp, _ := gcpRead(t, files)
		if n := len(imp.grantsOf("editor@acme-agents.iam.gserviceaccount.com")); n != 3000 {
			t.Errorf("%d grants", n)
		}
		if time.Since(start) > 10*time.Second {
			t.Errorf("repeated bindings are slow: %v", time.Since(start))
		}
	})
	t.Run("repeats are cheap", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 20000; i++ {
			b.WriteString(`{"role":"roles/viewer","members":["serviceAccount:editor@acme-agents.iam.gserviceaccount.com","serviceAccount:support@acme-agents.iam.gserviceaccount.com"]},`)
		}
		files := append(without(gcpSet(t), GCPPolicy), file(GCPPolicy, `{"bindings":[`+strings.TrimSuffix(b.String(), ",")+`]}`))
		imp, _ := gcpRead(t, files)
		if len(imp.Rows.Grants) != 2 {
			t.Errorf("%d grants", len(imp.Rows.Grants))
		}
	})
	t.Run("owner labels", func(t *testing.T) {
		var labels strings.Builder
		for i := 0; i < 150; i++ {
			fmt.Fprintf(&labels, `"%sowner":"o%d@acme.example",`, strings.Repeat(" ", i+1), i)
		}
		files := replace(t, gcpSet(t), GCPAgents, `"labels":{"owner":"ana@acme.example"`, `"labels":{`+labels.String()+`"owner":"ana@acme.example"`)
		imp, notices := gcpRead(t, files)
		if n := len(imp.agent("/5002").OwnerTags); n != gcpMaxOwnerTags {
			t.Errorf("%d owner tags", n)
		}
		if !hasNotice(notices, "owner labels beyond 100") {
			t.Errorf("%q", notices)
		}
		gz, _, err := Encode(imp, testEngine(t), testKey(t))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Decode(gz); err != nil {
			t.Errorf("the stored import cannot be read back: %v", err)
		}
		// Labels of the asset search join the ones of the agent, up to the limit.
		more := append(slices.Clone(files), file(GCPAssets, `[{"name":"//aiplatform.googleapis.com/`+gcpPrefix+`5002","assetType":"aiplatform.googleapis.com/ReasoningEngine","labels":{"contact":"extra@acme.example"}}]`))
		imp, _ = gcpRead(t, more)
		if n := len(imp.agent("/5002").OwnerTags); n != gcpMaxOwnerTags {
			t.Errorf("%d owner tags after the asset search", n)
		}
	})
}

func TestGCPRepeatedEntriesAreBounded(t *testing.T) {
	engine := func(sa string, env int) string {
		var b strings.Builder
		for i := 0; i < env; i++ {
			fmt.Fprintf(&b, `{"name":"E%d"},`, i)
		}
		return `{"name":"projects/acme-agents/locations/us-central1/reasoningEngines/6001","spec":{"serviceAccount":"` + sa + `","deploymentSpec":{"env":[` + strings.TrimSuffix(b.String(), ",") + `]}}}`
	}
	page := func(engines ...string) File {
		return file(GCPAgents, `{"of":"us-central1","response":{"reasoningEngines":[`+strings.Join(engines, ",")+`]}}`)
	}
	base := without(gcpSet(t), GCPAgents)
	t.Run("one agent listed many times", func(t *testing.T) {
		var many []string
		many = append(many, engine("a@acme-agents.iam.gserviceaccount.com", 50000))
		for i := 0; i < 20000; i++ {
			many = append(many, engine("a@acme-agents.iam.gserviceaccount.com", 1))
		}
		start := time.Now()
		imp, _ := gcpRead(t, append(slices.Clone(base), page(many...)))
		if n := len(imp.agent("/6001").EnvNames); n != 50000 {
			t.Errorf("%d names", n)
		}
		if time.Since(start) > 20*time.Second {
			t.Error("repeated entries are slow")
		}
	})
	t.Run("more identities than the format holds", func(t *testing.T) {
		var many []string
		for i := 0; i <= gcpMaxIdentities; i++ {
			many = append(many, engine(fmt.Sprintf("sa%d@acme-agents.iam.gserviceaccount.com", i), 0))
		}
		err := gcpRefused(t, append(slices.Clone(base), page(many...)), CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(gcpMaxIdentities)) {
			t.Errorf("no count: %v", err)
		}
	})
	t.Run("more names than the format holds", func(t *testing.T) {
		err := gcpRefused(t, append(slices.Clone(base), page(engine("a@acme-agents.iam.gserviceaccount.com", MaxRows+1))), CodeTooLarge)
		if !strings.Contains(err.Error(), fmt.Sprint(MaxRows)) {
			t.Errorf("no count: %v", err)
		}
	})
	t.Run("an identity that claims another agent's principal", func(t *testing.T) {
		claim := "principal://.../resources/aiplatform/" + gcpPrefix + "7001"
		files := append(slices.Clone(base), page(engine(claim, 0)))
		files = append(files, file(GCPAgents, `{"of":"us-central1","response":{"reasoningEngines":[{"name":"`+gcpPrefix+`7001","spec":{"identityType":"AGENT_IDENTITY"}}]}}`))
		x, _ := gcpRead(t, files)
		slices.Reverse(files)
		y, _ := gcpRead(t, files)
		if !equalImports(x, y) {
			t.Error("the order of files changed the import")
		}
		// A binding for the claimant's own path is not a binding for the claimed identity.
		own := `{"bindings":[{"role":"roles/owner","members":["principal://x/resources/aiplatform/` + gcpPrefix + `6001"]}]}`
		z, _ := gcpRead(t, append(without(files, GCPPolicy), file(GCPPolicy, own)))
		if len(z.Rows.Grants) != 0 {
			t.Errorf("%+v", z.Rows.Grants)
		}
	})
}

func TestGCPFilesNeedTheirMembers(t *testing.T) {
	gcpRefused(t, replace(t, gcpSet(t), GCPProject, `"projectNumber": "424242424242"`, `"x": 1`), CodeMissingField)
	gcpRefused(t, replace(t, gcpSet(t), GCPProject, `"projectNumber": "424242424242"`, `"projectNumber": "42x"`), CodeMalformed)
	gcpRefused(t, append(without(gcpSet(t), GCPProject), file(GCPProject, `[]`)), CodeMissingField)
	gcpRefused(t, replace(t, gcpSet(t), GCPAssets, `"assetType"`, `"type"`), CodeMissingField)
	gcpRefused(t, append(without(gcpSet(t), GCPAssets), file(GCPAssets, `{"results":3}`)), CodeMalformed)
	gcpRefused(t, append(without(gcpSet(t), GCPEvents), file(GCPEvents, `[{"textPayload":"x"}]`)), CodeMissingField)
	gcpRefused(t, append(without(gcpSet(t), GCPEvents), file(GCPEvents, `5`)), CodeMalformed)
	gcpRefused(t, without(gcpSet(t), GCPProject), CodeMissingField)
	gcpRefused(t, without(gcpSet(t), GCPAgents, GCPAssets), CodeMissingField)
	// A project number as a JSON number is the number.
	imp, _ := gcpRead(t, replace(t, gcpSet(t), GCPProject, `"projectNumber": "424242424242"`, `"projectNumber": 424242424242`))
	if len(imp.Rows.Agents) != 8 {
		t.Errorf("%d agents", len(imp.Rows.Agents))
	}
	// An element with no name is counted, not read.
	imp, notices := gcpRead(t, replace(t, gcpSet(t), GCPAgents, `{"name":"projects/424242424242/locations/us-central1/reasoningEngines/5003","displayName":"editor-bot",`, `{"displayName":"editor-bot",`))
	if len(imp.Rows.Agents) != 7 || !hasNotice(notices, "1 gcp-agents elements had no identifier") {
		t.Errorf("%d agents, %q", len(imp.Rows.Agents), notices)
	}
}

func TestGCPOrderAndShape(t *testing.T) {
	files := gcpSet(t)
	// One object of the asset search, as the REST call answers.
	a := fixture(t, "gcp", GCPAssets)
	wrapped := append(without(files, GCPAssets), file(GCPAssets, `{"results":`+string(a.Data)+`}`))
	x, _ := gcpRead(t, files)
	y, _ := gcpRead(t, wrapped)
	x.Files, y.Files = nil, nil
	if !equalImports(x, y) {
		t.Error("an array root and an object root gave different rows")
	}
	// Two agent files with the pages swapped over give the same import.
	text := string(fixture(t, "gcp", GCPAgents).Data)
	cut := strings.Index(text, `{"of":"us-central1","response":{"reasoningEngines":[`+"\n"+` {"name":"projects/424242424242/locations/us-central1/reasoningEngines/7001`)
	a1, a2 := file(GCPAgents, text[:cut]), file(GCPAgents, text[cut:])
	base := without(files, GCPAgents)
	p, _ := gcpRead(t, append(slices.Clone(base), a1, a2))
	q, _ := gcpRead(t, append(slices.Clone(base), a2, a1))
	if !equalImports(p, q) {
		t.Error("the order of two files of one kind changed the import")
	}
}

func TestGCPUnknownIdentityType(t *testing.T) {
	imp, _ := gcpRead(t, replace(t, gcpSet(t), GCPAgents, `"displayName":"default-bot","spec":{"agentFramework":"langgraph"}`, `"displayName":"default-bot","spec":{"identityType":"FUTURE"}`))
	if a := imp.agent("/5004"); !slices.Contains(a.Unreadable, "identityType") || a.Identities[0].ID != gcpDefault {
		t.Errorf("%+v", a)
	}
}

func init() {
	provCases = append(provCases, provCase{
		name: "gcp", provider: GCP, account: gcpProject, set: gcpSet, hostKind: GCPAgents,
		foreign: func(t testing.TB, f []File) []File {
			return replace(t, f, GCPAgents, "projects/424242424242/locations/us-central1/reasoningEngines/5003", "projects/999999999999/locations/us-central1/reasoningEngines/5003")
		},
		partial: func(t testing.TB, f []File) []File {
			return replace(t, f, GCPAgents, `"of":"europe-west4","response":{}`, `"of":"europe-west4","response":{"nextPageToken":"tok"}`)
		},
		wrongKind: func(t testing.TB, f []File) []File {
			return replace(t, f, GCPAgents, `"displayName":"support-bot"`, `"displayName":5`)
		},
		errorBody: `{"error":{"code":403,"message":"The caller does not have permission","status":"PERMISSION_DENIED"}}`,
	})
}

// FuzzReadGCP replaces one file of the Google Cloud set with arbitrary bytes.
// A reader may refuse the set; it must never panic, and what it reads must
// stay inside the account and be storable.
func FuzzReadGCP(f *testing.F) {
	set := gcpSet(f)
	for i, fl := range set {
		f.Add(byte(i), fl.Data)
		f.Add(byte(i), []byte(`{"of":"x","response":{"reasoningEngines":[{"name":"projects/acme-agents/locations/x/reasoningEngines/1"}]}}`))
		f.Add(byte(i), []byte(`[{"bindings":[{"role":"roles/owner","members":["allUsers"]}]}]`))
		f.Add(byte(i), []byte(`{"error":{"code":1}}`))
	}
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		files := slices.Clone(set)
		i := int(k) % len(files)
		files[i].Data = data
		o := gcpOpts(t)
		imp, _, err := Read(files, o)
		if err != nil {
			return
		}
		for _, a := range imp.Rows.Agents {
			if !strings.HasPrefix(a.Resource, "projects/"+gcpNumber+"/") {
				t.Fatalf("an agent outside the project: %q", a.Resource)
			}
		}
		for _, g := range imp.Rows.Grants {
			if g.Resource != "projects/"+gcpProject {
				t.Fatalf("a grant outside the project: %q", g.Resource)
			}
		}
		gz, _, err := Encode(imp, o.Engine, o.Key)
		if err != nil {
			t.Fatalf("a read set cannot be stored: %v", err)
		}
		if _, err := Decode(gz); err != nil {
			t.Fatalf("a stored set cannot be read back: %v", err)
		}
	})
}
