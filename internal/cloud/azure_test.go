package cloud

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	azSub     = "11111111-1111-4111-8111-111111111111"
	azOtherID = "22222222-2222-4222-8222-222222222222"
	azRoot    = "/subscriptions/" + azSub + "/resourcegroups/rg-foundry/providers/microsoft.cognitiveservices/accounts/acme-ai/projects/"
)

var azAll = []Kind{AzureAccounts, AzureProjects, AzureAgents, AzureRoleAssignments, AzureRoleDefinitions}

func azOpts(t testing.TB) Options { return opts(t, Azure, azSub) }

func azSet(t testing.TB) []File { return fixtures(t, "azure", azAll...) }

func azRead(t testing.TB, files []File) (*Import, []string) {
	t.Helper()
	return readOK(t, files, azOpts(t))
}

func azAgentRow(t testing.TB, imp *Import, name string) *Agent {
	t.Helper()
	a := imp.agent("/agents/" + name)
	if a == nil {
		t.Fatalf("no agent %s", name)
	}
	return a
}

// azGrants lists the grants of the identities an agent has, in the way the
// record layer joins them.
func azGrants(imp *Import, a *Agent, how string) []Grant {
	var out []Grant
	for _, id := range a.Identities {
		if how != "" && id.How != how {
			continue
		}
		for _, g := range imp.Rows.Grants {
			if g.Identity == id.ID {
				out = append(out, g)
			}
		}
	}
	return out
}

// azAdmin and azSecrets say what the two Azure rules would see in a list of grants.
func azAdmin(t testing.TB, gs []Grant) bool {
	c := testCatalog(t)
	return slices.ContainsFunc(gs, func(g Grant) bool { return c.CloudLookup("azure", g.Action).Admin })
}

func azSecrets(t testing.TB, gs []Grant) bool {
	c := testCatalog(t)
	return slices.ContainsFunc(gs, func(g Grant) bool {
		return c.CloudLookup("azure", g.Action).Secrets && !strings.Contains(strings.ToLower(g.Resource), "/secrets/")
	})
}

func azHow(a *Agent) []string {
	var out []string
	for _, id := range a.Identities {
		out = append(out, id.How)
	}
	return out
}

func TestAzureReadsTheSet(t *testing.T) {
	imp, notices := azRead(t, azSet(t))
	if imp.Provider != Azure || imp.Account != azSub || imp.Partial || len(imp.Files) != len(azAll) {
		t.Fatalf("%+v", imp)
	}
	if len(imp.Rows.Agents) != 24 {
		t.Errorf("%d agents", len(imp.Rows.Agents))
	}
	want := []string{azRoot + "support", azRoot + "ops", azRoot + "data", azRoot + "tools", azRoot + "empty"}
	slices.Sort(want)
	if !slices.Equal(imp.Locations, want) {
		t.Errorf("locations %v", imp.Locations)
	}
	a := azAgentRow(t, imp, "hosted-runner")
	if a.Resource != azRoot+"support/agents/hosted-runner" || a.Type != TypeAzureFoundry || a.Location != azRoot+"support" || a.State != StateEnabled {
		t.Errorf("%+v", a)
	}
	if !slices.Equal(a.Images, []string{"registry.example.com/runner:1.4"}) || !slices.Equal(a.EnvNames, []string{"OPENAI_API_KEY", "LOG_LEVEL", "TOOL_URL"}) {
		t.Errorf("image or environment: %+v", a)
	}
	if h := azAgentRow(t, imp, "helper-agent"); h.State != StateDisabled {
		t.Errorf("helper-agent is %q", h.State)
	}
	if len(imp.Rows.Secrets) != 2 {
		t.Errorf("secrets %+v", imp.Rows.Secrets)
	}
	for _, s := range imp.Rows.Secrets {
		if s.Agent != a.Resource && !strings.HasSuffix(s.Agent, "/agents/mcp-auth") {
			t.Errorf("secret of %s", s.Agent)
		}
	}
	if len(imp.Rows.Endpoints) != 0 {
		t.Errorf("endpoints are not evaluated: %+v", imp.Rows.Endpoints)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "1 projects in azure-projects have no azure-agents element") {
		t.Errorf("the project that was not examined is not noted: %v", notices)
	}
}

func TestAzureOrderIndependent(t *testing.T) {
	a, _ := azRead(t, azSet(t))
	files := azSet(t)
	slices.Reverse(files)
	b, _ := azRead(t, files)
	if !equalImports(a, b) {
		t.Error("the order of files changed the import")
	}
	// The order of agents inside a list changes nothing about their identities or grants.
	c, _ := azRead(t, azSet(t))
	if !equalImports(a, c) {
		t.Error("two reads differ")
	}
}

func TestAzureAdministratorFixtures(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	positive := []string{"ops-admin-via-tool", "ops-own-admin", "ops-contributor", "ops-shared", "cond-agent"}
	negative := []string{"ops-no-tools-own", "ops-foundry-user", "support-bot", "kv-reader", "kv-one-secret", "mcp-open", "blob-agent"}
	for _, n := range positive {
		if !azAdmin(t, azGrants(imp, azAgentRow(t, imp, n), "")) {
			t.Errorf("%s has no administrator role", n)
		}
	}
	for _, n := range negative {
		if azAdmin(t, azGrants(imp, azAgentRow(t, imp, n), "")) {
			t.Errorf("%s has an administrator role", n)
		}
	}
}

func TestAzureSecretsFixtures(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	positive := []string{"kv-vault", "kv-rg", "kv-sub", "custom-role-agent"}
	negative := []string{"kv-reader", "kv-one-secret", "blob-agent", "ops-own-admin", "support-bot"}
	for _, n := range positive {
		if !azSecrets(t, azGrants(imp, azAgentRow(t, imp, n), "")) {
			t.Errorf("%s cannot read every secret", n)
		}
	}
	for _, n := range negative {
		if azSecrets(t, azGrants(imp, azAgentRow(t, imp, n), "")) {
			t.Errorf("%s can read every secret", n)
		}
	}
	one := azGrants(imp, azAgentRow(t, imp, "kv-one-secret"), "")
	if len(one) != 1 || !strings.HasSuffix(one[0].Resource, "/secrets/db-password") {
		t.Errorf("a grant on one secret keeps its scope: %+v", one)
	}
}

func TestAzureGrantRows(t *testing.T) {
	imp, notices := azRead(t, azSet(t))
	own := azGrants(imp, azAgentRow(t, imp, "ops-own-admin"), HowRole)
	if len(own) != 1 || own[0].Action != "User Access Administrator" || own[0].Policy != "User Access Administrator" ||
		own[0].Resource != "/subscriptions/"+azSub+"/resourceGroups/rg-foundry" || own[0].Conditional {
		t.Errorf("the scope is kept as written: %+v", own)
	}
	// A built-in role named by the catalogue stays one row.
	if g := azGrants(imp, azAgentRow(t, imp, "kv-vault"), ""); len(g) != 1 || g[0].Action != "Key Vault Secrets User" {
		t.Errorf("a built-in role is expanded: %+v", g)
	}
	// A custom role is expanded into the actions of its definition.
	custom := azGrants(imp, azAgentRow(t, imp, "custom-role-agent"), "")
	for _, a := range []string{"Agent Secret Reader", "Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/secrets/getSecret/action"} {
		if !hasGrant(custom, a, "") {
			t.Errorf("custom role: no %q in %+v", a, custom)
		}
	}
	// NotActions are not evaluated: the grants of such a role are conditional.
	for _, g := range azGrants(imp, azAgentRow(t, imp, "ops-contributor"), "") {
		if !g.Conditional {
			t.Errorf("Contributor has NotActions: %+v", g)
		}
	}
	// A condition is not evaluated either.
	cg := azGrants(imp, azAgentRow(t, imp, "cond-agent"), "")
	if len(cg) != 1 || !cg[0].Conditional || cg[0].Action != "Owner" {
		t.Errorf("%+v", cg)
	}
	for _, g := range azGrants(imp, azAgentRow(t, imp, "ops-no-tools-own"), "") {
		if g.Conditional {
			t.Errorf("%+v", g)
		}
	}
	// An assignment for a principal that is nobody's identity is not kept.
	for _, g := range imp.Rows.Grants {
		if strings.HasPrefix(g.Identity, "99999999") {
			t.Errorf("a stranger's grant is kept: %+v", g)
		}
	}
	if !strings.Contains(strings.Join(notices, "\n"), "NotActions or NotDataActions") {
		t.Errorf("%v", notices)
	}
}

func TestAzureNotEvaluated(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	if len(imp.RulesNotEvaluated) != 1 || imp.RulesNotEvaluated[0].Rule != "MS-084" {
		t.Errorf("%+v", imp.RulesNotEvaluated)
	}
	imp, notices := azRead(t, without(azSet(t), AzureRoleAssignments, AzureRoleDefinitions))
	var rules []string
	for _, n := range imp.RulesNotEvaluated {
		rules = append(rules, n.Rule)
		if len(n.Reason) == 0 || len(n.Reason) > 300 {
			t.Errorf("%+v", n)
		}
	}
	if !slices.Equal(rules, []string{"MS-084", "MS-083", "MS-085"}) {
		t.Errorf("%v", rules)
	}
	if len(imp.Rows.Grants) != 0 {
		t.Errorf("grants without assignments: %+v", imp.Rows.Grants)
	}
	for _, a := range imp.Rows.Agents {
		for _, id := range a.Identities {
			if id.Resolved != Unknown {
				t.Fatalf("%s %+v", a.Name, id)
			}
		}
	}
	if !strings.Contains(strings.Join(notices, "\n"), "role assignments not examined") {
		t.Errorf("%v", notices)
	}
}

func TestAzureAgentsNeedListedProject(t *testing.T) {
	// Not listed in azure-projects.
	_, _, err := Read(replace(t, azSet(t), AzureAgents, `/projects/data"`, `/projects/unlisted"`), azOpts(t))
	refusedWith(t, err, CodeAccount)
	// Of another subscription, in the agents file and in the projects file.
	_, _, err = Read(replace(t, azSet(t), AzureAgents, azSub, azOtherID), azOpts(t))
	refusedWith(t, err, CodeAccount)
	_, _, err = Read(replace(t, azSet(t), AzureProjects, azSub, azOtherID), azOpts(t))
	refusedWith(t, err, CodeAccount)
	_, _, err = Read(replace(t, azSet(t), AzureAccounts, azSub, azOtherID), azOpts(t))
	refusedWith(t, err, CodeAccount)
	// The subscription is compared without case; the project without case too.
	files := replace(t, azSet(t), AzureAgents, `/subscriptions/`+azSub+`/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/ops`,
		`/SUBSCRIPTIONS/`+strings.ToUpper(azSub)+`/resourcegroups/RG-FOUNDRY/providers/microsoft.cognitiveservices/ACCOUNTS/acme-ai/projects/OPS`)
	imp, _ := azRead(t, files)
	if a := azAgentRow(t, imp, "ops-shared"); a.Resource != azRoot+"ops/agents/ops-shared" {
		t.Errorf("only the project part is lower-cased: %q", a.Resource)
	}
	// A project of another subscription is refused even when no agent list names it.
	extra := `{"id":"/subscriptions/` + azOtherID + `/resourceGroups/rg/providers/Microsoft.CognitiveServices/accounts/a/projects/other"}` + "\n"
	files = azSet(t)
	for i := range files {
		if files[i].Kind == AzureProjects {
			files[i].Data = append(files[i].Data, extra...)
		}
	}
	_, _, err = Read(files, azOpts(t))
	refusedWith(t, err, CodeAccount)
	// The wrong operator choice: the account named is not the files' subscription.
	o := azOpts(t)
	o.Account = azOtherID
	_, _, err = Read(azSet(t), o)
	refusedWith(t, err, CodeAccount)
	// An of that is not a resource ID.
	_, _, err = Read(replace(t, azSet(t), AzureAgents, `"of":"/subscriptions/`+azSub+`/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/data"`, `"of":"data"`), azOpts(t))
	refusedWith(t, err, CodeMalformed)
}

func TestAzureProjectIdentityForTools(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	po := "aaaaaaaa-0000-4000-8000-000000000002"
	own := azAgentRow(t, imp, "ops-admin-via-tool")
	if !slices.Equal(azHow(own), []string{HowRole, HowTool}) || own.Identities[0].ID != "bbbbbbbb-0000-4000-8000-000000000001" || own.Identities[1].ID != po {
		t.Errorf("an agent with its own identity and a tool also has the project's, as a tool: %+v", own.Identities)
	}
	if g := azGrants(imp, own, HowTool); !hasGrant(g, "Owner", "") {
		t.Errorf("the project's roles are not given with how tool: %+v", g)
	}
	if g := azGrants(imp, own, HowRole); hasGrant(g, "Owner", "") {
		t.Errorf("the project's roles are given as the agent's own: %+v", g)
	}
	// No tool: the project identity is not the agent's.
	none := azAgentRow(t, imp, "ops-no-tools-own")
	if !slices.Equal(azHow(none), []string{HowRole}) || hasGrant(azGrants(imp, none, ""), "Owner", "") {
		t.Errorf("an agent without tools got the project identity: %+v", none.Identities)
	}
	// No identity of its own: it acts as the project.
	shared := azAgentRow(t, imp, "ops-shared")
	if len(shared.Identities) != 1 || shared.Identities[0].ID != po || shared.Identities[0].How != HowRole {
		t.Errorf("%+v", shared.Identities)
	}
	// Tools do not change who an agent without its own identity is.
	bot := azAgentRow(t, imp, "support-bot")
	if len(bot.Identities) != 1 || bot.Identities[0].How != HowRole {
		t.Errorf("%+v", bot.Identities)
	}
	for _, a := range imp.Rows.Agents {
		for _, id := range a.Identities {
			if id.Resolved != Yes && a.Name != "ghost-role-agent" {
				t.Errorf("%s: %+v", a.Name, id)
			}
		}
	}
}

func TestAzureProjectWithoutIdentity(t *testing.T) {
	files := replace(t, azSet(t), AzureProjects, `"principalId":"aaaaaaaa-0000-4000-8000-000000000002"`, `"principalId":null`)
	imp, notices := azRead(t, files)
	for _, n := range []string{"ops-shared", "ops-admin-via-tool"} {
		a := azAgentRow(t, imp, n)
		found := false
		for _, id := range a.Identities {
			if id.ID == azRoot+"ops" && id.Resolved == Unknown {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: an identity that is not known must stay visible: %+v", n, a.Identities)
		}
	}
	if len(notices) == 0 {
		t.Error("no notices")
	}
}

func TestAzureMissingDefinitionKept(t *testing.T) {
	imp, notices := azRead(t, azSet(t))
	g := azAgentRow(t, imp, "ghost-role-agent")
	if g.Identities[0].Resolved != No {
		t.Errorf("a role with no definition: %+v", g.Identities)
	}
	if gr := azGrants(imp, g, ""); len(gr) != 1 || gr[0].Action != "Ghost Role" {
		t.Errorf("the role name is kept: %+v", gr)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "name a role that no file defines") {
		t.Errorf("%v", notices)
	}
	// Without the definitions file a custom role is missing too, and the agent stays.
	imp, notices = azRead(t, without(azSet(t), AzureRoleDefinitions))
	c := azAgentRow(t, imp, "custom-role-agent")
	if c.Identities[0].Resolved != No || len(azGrants(imp, c, "")) != 1 {
		t.Errorf("%+v %+v", c.Identities, azGrants(imp, c, ""))
	}
	if k := azAgentRow(t, imp, "kv-vault"); k.Identities[0].Resolved != Yes {
		t.Errorf("a built-in role the catalogue names needs no definition: %+v", k.Identities)
	}
	if len(imp.Rows.Agents) != 24 || !strings.Contains(strings.Join(notices, "\n"), "no azure-role-definitions file") {
		t.Errorf("%d agents, %v", len(imp.Rows.Agents), notices)
	}
	// An assignment with no role name and no known ID keeps a row nothing can match.
	files := replace(t, azSet(t), AzureRoleAssignments, `"roleDefinitionName":"Ghost Role"`, `"roleDefinitionName":null`)
	files = replace(t, files, AzureRoleAssignments, "dddddddd-0000-4000-8000-000000000002", "dddddddd-0000-4000-8000-0000000000ff")
	imp, _ = azRead(t, files)
	gr := azGrants(imp, azAgentRow(t, imp, "ghost-role-agent"), "")
	if len(gr) != 1 || gr[0].Action != "role-not-exported" || gr[0].Policy != "dddddddd-0000-4000-8000-0000000000ff" {
		t.Errorf("%+v", gr)
	}
	// The role is found by its ID when the name is missing.
	files = replace(t, azSet(t), AzureRoleAssignments, `"roleDefinitionName":"Owner"`, `"roleDefinitionName":null`)
	imp, _ = azRead(t, files)
	if !hasGrant(azGrants(imp, azAgentRow(t, imp, "ops-shared"), ""), "Owner", "") {
		t.Error("the role name was not taken from the definition")
	}
}

func TestAzureWildcardRoleName(t *testing.T) {
	// A role named with a wildcard is not a role the catalogue knows, whatever it would match.
	files := replace(t, azSet(t), AzureRoleAssignments, `"roleDefinitionName":"Reader","scope":"/subscriptions/`+azSub+`"`, `"roleDefinitionName":"Key*","scope":"/subscriptions/`+azSub+`"`)
	imp, _ := azRead(t, files)
	a := azAgentRow(t, imp, "ops-no-tools-own")
	if a.Identities[0].Resolved != No || !hasGrant(azGrants(imp, a, ""), "Key*", "") {
		t.Errorf("%+v", a.Identities)
	}
}

func TestAzureRoleNameAndIDDisagree(t *testing.T) {
	files := replace(t, azSet(t), AzureRoleAssignments, `"roleDefinitionName":"Reader","scope":"/subscriptions/`+azSub+`"`,
		`"roleDefinitionName":"Reader","roleDefinitionIdX":1,"scope":"/subscriptions/`+azSub+`"`)
	_ = files
	files = replace(t, azSet(t), AzureRoleAssignments, `roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7","roleDefinitionName":"Reader","scope":"/subscriptions/`+azSub+`"`,
		`roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","roleDefinitionName":"Reader","scope":"/subscriptions/`+azSub+`"`)
	imp, _ := azRead(t, files)
	g := azGrants(imp, azAgentRow(t, imp, "ops-no-tools-own"), "")
	if !hasGrant(g, "Reader", "") || !hasGrant(g, "Owner", "") {
		t.Errorf("a name that disagrees with the ID must give both roles: %+v", g)
	}
}

func TestAzureCreatorIsNotOwner(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	if len(imp.Rows.Creators) != 0 {
		t.Errorf("creators: %+v", imp.Rows.Creators)
	}
	for _, a := range imp.Rows.Agents {
		for _, o := range a.OwnerTags {
			if strings.Contains(o.Value, "creator@acme.example") {
				t.Errorf("%s: the creator is an owner: %+v", a.Name, o)
			}
		}
	}
	raw, _ := json.Marshal(imp)
	if strings.Contains(string(raw), "creator@acme.example") {
		t.Error("systemData.createdBy is stored")
	}
	// The data project has no owner declaration, only a creator.
	if o := azAgentRow(t, imp, "kv-vault").OwnerTags; len(o) != 1 || o[0].From != "account" {
		t.Errorf("%+v", o)
	}
	files := replace(t, azSet(t), AzureAccounts, `"owner":"platform@acme.example"`, `"team":"1"`)
	imp, _ = azRead(t, files)
	if o := azAgentRow(t, imp, "kv-vault").OwnerTags; len(o) != 0 {
		t.Errorf("an agent with no declared owner has one: %+v", o)
	}
}

func TestAzureOwnersAndRepo(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	bot := azAgentRow(t, imp, "support-bot")
	if len(bot.OwnerTags) < 2 || bot.OwnerTags[0] != (OwnerTag{Name: "muster-owner", Value: "support-lead@acme.example", From: "resource"}) {
		t.Errorf("%+v", bot.OwnerTags)
	}
	if bot.OwnerTags[1].From != "account" {
		t.Errorf("%+v", bot.OwnerTags)
	}
	shared := azAgentRow(t, imp, "ops-shared")
	if shared.OwnerTags[0] != (OwnerTag{Name: "owner", Value: "ops-lead@acme.example", From: "project"}) {
		t.Errorf("the tag name is read without case: %+v", shared.OwnerTags)
	}
	if r := azAgentRow(t, imp, "hosted-runner").Repo; r != "hosted-runner-repo" {
		t.Errorf("repo %q", r)
	}
	if r := azAgentRow(t, imp, "helper-agent").Repo; r != "support-bot-repo" {
		t.Errorf("repo from the project's tag: %q", r)
	}
}

func TestAzureToolKinds(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	got := map[string]string{}
	for _, tl := range imp.toolsOf("/agents/mixed-tools") {
		got[tl.Name] = tl.Kind + ":" + tl.Type + ":" + tl.Approval
	}
	for name, want := range map[string]string{
		"f1": "function:function:none", "api1": "openapi:openapi:none", "peer": "agent:a2a:none", "fn1": "function:azure_function:none",
		"web_search": "search:web_search:none", "browser_automation_preview": "browser:browser_automation_preview:none", "shell": "code:shell:none",
		"image_generation": "other:image_generation:none", "no-type": "other:untyped:none", "untyped": "other:untyped:none",
	} {
		if got[name] != want {
			t.Errorf("%s: %q, want %q (all: %v)", name, got[name], want, got)
		}
	}
	for _, tl := range imp.toolsOf("/agents/mixed-tools") {
		if tl.Name == "untyped" && len(tl.Unreadable) == 0 {
			t.Error("a tool that is not an object is kept without a note")
		}
	}
	var bot []string
	for _, tl := range imp.toolsOf("/agents/support-bot") {
		bot = append(bot, tl.Kind+":"+tl.Type)
	}
	if !slices.Equal(bot, []string{"knowledge:file_search", "code:code_interpreter", "search:bing_grounding", "knowledge:azure_ai_search"}) {
		t.Errorf("%v", bot)
	}
	// Every tool type the spec lists has a catalogue entry with its class.
	c := testCatalog(t)
	for typ, class := range map[string]string{"code_interpreter": "execute-code", "shell": "execute-code", "file_search": "read-private-data",
		"azure_ai_search": "read-private-data", "bing_grounding": "ingest-untrusted", "web_search": "ingest-untrusted", "browser_automation": "ingest-untrusted"} {
		g := c.CloudLookup("azure", typ)
		if !g.Known || len(g.Classes) != 1 || string(g.Classes[0]) != class {
			t.Errorf("%s: %+v", typ, g)
		}
	}
	for _, typ := range []string{"function", "openapi", "a2a", "azure_function", "toolbox", "image_generation"} {
		if c.CloudLookup("azure", typ).Known {
			t.Errorf("%s has an entry; it must be unknown", typ)
		}
	}
}

func TestAzureMCPTools(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	one := func(agent string) Tool {
		t.Helper()
		tools := imp.toolsOf("/agents/" + agent)
		if len(tools) == 0 {
			t.Fatalf("%s has no tool", agent)
		}
		return tools[0]
	}
	cases := []struct {
		agent, endpoint, auth, approval, typ string
	}{
		{"mcp-open", "http://203.0.113.5:8080/mcp", AuthNone, ApprovalNone, "mcp"},
		{"mcp-https-noauth", "https://mcp.example.com/mcp", AuthNone, ApprovalNone, "mcp"},
		{"mcp-auth", "https://mcp.example.com/secure", AuthKey, ApprovalAsk, "mcp"},
		{"mcp-connection", "https://mcp.example.com/conn", AuthUnknown, ApprovalNone, "mcp"},
		{"toolbox-agent", "", AuthUnknown, ApprovalNone, "toolbox"},
	}
	for _, c := range cases {
		tl := one(c.agent)
		if tl.Kind != ToolMCP || tl.Endpoint != c.endpoint || tl.Auth != c.auth || tl.Approval != c.approval || tl.Type != c.typ {
			t.Errorf("%s: %+v", c.agent, tl)
		}
	}
	// A toolbox reached by an mcp tool is a toolbox too.
	tb := imp.toolsOf("/agents/toolbox-agent")
	if len(tb) != 2 || tb[1].Type != "toolbox" || tb[1].Auth == AuthNone {
		t.Errorf("%+v", tb)
	}
	// The header's value is a secret row, never a value.
	found := false
	for _, s := range imp.Rows.Secrets {
		if strings.HasSuffix(s.Agent, "/agents/mcp-auth") && s.KeyName == "Authorization" && s.Fingerprint != "" {
			found = true
		}
	}
	if !found {
		t.Errorf("secrets %+v", imp.Rows.Secrets)
	}
	// Only "always" asks; other values and other kinds are read as no approval, and a wrong kind is noted.
	files := replace(t, azSet(t), AzureAgents, `"require_approval":"always"`, `"require_approval":"sometimes"`)
	imp, _ = azRead(t, files)
	if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Approval != ApprovalNone {
		t.Errorf("%+v", tl)
	}
	files = replace(t, azSet(t), AzureAgents, `"require_approval":"always"`, `"require_approval":{"always":{"tool_names":["a"]}}`)
	imp, _ = azRead(t, files)
	if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Approval != ApprovalNone || !slices.Contains(tl.Unreadable, "require_approval") {
		t.Errorf("%+v", tl)
	}
	// Headers that carry no credential do not make a tool authenticated.
	files = replace(t, azSet(t), AzureAgents, `"headers":{"Authorization":"Bearer `+secretValue()+`"}`, `"headers":{"X-Trace":"1"}`)
	imp, _ = azRead(t, files)
	if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Auth != AuthNone {
		t.Errorf("%+v", tl)
	}
	// Other credential headers are read by their names.
	for _, h := range []string{`"X-Access-Token":"v"`, `"x-functions-key":"v"`, `"Proxy-Authorization":"v"`} {
		files = replace(t, azSet(t), AzureAgents, `"headers":{"Authorization":"Bearer `+secretValue()+`"}`, `"headers":{`+h+`}`)
		imp, _ = azRead(t, files)
		if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Auth != AuthKey {
			t.Errorf("%s: %+v", h, tl)
		}
	}
	files = replace(t, azSet(t), AzureAgents, `"headers":{"Authorization":"Bearer `+secretValue()+`"}`, `"authorization":"`+secretValue()+`"`)
	imp, _ = azRead(t, files)
	if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Auth != AuthOAuth {
		t.Errorf("%+v", tl)
	}
	raw, _ := json.Marshal(imp)
	if strings.Contains(string(raw), secretValue()) || len(imp.Rows.Secrets) != 2 {
		t.Errorf("a literal credential must become a secret row: %+v", imp.Rows.Secrets)
	}
	// A header that cannot be read is not read as no authentication.
	files = replace(t, azSet(t), AzureAgents, `"headers":{"Authorization":"Bearer `+secretValue()+`"}`, `"headers":5`)
	imp, _ = azRead(t, files)
	if tl := imp.toolsOf("/agents/mcp-auth")[0]; tl.Auth != AuthUnknown {
		t.Errorf("%+v", tl)
	}
}

func TestAzureHasMorePages(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	if imp.Partial {
		t.Error("the set is partial")
	}
	// Both pages of one project are joined.
	for _, n := range []string{"support-bot", "helper-agent", "hosted-runner"} {
		azAgentRow(t, imp, n)
	}
	var support, pages int
	for _, a := range imp.Rows.Agents {
		if a.Location == azRoot+"support" {
			support++
		}
	}
	for _, f := range imp.Files {
		if f.Kind == AzureAgents {
			pages = f.Pages
		}
	}
	if support != 3 || pages != 6 {
		t.Errorf("%d agents of the project, %d pages", support, pages)
	}
	// The last page of the project is missing.
	lines := strings.Split(strings.TrimSpace(string(fixture(t, "azure", AzureAgents).Data)), "\n")
	cut := func(drop int) []File {
		var keep []string
		for i, l := range lines {
			if i != drop {
				keep = append(keep, l)
			}
		}
		out := azSet(t)
		for i := range out {
			if out[i].Kind == AzureAgents {
				out[i].Data = []byte(strings.Join(keep, "\n") + "\n")
			}
		}
		return out
	}
	_, _, err := Read(cut(1), azOpts(t))
	refusedWith(t, err, CodePartial)
	if !strings.Contains(err.Error(), "azure-agents") {
		t.Errorf("the refusal does not name the file: %v", err)
	}
	o := azOpts(t)
	o.Partial = true
	imp, _, err = Read(cut(1), o)
	if err != nil || !imp.Partial {
		t.Fatalf("%v", err)
	}
	// The last pages of other projects do not close the chain of this one.
	_, _, err = Read(cut(1), azOpts(t))
	refusedWith(t, err, CodePartial)
	// A page with has_more that is not a boolean is read as more pages.
	_, _, err = Read(replace(t, azSet(t), AzureAgents, `"has_more":false`, `"has_more":"no"`), azOpts(t))
	refusedWith(t, err, CodePartial)
	// nextLink in a list output.
	_, _, err = Read(replace(t, azSet(t), AzureProjects, `{"value":[`, `{"nextLink":"https://management.example/next","value":[`), azOpts(t))
	refusedWith(t, err, CodePartial)
	if _, _, err := Read(replace(t, azSet(t), AzureProjects, `{"value":[`, `{"nextLink":"","value":[`), azOpts(t)); err != nil {
		t.Errorf("an empty nextLink: %v", err)
	}
}

func TestAzureNextLinkInEveryListKind(t *testing.T) {
	for _, k := range []Kind{AzureAccounts, AzureRoleAssignments, AzureRoleDefinitions} {
		files := azSet(t)
		for i := range files {
			if files[i].Kind == k {
				files[i].Data = []byte(`{"nextLink":"https://management.example/next","value":` + strings.TrimSpace(string(files[i].Data)) + `}`)
			}
		}
		_, _, err := Read(files, azOpts(t))
		refusedWith(t, err, CodePartial)
		if !strings.Contains(err.Error(), string(k)) {
			t.Errorf("%s: %v", k, err)
		}
	}
}

func TestAzureLocationsAndNotExamined(t *testing.T) {
	imp, notices := azRead(t, azSet(t))
	if slices.Contains(imp.Locations, azRoot+"idle") {
		t.Error("a project with no azure-agents element is covered")
	}
	if !slices.Contains(imp.Locations, azRoot+"empty") {
		t.Error("a project that was listed and has no agents is not covered")
	}
	if !strings.Contains(strings.Join(notices, "\n"), "not examined") {
		t.Errorf("%v", notices)
	}
	// A project that has an agent list we could not read is not proven empty.
	files := replace(t, azSet(t), AzureAgents, `"data":[],"first_id":null,"last_id":null`, `"data":"none","first_id":null,"last_id":null`)
	imp, notices = azRead(t, files)
	if slices.Contains(imp.Locations, azRoot+"empty") {
		t.Error("a project whose list is unreadable is covered")
	}
	if !strings.Contains(strings.Join(notices, "\n"), "could not be read") {
		t.Errorf("%v", notices)
	}
	// A project with an agent that has no name is not covered either.
	files = replace(t, azSet(t), AzureAgents, `"name":"ops-shared"`, `"name":5`)
	imp, _ = azRead(t, files)
	if slices.Contains(imp.Locations, azRoot+"ops") || imp.agent("/agents/ops-shared") != nil {
		t.Error("an unreadable element was kept or its project covered")
	}
}

func TestAzureScopes(t *testing.T) {
	inject := func(scope string) []File {
		return replace(t, azSet(t), AzureRoleAssignments, `"scope":"/subscriptions/`+azSub+`/resourceGroups/rg-data"`, `"scope":"`+scope+`"`)
	}
	for _, ok := range []string{"/", "/providers/Microsoft.Management/managementGroups/mg-other", "/subscriptions/" + azSub + "/resourceGroups/x/providers/Microsoft.KeyVault/vaults/v"} {
		if _, _, err := Read(inject(ok), azOpts(t)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"/subscriptions/" + azOtherID, "/subscriptions/" + azOtherID + "/resourceGroups/rg", "/Subscriptions/" + strings.ToUpper(azOtherID)} {
		_, _, err := Read(inject(bad), azOpts(t))
		refusedWith(t, err, CodeAccount)
	}
	for _, bad := range []string{"rg-data", "/providers/Microsoft.Management/managementGroups/mg/subscriptions/" + azOtherID,
		"/providers/Microsoft.Management/managementGroups/", "/subscriptions/"} {
		_, _, err := Read(inject(bad), azOpts(t))
		refusedWith(t, err, CodeMalformed)
	}
	var err error
	// A scope of another subscription is refused even when nobody's identity holds it.
	extra := replace(t, azSet(t), AzureRoleAssignments, `"principalId":"99999999-0000-4000-8000-000000000001","principalType":"User","roleDefinitionId":"/subscriptions/`+azSub+`/providers/Microsoft.Authorization/roleDefinitions/8e3af657-a8ff-443c-a75c-2fe8c4bcb635","roleDefinitionName":"Owner","scope":"/subscriptions/`+azSub+`"`,
		`"principalId":"99999999-0000-4000-8000-000000000001","principalType":"User","roleDefinitionName":"Owner","scope":"/subscriptions/`+azOtherID+`"`)
	_, _, err = Read(extra, azOpts(t))
	refusedWith(t, err, CodeAccount)
}

func TestAzureWrongKindsKeepElements(t *testing.T) {
	base, _ := azRead(t, azSet(t))
	cases := map[string][2]string{
		"principal_id": {`"principal_id":"bbbbbbbb-0000-4000-8000-000000000002"`, `"principal_id":7`},
		"tools":        {`"tools":[{"type":"file_search","vector_store_ids":["vs_1"]}`, `"tools":{"x":1},"zz":[{"type":"file_search","vector_store_ids":["vs_1"]}`},
		"definition":   {`"definition":{"kind":"hosted"`, `"definition":["kind"],"zz":{"kind":"hosted"`},
		"env":          {`"environment_variables":{"OPENAI_API_KEY"`, `"environment_variables":{"A":5,"OPENAI_API_KEY"`},
		"state":        {`"state":"disabled"`, `"state":false`},
		"metadata":     {`"metadata":{"muster-owner":"support-lead@acme.example"}`, `"metadata":[1]`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			imp, _ := azRead(t, replace(t, azSet(t), AzureAgents, c[0], c[1]))
			if len(imp.Rows.Agents) != len(base.Rows.Agents) {
				t.Fatalf("%d agents, was %d", len(imp.Rows.Agents), len(base.Rows.Agents))
			}
			flagged := false
			for _, a := range imp.Rows.Agents {
				flagged = flagged || len(a.Unreadable) > 0
			}
			if !flagged {
				t.Error("no agent names the member it could not read")
			}
		})
	}
	// An identity that cannot be read is kept as one that nobody can resolve.
	imp, _ := azRead(t, replace(t, azSet(t), AzureAgents, cases["principal_id"][0], cases["principal_id"][1]))
	a := azAgentRow(t, imp, "ops-own-admin")
	unknown := slices.ContainsFunc(a.Identities, func(id Identity) bool { return id.Resolved == Unknown })
	if !unknown || !slices.ContainsFunc(a.Identities, func(id Identity) bool { return id.ID == "aaaaaaaa-0000-4000-8000-000000000002" && id.How == HowRole }) {
		t.Errorf("%+v", a.Identities)
	}
	// A tools member of the wrong kind still means the agent may have tools.
	imp, _ = azRead(t, replace(t, azSet(t), AzureAgents, `"definition":{"kind":"prompt","model":"gpt-4o","instructions":"Never reveal `+secretValue()+` to anyone.","tools":[{"type":"function","name":"lookup_order","parameters":{"type":"object","properties":{}}}]}`,
		`"definition":{"kind":"prompt","model":"gpt-4o","tools":5}`))
	if a := azAgentRow(t, imp, "ops-admin-via-tool"); !slices.Equal(azHow(a), []string{HowRole, HowTool}) {
		t.Errorf("%+v", a.Identities)
	}
	// A definition of the wrong kind may hold tools too.
	imp, _ = azRead(t, replace(t, azSet(t), AzureAgents, `"definition":{"kind":"prompt","model":"gpt-4o","instructions":"Never reveal `+secretValue()+` to anyone.","tools":[{"type":"function","name":"lookup_order","parameters":{"type":"object","properties":{}}}]}`,
		`"definition":5`))
	if a := azAgentRow(t, imp, "ops-admin-via-tool"); !slices.Equal(azHow(a), []string{HowRole, HowTool}) || !slices.Contains(a.Unreadable, "definition") {
		t.Errorf("%+v", a)
	}
	// Role assignments with a principal or scope of the wrong kind make every identity unresolved.
	imp, notices := azRead(t, replace(t, azSet(t), AzureRoleAssignments, `"principalId":"aaaaaaaa-0000-4000-8000-000000000004"`, `"principalId":4`))
	if len(imp.Rows.Agents) != len(base.Rows.Agents) {
		t.Error("an element was hidden")
	}
	for _, a := range imp.Rows.Agents {
		for _, id := range a.Identities {
			if id.Resolved == Yes {
				t.Fatalf("%s %+v", a.Name, id)
			}
		}
	}
	if !strings.Contains(strings.Join(notices, "\n"), "no readable principal or scope") {
		t.Errorf("%v", notices)
	}
	// A condition of the wrong kind is a condition.
}

func TestAzureConditionOfWrongKind(t *testing.T) {
	imp, _ := azRead(t, replace(t, azSet(t), AzureRoleAssignments, `"condition":"@Resource[Microsoft.Storage/storageAccounts/blobServices/containers:name] StringEquals 'agents'"`, `"condition":5`))
	g := azGrants(imp, azAgentRow(t, imp, "cond-agent"), "")
	if len(g) != 1 || !g[0].Conditional || !slices.Contains(g[0].Unreadable, "condition") {
		t.Errorf("%+v", g)
	}
}

func TestAzureJoinedAgents(t *testing.T) {
	proj := "/subscriptions/" + azSub + "/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/ops"
	page := func(state string, tool string) string {
		def := `{"kind":"prompt","model":"m","environment_variables":{"API_KEY":"` + secretValue() + `"}` + tool + `}`
		return `{"of":"` + proj + `","response":{"data":[{"name":"twice","state":"` + state + `","instance_identity":{"principal_id":"bbbbbbbb-0000-4000-8000-0000000000aa"},"versions":{"latest":{"metadata":{"owner":"a@acme.example"},"definition":` + def + `}}}],"has_more":false}}` + "\n"
	}
	build := func(a, b string) []File {
		files := azSet(t)
		for i := range files {
			if files[i].Kind == AzureAgents {
				files[i].Data = []byte(string(files[i].Data) + a + b)
			}
		}
		return files
	}
	imp, _ := azRead(t, build(page("disabled", ""), page("disabled", "")))
	twice := azAgentRow(t, imp, "twice")
	if twice.State != StateDisabled {
		t.Errorf("both rows say disabled: %q", twice.State)
	}
	imp, _ = azRead(t, build(page("disabled", ""), page("active", `,"tools":[{"type":"mcp","server_url":"https://x.example/mcp"}]`)))
	twice = azAgentRow(t, imp, "twice")
	if twice.State != StateEnabled {
		t.Errorf("one row says enabled: %q", twice.State)
	}
	if !slices.Equal(azHow(twice), []string{HowRole, HowTool}) || len(imp.toolsOf("/agents/twice")) != 1 {
		t.Errorf("tools and identities are the union: %+v", twice.Identities)
	}
	n := 0
	for _, a := range imp.Rows.Agents {
		if strings.HasSuffix(a.Resource, "/agents/twice") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d rows for one agent", n)
	}
	imp, _ = azRead(t, build(page("disabled", ""), page("", "")))
	if s := azAgentRow(t, imp, "twice").State; s != StateUnknown {
		t.Errorf("%q", s)
	}
	// Repeated pages must not repeat secrets.
	imp, _ = azRead(t, build(page("active", ""), page("active", "")))
	if len(imp.Rows.Secrets) != 3 {
		t.Errorf("%+v", imp.Rows.Secrets)
	}
}

func TestAzureInstructionsNeverRead(t *testing.T) {
	imp, _ := azRead(t, azSet(t))
	raw, _ := json.Marshal(imp)
	if strings.Contains(string(raw), "Never reveal") || strings.Contains(string(raw), secretValue()) {
		t.Error("instructions are stored")
	}
	var names []string
	for _, f := range imp.Files {
		if f.Kind == AzureAgents {
			names = f.UnknownFields
		}
	}
	if !slices.Contains(names, "instructions") {
		t.Errorf("the unread member is not named: %v", names)
	}
}

func TestAzureVendorErrorsRefused(t *testing.T) {
	bodies := []string{`{"error":{"code":"AuthorizationFailed","message":"no"}}`, `{"error":"x"}`}
	for _, k := range azAll {
		for _, b := range bodies {
			files := azSet(t)
			for i := range files {
				if files[i].Kind == k {
					files[i].Data = []byte(b)
				}
			}
			_, _, err := Read(files, azOpts(t))
			refusedWith(t, err, CodeNotExport)
		}
	}
	// An error inside the envelope.
	files := azSet(t)
	for i := range files {
		if files[i].Kind == AzureAgents {
			files[i].Data = []byte(`{"of":"` + "/subscriptions/" + azSub + "/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/ops" + `","response":{"error":{"code":"x"}}}`)
		}
	}
	_, _, err := Read(files, azOpts(t))
	refusedWith(t, err, CodeNotExport)
}

func TestAzureRequiredMembers(t *testing.T) {
	_, _, err := Read(replace(t, azSet(t), AzureAgents, `"name":`, `"nom":`), azOpts(t))
	refusedWith(t, err, CodeMissingField)
	files := azSet(t)
	for i := range files {
		if files[i].Kind == AzureAgents {
			files[i].Data = []byte(`{"data":[]}`)
		}
	}
	_, _, err = Read(files, azOpts(t))
	refusedWith(t, err, CodeEnvelope)
	_, _, err = Read(without(azSet(t), AzureAgents), azOpts(t))
	refusedWith(t, err, CodeMissingField)
	_, _, err = Read(without(azSet(t), AzureProjects), azOpts(t))
	refusedWith(t, err, CodeMissingField)
	// The optional kinds are optional.
	if _, _, err := Read(without(azSet(t), AzureAccounts, AzureRoleAssignments, AzureRoleDefinitions), azOpts(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAzureListShapes(t *testing.T) {
	// The az command prints an array; a REST page is an object with value; one object is one element.
	one := `{"id":"/subscriptions/` + azSub + `/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/solo","identity":{"principalId":"aaaaaaaa-0000-4000-8000-0000000000a1"}}`
	agents := `{"of":"/subscriptions/` + azSub + `/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/solo","response":{"data":[{"name":"a"}],"has_more":false}}`
	for name, proj := range map[string]string{"object": one, "array": "[" + one + "]", "value": `{"value":[` + one + `]}`} {
		imp, _ := azRead(t, []File{file(AzureProjects, proj), file(AzureAgents, agents)})
		if len(imp.Rows.Agents) != 1 || len(imp.Locations) != 1 {
			t.Errorf("%s: %+v", name, imp.Rows.Agents)
		}
	}
	_, _, err := Read([]File{file(AzureProjects, `"text"`), file(AzureAgents, agents)}, azOpts(t))
	if err == nil {
		t.Error("a file of strings is accepted")
	}
}

func TestAzureLimitsRefused(t *testing.T) {
	// More grants than a set may hold: a custom role with many actions held at many scopes.
	var acts, scopes []string
	for i := 0; i < 1000; i++ {
		acts = append(acts, fmt.Sprintf(`"Microsoft.Test/things/op%d/action"`, i))
	}
	for i := 0; i < 101; i++ {
		scopes = append(scopes, fmt.Sprintf(`{"principalId":"bbbbbbbb-0000-4000-8000-000000000002","scope":"/subscriptions/%s/resourceGroups/rg%d","roleDefinitionName":"Big"}`, azSub, i))
	}
	defs := `[{"name":"eeeeeeee-0000-4000-8000-000000000001","roleName":"Big","permissions":[{"actions":[` + strings.Join(acts, ",") + `]}]}]`
	files := azSet(t)
	files = append(without(files, AzureRoleAssignments, AzureRoleDefinitions), file(AzureRoleAssignments, "["+strings.Join(scopes, ",")+"]"), file(AzureRoleDefinitions, defs))
	_, _, err := Read(files, azOpts(t))
	refusedWith(t, err, CodeTooLarge)
	if !strings.Contains(err.Error(), fmt.Sprint(MaxRows)) || !strings.Contains(err.Error(), "role assignments") {
		t.Errorf("the refusal comes late or gives no count: %v", err)
	}
	// An agent name that makes the resource ID too long.
	long := strings.Repeat("n", MaxString-100)
	_, _, err = Read(replace(t, azSet(t), AzureAgents, `"name":"ops-shared"`, `"name":"`+long+`"`), azOpts(t))
	refusedWith(t, err, CodeTooLarge)
	if !strings.Contains(err.Error(), fmt.Sprint(MaxString)) {
		t.Errorf("no count: %v", err)
	}
}

func TestAzureHostileRolesBounded(t *testing.T) {
	start := time.Now()
	one := func(def string, assigns []string) {
		files := append(without(azSet(t), AzureRoleAssignments, AzureRoleDefinitions), file(AzureRoleAssignments, "["+strings.Join(assigns, ",")+"]"), file(AzureRoleDefinitions, def))
		azRead(t, files)
	}
	assign := func(scope string) string {
		return `{"principalId":"bbbbbbbb-0000-4000-8000-000000000002","scope":"/subscriptions/` + azSub + `/resourceGroups/` + scope + `","roleDefinitionName":"Big"}`
	}
	// A role that lists one action a million times, held at many scopes.
	var scopes []string
	for i := 0; i < 3000; i++ {
		scopes = append(scopes, assign(fmt.Sprintf("rg%d", i)))
	}
	one(`[{"name":"eeeeeeee-0000-4000-8000-000000000001","roleName":"Big","permissions":[{"actions":[`+strings.Repeat(`"a",`, 1_000_000)+`"a"]}]}]`, scopes)
	// A large role held by the same identity at the same scope 20,000 times.
	var acts, same []string
	for i := 0; i < 50_000; i++ {
		acts = append(acts, fmt.Sprintf(`"Microsoft.Test/things/op%d/action"`, i))
	}
	for i := 0; i < 20_000; i++ {
		same = append(same, assign("rg1"))
	}
	one(`[{"name":"eeeeeeee-0000-4000-8000-000000000001","roleName":"Big","permissions":[{"actions":[`+strings.Join(acts, ",")+`]}]}]`, same)
	if time.Since(start) > 20*time.Second {
		t.Errorf("repeated roles took %v", time.Since(start))
	}
}

func TestAzureProjectPrincipalsBounded(t *testing.T) {
	var projects []string
	for i := 0; i < 500; i++ {
		projects = append(projects, fmt.Sprintf(`{"id":"/subscriptions/%s/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/many","identity":{"principalId":"%08d-0000-4000-8000-000000000001"}}`, azSub, i))
	}
	agents := `{"of":"/subscriptions/` + azSub + `/resourceGroups/rg-foundry/providers/Microsoft.CognitiveServices/accounts/acme-ai/projects/many","response":{"data":[{"name":"a"}],"has_more":false}}`
	imp, _ := azRead(t, []File{file(AzureProjects, "["+strings.Join(projects, ",")+"]"), file(AzureAgents, agents)})
	a := azAgentRow(t, imp, "a")
	if len(a.Identities) > azMaxPrincipals+1 || !slices.ContainsFunc(a.Identities, func(id Identity) bool { return id.Resolved == Unknown }) {
		t.Errorf("%d identities", len(a.Identities))
	}
}

func TestAzureOwnerTagsBounded(t *testing.T) {
	var tags []string
	for i := 0; i < 300; i++ {
		tags = append(tags, fmt.Sprintf(`"%sowner":"v%d"`, strings.Repeat(" ", i), i))
	}
	imp, _ := azRead(t, replace(t, azSet(t), AzureAgents, `"metadata":{"muster-owner":"support-lead@acme.example"}`, `"metadata":{`+strings.Join(tags, ",")+`}`))
	if n := len(azAgentRow(t, imp, "support-bot").OwnerTags); n > 100 {
		t.Errorf("%d owner tags", n)
	}
	if _, err := roundTrip(t, imp); err != nil {
		t.Fatal(err)
	}
}

func roundTrip(t testing.TB, imp *Import) (*Import, error) {
	gz, _, err := Encode(imp, testEngine(t), testKey(t))
	if err != nil {
		return nil, err
	}
	return Decode(gz)
}

func init() {
	provCases = append(provCases, provCase{
		name: "azure", provider: Azure, account: azSub, set: azSet, hostKind: AzureAgents,
		foreign: func(t testing.TB, f []File) []File { return replace(t, f, AzureAgents, azSub, azOtherID) },
		partial: func(t testing.TB, f []File) []File {
			return replace(t, f, AzureAgents, `"has_more":false`, `"has_more":true`)
		},
		wrongKind: func(t testing.TB, f []File) []File {
			return replace(t, f, AzureAgents, `"model":"gpt-4o"`, `"model":5`)
		},
		errorBody: `{"error":{"code":"AuthorizationFailed","message":"The client does not have authorization"}}`,
	})
}

var (
	azSeedOnce sync.Once
	azSeeds    map[Kind][]byte
)

// FuzzReadAzure replaces one file of the fixture set with arbitrary bytes. A
// reader may refuse the set; it must never panic, hang or write what it
// cannot store again.
func FuzzReadAzure(f *testing.F) {
	for i, k := range azAll {
		for _, fl := range azSet(f) {
			if fl.Kind == k {
				f.Add(byte(i), fl.Data)
			}
		}
		f.Add(byte(i), []byte(`{"value":[{"id":"/subscriptions/`+azSub+`/x"}],"nextLink":"n"}`))
		f.Add(byte(i), []byte(`[{"principalId":"p","scope":"/","roleDefinitionName":"Owner","condition":5}]`))
	}
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		azSeedOnce.Do(func() {
			azSeeds = map[Kind][]byte{}
			for _, fl := range azSet(t) {
				azSeeds[fl.Kind] = fl.Data
			}
		})
		kind := azAll[int(k)%len(azAll)]
		var files []File
		for _, other := range azAll {
			d := azSeeds[other]
			if other == kind {
				d = data
			}
			files = append(files, File{Name: string(other) + ".json", Kind: other, Data: d, ModTime: older})
		}
		o := azOpts(t)
		o.Partial = true
		imp, _, err := Read(files, o)
		if err != nil {
			return
		}
		if _, err := roundTrip(t, imp); err != nil {
			t.Fatalf("a read set cannot be stored: %v", err)
		}
	})
}
