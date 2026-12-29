package saas

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestCopilotOtherTenantRowRefused(t *testing.T) {
	foreign := strings.Replace(cpAgent("a2", "env-1", `"displayName":"Other"`), msAccount, "99999999-0000-4000-8000-000000000000", 1)
	_, _, err := readFor(Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", cpAgent("a1", "env-1", `"displayName":"Mine"`), foreign)))
	refusedWith(t, err, "another directory")
	refusedWith(t, err, `"99999999-0000-4000-8000-000000000000"`)
	upper := strings.Replace(cpAgent("a1", "env-1", `"displayName":"Mine"`), msAccount, strings.ToUpper(msAccount), 1)
	mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", upper)))
	// A row of another type is checked too: the file is one directory's.
	other := strings.Replace(foreign, "microsoft.copilotstudio/agents", "microsoft.powerapps/canvasapps", 1)
	_, _, err = readFor(Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", other)))
	refusedWith(t, err, "another directory")
}

func TestCopilotUnknownTypeCounted(t *testing.T) {
	apps := strings.Replace(cpAgent("c1", "env-1", `"displayName":"Canvas"`), "microsoft.copilotstudio/agents", "microsoft.powerapps/canvasapps", 1)
	flows := strings.Replace(cpAgent("c2", "env-1", `"displayName":"Flow"`), "microsoft.copilotstudio/agents", "microsoft.powerautomate/cloudflows", 1)
	imp, notices := mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", apps, apps, flows)))
	if len(imp.Rows.CopilotAgents) != 0 || imp.Files[0].Rows != 3 {
		t.Fatalf("rows %+v", imp.Files[0])
	}
	if !containsNotice(notices, "0 agents read; 3 rows of another type were left out") ||
		!containsNotice(notices, `"microsoft.powerapps/canvasapps": 2`) || !containsNotice(notices, `"microsoft.powerautomate/cloudflows": 1`) {
		t.Errorf("a changed label must show as 0 agents and the rows left out: %v", notices)
	}
	if !containsNotice(notices, "classic bots") {
		t.Errorf("the import must say classic bots are not listed: %v", notices)
	}
	many := make([]string, 0, 30)
	for i := range 30 {
		many = append(many, strings.Replace(apps, "microsoft.powerapps/canvasapps", fmt.Sprintf("type/%d", i), 1))
	}
	_, notices = mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", strings.Replace(cpAgent("x", "e", `"displayName":"X"`), "microsoft.copilotstudio/agents", "t0", 1))))
	if !containsNotice(notices, `"t0": 1`) {
		t.Errorf("%v", notices)
	}
	_, notices = mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", many...)))
	if !containsNotice(notices, `"...": `) {
		t.Errorf("distinct types beyond the cap must be summed: %v", notices)
	}
}

func TestCopilotCapabilityCapReported(t *testing.T) {
	var ops []string
	for i := range 200 {
		ops = append(ops, fmt.Sprintf(`{"operationId":"Op%03d","isEnabled":true,"requiresEndUserConsent":false,"connectionProvider":"User"}`, i))
	}
	row := cpAgent("a1", "env-1", `"displayName":"Big Copilot","powerPlatformConnectors":[{"connectorId":"shared_x","operations":[`+strings.Join(ops, ",")+
		`]}],"capabilitiesCounts":{"distinctPowerPlatformConnectorsOperations":350}`)
	imp, _ := mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	if imp.Rows.CopilotAgents[0].ConnectorsTotal == nil || *imp.Rows.CopilotAgents[0].ConnectorsTotal != 350 {
		t.Fatalf("total %+v", imp.Rows.CopilotAgents[0].ConnectorsTotal)
	}
	res := recordsOf(t, imp)
	a := agentNamed(res, "Big Copilot")
	got := permsOf(res, a)
	if len(got) != 201 || !slices.Contains(got, "user saas:delegated::unknown") {
		t.Errorf("%d permissions; the operations that are not listed must leave an unknown one", len(got))
	}
	if !containsNotice(res.Info, "1 Copilot Studio agents list fewer connector operations than the inventory counts for them (200 listed, 350 counted)") {
		t.Errorf("info %v", res.Info)
	}
	row = strings.Replace(row, `"distinctPowerPlatformConnectorsOperations":350`, `"distinctPowerPlatformConnectorsOperations":200`, 1)
	imp, _ = mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	res = recordsOf(t, imp)
	if got := permsOf(res, agentNamed(res, "Big Copilot")); len(got) != 200 || containsNotice(res.Info, "fewer connector operations") {
		t.Errorf("a complete list must not be marked: %d permissions, info %v", len(got), res.Info)
	}
}

func TestCopilotBadConnectorCellKeepsAgent(t *testing.T) {
	csv := "Item type,Item ID,Environment ID,Item name,Created by,powerPlatformConnectors\n" +
		"microsoft.copilotstudio/agents,a1,env-1,Broken Copilot,u1,{not json\n" +
		"microsoft.copilotstudio/agents,a2,env-1,Odd Copilot,u1,\"{\"\"connectorId\"\":1}\"\n"
	imp, _ := mustRead(t, Microsoft, msAccount, file(CopilotInventory, csv))
	if len(imp.Rows.CopilotAgents) != 2 {
		t.Fatalf("a broken cell hid an agent: %+v", imp.Rows.CopilotAgents)
	}
	a := imp.Rows.CopilotAgents[0]
	if a.Connectors != nil || !slices.Contains(a.Unreadable, "powerPlatformConnectors") {
		t.Errorf("%+v", a)
	}
	res := recordsOf(t, imp)
	broken := agentNamed(res, "Broken Copilot")
	if broken == nil || broken.Confidence != model.Observed {
		t.Fatalf("%+v", broken)
	}
	if got := permsOf(res, broken); len(got) != 1 || got[0] != "user saas:delegated::unknown" {
		t.Errorf("the export does not say what the agent can do: %v", got)
	}
	if len(res.Notes) < 2 || res.Notes[0].Rule != "MS-901" {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestCopilotInventoryShapes(t *testing.T) {
	helper := cpAgent("a1", "env-1", `"displayName":"H","sharedWithViewers":{"entireTenant":true}`)
	for name, doc := range map[string]string{
		"api":           cpDoc("0", helper),
		"bare list":     "[" + helper + "]",
		"single object": helper,
	} {
		imp, _ := mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, doc))
		if len(imp.Rows.CopilotAgents) != 1 {
			t.Errorf("%s: %d agents (the wrapper's own members must not make a row)", name, len(imp.Rows.CopilotAgents))
			continue
		}
		a := imp.Rows.CopilotAgents[0]
		if a.Name != "a1" || a.EnvironmentID != "env-1" || a.DisplayName != "H" || a.SharedWithTenant != Yes || a.Connectors != nil {
			t.Errorf("%s: %+v", name, a)
		}
	}
	csv := "Item type,Item ID,Environment ID,Item name,Tenant ID,Created by,Owner,sharedWithViewers.entireTenant\n" +
		"Agent,a1,env-1,Cell Copilot," + msAccount + ",u1,u2,TRUE\n"
	imp, _ := mustRead(t, Microsoft, msAccount, file(CopilotInventory, csv))
	if len(imp.Rows.CopilotAgents) != 1 || imp.Rows.CopilotAgents[0].SharedWithTenant != Yes || imp.Rows.CopilotAgents[0].OwnerID != "u2" {
		t.Errorf("on-screen names: %+v", imp.Rows.CopilotAgents)
	}
	// resultTruncated is a number in the documented example.
	for _, trunc := range []string{"1", "true", `"true"`} {
		_, _, err := readFor(Microsoft, msAccount, jfile(CopilotInventory, cpDoc(trunc, helper)))
		refusedWith(t, err, "partial")
	}
	trunc := `{"totalRecords":1,"count":1,"resultTruncated":0,"skipToken":"abc","data":[` + helper + `]}`
	_, _, err := readFor(Microsoft, msAccount, jfile(CopilotInventory, trunc))
	refusedWith(t, err, "partial")
	_, _, err = readFor(Microsoft, msAccount, jfile(CopilotInventory, "name,type\na,b\n"))
	refusedWith(t, err, "no column or member for environmentId")
}

func TestCopilotAgentsAndPermissions(t *testing.T) {
	imp, _ := mustRead(t, Microsoft, msAccount, append(copilotSet("zz"), jfile(EntraAgentIdentities, `[{"id":"`+identA+`","displayName":"Entra side","accountEnabled":true}]`),
		file(EntraSponsors, "AgentIdentityId,SponsorId\n"+identA+",u3\n"))...)
	res := recordsOf(t, imp)
	a := agentNamed(res, "Contoso Helper")
	if a == nil || a.Tool != "copilot-studio" || a.Confidence != model.Observed || mode(a, model.ModeSaaSWhy) != "vendor" || a.AgentKind != model.SaaSAgent {
		t.Fatalf("%+v", a)
	}
	if a.ID != model.AgentID("acme", "", "copilot-studio", "", AgentKey(msAccount, "env-1/a1")) || mode(a, model.ModeSaaSAppID) != "env-1/a1" {
		t.Errorf("the ID follows from the account, the environment and the agent ID: %s %q", a.ID, mode(a, model.ModeSaaSAppID))
	}
	want := []string{"user saas:application:copilot-studio:web-search", "user saas:application:shared_office365:SendEmailV2", "user saas:delegated:shared_office365:GetEmailsV3"}
	if got := permsOf(res, a); !slices.Equal(got, want) {
		t.Errorf("permissions %v, want %v (a disabled operation is no permission)", got, want)
	}
	var ask *model.Permission
	for _, r := range res.Records {
		if p, ok := r.(*model.Permission); ok && strings.HasSuffix(p.Rule.Raw(), "GetEmailsV3") {
			ask = p
		}
		if p, ok := r.(*model.Permission); ok && strings.HasSuffix(p.Rule.Raw(), "SendEmailV2") && p.Decision != model.DecisionAllow {
			t.Errorf("a maker connection is used without asking: %v", p.Decision)
		}
	}
	if ask == nil || ask.Decision != model.DecisionAsk {
		t.Errorf("a user connection that needs consent is asked before each use: %+v", ask)
	}
	if mode(a, model.ModeSaaSReach) != "tenant" || mode(a, model.ModeSaaSQuarantined) != "true" || mode(a, model.ModeSaaSBroad) != "SendEmailV2" ||
		mode(a, model.ModeSaaSLinked) != identA || mode(a, model.ModeSaaSState) != "unknown" {
		t.Errorf("modes %+v", a.Modes)
	}
	// The sponsor of the linked Entra identity comes before the owner and the maker.
	if a.Owner != model.OwnerID("acme", "pat@acme.example") || mode(a, model.ModeSaaSOwnerState) != "active" {
		t.Errorf("owner %q state %q", a.Owner, mode(a, model.ModeSaaSOwnerState))
	}
	plain := agentNamed(res, "Plain Bot")
	if plain == nil || mode(plain, model.ModeSaaSReach) != "users" || len(permsOf(res, plain)) != 0 || plain.Owner != model.OwnerID("acme", "pat@acme.example") ||
		plain.OwnerSource != model.OwnerSaaSDeclared {
		t.Errorf("an agent whose export says it has no connectors has no permissions: %+v", plain)
	}
	if mode(plain, model.ModeSaaSQuarantined) != "" {
		t.Error("quarantined was set on an agent that is not")
	}
	if len(imp.RulesNotEvaluated) != 0 {
		t.Errorf("not evaluated: %+v", imp.RulesNotEvaluated)
	}
}

func TestCopilotOwnerFromLinkedSponsor(t *testing.T) {
	row := cpAgent("a1", "env-1", `"displayName":"Sponsored Copilot","entraAgentId":"`+identA+`","powerPlatformConnectors":[]`)
	set := []File{jfile(CopilotInventory, cpDoc("0", row)), jfile(EntraAgentIdentities, `[{"id":"`+identA+`","displayName":"Entra side"}]`),
		file(EntraSponsors, "AgentIdentityId,SponsorId\n"+identA+",u3\n"), file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu3,pat@acme.example,True\n")}
	imp, _ := mustRead(t, Microsoft, msAccount, set...)
	a := agentNamed(recordsOf(t, imp), "Sponsored Copilot")
	if a == nil || a.Owner != model.OwnerID("acme", "pat@acme.example") || mode(a, model.ModeSaaSLinked) != identA {
		t.Fatalf("the linked identity's sponsor must be the owner: %+v", a)
	}
	// A link to an identity that is not in the Entra files is not recorded.
	imp, _ = mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	if a := agentNamed(recordsOf(t, imp), "Sponsored Copilot"); a == nil || mode(a, model.ModeSaaSLinked) != "" || mode(a, model.ModeSaaSOwnerState) != "none" {
		t.Errorf("%+v", a)
	}
}

func TestCopilotMissingColumnsListRulesNotEvaluated(t *testing.T) {
	csv := "Item type,Item ID,Environment ID,Item name\nmicrosoft.copilotstudio/agents,a1,env-1,Bare Copilot\n"
	imp, _ := mustRead(t, Microsoft, msAccount, file(CopilotInventory, csv))
	rules := ""
	for _, n := range imp.RulesNotEvaluated {
		rules += n.Rule + " "
	}
	if rules != "MS-080 MS-082 " {
		t.Errorf("a CSV without connector or sharing columns: %q", rules)
	}
	imp, _ = mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", cpAgent("a1", "e", `"displayName":"X","powerPlatformConnectors":[],"sharedWithViewers":{"entireTenant":false}`))))
	if len(imp.RulesNotEvaluated) != 0 {
		t.Errorf("%+v", imp.RulesNotEvaluated)
	}
	res := recordsOf(t, imp)
	if len(res.Records) < 3 {
		t.Error("the agent is missing")
	}
}

func TestCopilotColonInConnectorIDStaysInItsField(t *testing.T) {
	row := cpAgent("a1", "env-1", `"displayName":"Colon Copilot","powerPlatformConnectors":[{"connectorId":"shared_office365:x","operations":[{"operationId":"SendEmailV2","connectionProvider":"Maker"}]}]`)
	imp, _ := mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	res := recordsOf(t, imp)
	got := permsOf(res, agentNamed(res, "Colon Copilot"))
	if len(got) != 1 || strings.Count(got[0], ":") != 3 {
		t.Errorf("the rule text must keep three parts: %v", got)
	}
	if g := builtin(t).SaaSLookup("microsoft", "shared_office365%3Ax", "SendEmailV2", "application"); g.Known || g.Broad {
		t.Error("a connector ID with a colon was read as a known connector")
	}
}

func TestCopilotOwnerAndMakerFallThrough(t *testing.T) {
	row := func(props string) File {
		return jfile(CopilotInventory, cpDoc("0", cpAgent("a1", "env-1", `"displayName":"Fall Copilot","powerPlatformConnectors":[]`+props)))
	}
	users := func(rows string) File { return file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\n"+rows) }
	cases := map[string]struct {
		files []File
		owner string
		state string
	}{
		"owner is a shared account, maker is a person": {[]File{row(`,"ownerId":"u2","createdBy":"u1"`), users("u1,maker@acme.example,True\nu2,admin@acme.example,True\n")}, "maker@acme.example", "active"},
		"owner disabled, maker disabled":               {[]File{row(`,"ownerId":"u2","createdBy":"u1"`), users("u1,maker@acme.example,False\nu2,owner@acme.example,False\n")}, "", "disabled"},
		"owner and maker missing, users complete":      {[]File{row(`,"ownerId":"u8","createdBy":"u9"`), users("u1,maker@acme.example,True\n")}, "", "departed"},
		"neither declared":                             {[]File{row(``)}, "", "none"},
		"owner declared, users absent":                 {[]File{row(`,"ownerId":"u2"`)}, "*", "unchecked"},
	}
	for name, tc := range cases {
		imp, _ := mustRead(t, Microsoft, msAccount, tc.files...)
		a := agentNamed(recordsOf(t, imp), "Fall Copilot")
		if a == nil {
			t.Errorf("%s: no agent", name)
			continue
		}
		if got := mode(a, model.ModeSaaSOwnerState); got != tc.state {
			t.Errorf("%s: state %q, want %q", name, got, tc.state)
		}
		if (tc.owner == "") != (a.Owner == "") || tc.owner != "" && tc.owner != "*" && a.Owner != model.OwnerID("acme", tc.owner) {
			t.Errorf("%s: owner %q", name, a.Owner)
		}
	}
}

func TestCopilotOperationLimitsRefused(t *testing.T) {
	ops := strings.Repeat(`{"operationId":"o"},`, MaxRows) + `{"operationId":"o"}`
	row := cpAgent("a1", "env-1", `"displayName":"Big Copilot","powerPlatformConnectors":[{"connectorId":"shared_x","operations":[`+ops+`]}]`)
	_, _, err := readFor(Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	if !isRefusal(err) || !strings.Contains(err.Error(), "limit") {
		t.Errorf("an agent with more operations than the row limit: %v", err)
	}
}

func TestCopilotConnectorWithoutOperationsIsKept(t *testing.T) {
	row := cpAgent("a1", "env-1", `"displayName":"Tabular Copilot","powerPlatformConnectors":[{"connectorId":"shared_office365"}]`)
	imp, _ := mustRead(t, Microsoft, msAccount, jfile(CopilotInventory, cpDoc("0", row)))
	if ops := imp.Rows.CopilotAgents[0].Connectors; len(ops) != 1 || ops[0].ConnectorID != "shared_office365" || ops[0].OperationID != "" {
		t.Fatalf("a connector with no operations still means the connector is in use: %+v", ops)
	}
	res := recordsOf(t, imp)
	if got := permsOf(res, agentNamed(res, "Tabular Copilot")); len(got) != 1 || !strings.HasSuffix(got[0], "saas:application:shared_office365:unlisted") {
		t.Errorf("%v", got)
	}
}
