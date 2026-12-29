package lowcode

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const orgID = "00D5g000001AbCdEAK"

const xmlHead = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"

func sfOrgFile(id string) File {
	return File{Name: "sf-org.json", Kind: SFOrg, ModTime: older,
		Data: js(m{"result": m{"records": []any{m{"Id": id, "Name": "Acme", "IsSandbox": true, "InstanceName": "CS1"}}, "totalSize": 1, "done": true}})}
}

func member(path, body string) Member { return Member{Path: path, Data: []byte(xmlHead + body)} }

func metaDir(ms ...Member) File {
	return File{Name: "metadata", Kind: AgentforceMetadata, Members: ms, ModTime: older}
}

func botXML(label, typ, agentType, user string) string {
	return `<Bot xmlns="http://soap.sforce.com/2006/04/metadata"><label>` + label + `</label><type>` + typ + `</type><agentType>` + agentType + `</agentType><botUser>` + user + `</botUser></Bot>`
}

func versionXML(status string) string {
	return `<BotVersion xmlns="http://soap.sforce.com/2006/04/metadata"><status>` + status + `</status></BotVersion>`
}

func plannerXML(plugins []string, funcs []string) string {
	var b strings.Builder
	b.WriteString(`<GenAiPlannerBundle xmlns="http://soap.sforce.com/2006/04/metadata"><masterLabel>P</masterLabel><plannerType>AiCopilot__ReAct</plannerType>`)
	for _, p := range plugins {
		b.WriteString("<genAiPlugins><genAiPluginName>" + p + "</genAiPluginName></genAiPlugins>")
	}
	for _, f := range funcs {
		b.WriteString("<genAiFunctions><functionName>" + f + "</functionName></genAiFunctions>")
	}
	b.WriteString(`</GenAiPlannerBundle>`)
	return b.String()
}

func pluginXML(funcs ...string) string {
	var b strings.Builder
	b.WriteString(`<GenAiPlugin xmlns="http://soap.sforce.com/2006/04/metadata"><masterLabel>Topic</masterLabel><canEscalate>false</canEscalate>`)
	for _, f := range funcs {
		b.WriteString("<genAiFunctions><functionName>" + f + "</functionName></genAiFunctions>")
	}
	b.WriteString(`</GenAiPlugin>`)
	return b.String()
}

func functionXML(target, typ, confirm string) string {
	c := ""
	if confirm != "" {
		c = "<isConfirmationRequired>" + confirm + "</isConfirmationRequired>"
	}
	return `<GenAiFunction xmlns="http://soap.sforce.com/2006/04/metadata"><masterLabel>` + target + `</masterLabel><invocationTarget>` + target + `</invocationTarget><invocationTargetType>` + typ + `</invocationTargetType>` + c + `</GenAiFunction>`
}

func flowXML(mode string) string {
	return `<Flow xmlns="http://soap.sforce.com/2006/04/metadata"><runInMode>` + mode + `</runInMode></Flow>`
}

// serviceAgent is an agent in the API 67 layout.
func serviceAgent(name, user string, funcs ...Member) []Member {
	base := "force-app/main/default/"
	ms := []Member{
		member(base+"bots/"+name+"/"+name+".bot-meta.xml", botXML("Service", "ExternalCopilot", "AgentforceServiceAgent", user)),
		member(base+"bots/"+name+"/v1.botVersion-meta.xml", versionXML("Active")),
		member(base+"genAiPlannerBundles/"+name+"/"+name+".genAiPlannerBundle", plannerXML([]string{"Orders"}, nil)),
		member(base+"genAiPlugins/Orders.genAiPlugin-meta.xml", pluginXML("Refund")),
	}
	return append(ms, funcs...)
}

func afOpts() Options { return opts(Agentforce, orgID) }

func afRead(t testing.TB, ms []Member, extra ...File) *Import {
	t.Helper()
	files := append([]File{sfOrgFile(orgID), metaDir(ms...)}, extra...)
	imp, _ := rd0(t, afOpts(), files...)
	return imp
}

func refundFn(typ, confirm string) Member {
	return member("force-app/main/default/genAiFunctions/Refund/Refund.genAiFunction-meta.xml", functionXML("Refund", typ, confirm))
}

func TestAgentforceOtherOrgRefused(t *testing.T) {
	other := "00D5g000001AbCdEAK"
	other = other[:14] + "X" + other[15:]
	_, _, err := Read([]File{sfOrgFile(other), metaDir(serviceAgent("Svc", "u@x.example")...)}, afOpts())
	refusedWith(t, err, "account-mismatch")
	same15 := orgID[:15] + "AAA"
	if _, _, err := Read([]File{sfOrgFile(same15), metaDir(serviceAgent("Svc", "u@x.example")...)}, afOpts()); err != nil {
		t.Fatalf("an ID that differs only after 15 characters was refused: %v", err)
	}
	two := File{Name: "sf-org.json", Kind: SFOrg, ModTime: older, Data: js(m{"result": m{"records": []any{m{"Id": orgID}, m{"Id": orgID}}, "totalSize": 2, "done": true}})}
	_, _, err = Read([]File{two, metaDir(serviceAgent("Svc", "u@x.example")...)}, afOpts())
	refusedWith(t, err, "exactly one organisation")
	o := afOpts()
	o.Account = "short"
	_, _, err = Read([]File{sfOrgFile(orgID), metaDir(serviceAgent("Svc", "u@x.example")...)}, o)
	refusedWith(t, err, "15 or 18")
}

func TestAgentforceAccessTokenRefused(t *testing.T) {
	token := tokens.Shapes["slack-token"].Good(6)
	for _, body := range []any{
		m{"result": m{"id": orgID, "accessToken": token, "instanceUrl": "https://x.example"}},
		m{"result": m{"records": []any{m{"Id": orgID, "sfdxAuthUrl": "force://" + token}}}},
		[]any{m{"refreshToken": token}},
	} {
		f := File{Name: "sf-org.json", Kind: SFOrg, ModTime: older, Data: js(body)}
		_, _, err := Read([]File{f, metaDir(serviceAgent("Svc", "u@x.example")...)}, afOpts())
		refusedWith(t, err, "credentials-file")
		if strings.Contains(err.Error(), token) {
			t.Fatal("the refusal repeats the token")
		}
	}
}

func TestAgentforceXMLEntitiesRefused(t *testing.T) {
	for _, dt := range []string{
		`<!DOCTYPE Bot [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>`,
		`<!DOCTYPE Bot [<!ENTITY x SYSTEM "file:///etc/passwd">]>`,
		`<!DOCTYPE Bot SYSTEM "http://127.0.0.1:1/x.dtd">`,
	} {
		ms := serviceAgent("Svc", "u@x.example")
		ms[0] = member("force-app/main/default/bots/Svc/Svc.bot-meta.xml", dt+botXML("&b;", "ExternalCopilot", "x", "u@x.example"))
		_, _, err := Read([]File{sfOrgFile(orgID), metaDir(ms...)}, afOpts())
		refusedWith(t, err, "a document type")
		if strings.Contains(err.Error(), "passwd") {
			t.Fatalf("the refusal repeats file content: %v", err)
		}
	}
	deep := strings.Repeat("<a>", 200) + strings.Repeat("</a>", 200)
	ms := serviceAgent("Svc", "u@x.example")
	ms[0] = member("force-app/main/default/bots/Svc/Svc.bot-meta.xml", deep)
	_, _, err := Read([]File{sfOrgFile(orgID), metaDir(ms...)}, afOpts())
	refusedWith(t, err, "too-large")
}

func TestAgentforceFolderConfinedInReader(t *testing.T) {
	ms := serviceAgent("Svc", "u@x.example")
	ms = append(ms, member("../../x.genAiPlugin-meta.xml", pluginXML("A")))
	f := metaDir(ms...)
	f.Linked = 1
	f.Ignored = 7
	_, _, err := Read([]File{sfOrgFile(orgID), f}, afOpts())
	refusedWith(t, err, "partial")
	o := afOpts()
	o.Partial = true
	imp, notices, err := Read([]File{sfOrgFile(orgID), f}, o)
	if err != nil {
		t.Fatal(err)
	}
	if !imp.Partial {
		t.Fatal("a linked agent file did not make the import partial")
	}
	if !strings.Contains(strings.Join(notices, "\n"), "links or not regular files") {
		t.Fatalf("no notice about the link: %v", notices)
	}
	for _, in := range imp.Files {
		if in.Kind == AgentforceMetadata && in.MembersIgnored != 7 {
			t.Fatalf("ignored members: %+v", in)
		}
	}
}

func TestAgentforceInstructionsNeverStored(t *testing.T) {
	canaries := []string{"DESC-CANARY", "INSTR-CANARY", "UTTER-CANARY", "SCRIPT-CANARY", "SYSMSG-CANARY"}
	plugin := `<GenAiPlugin xmlns="http://soap.sforce.com/2006/04/metadata"><masterLabel>T</masterLabel><description>DESC-CANARY</description>` +
		`<genAiPluginInstructions><description>INSTR-CANARY</description></genAiPluginInstructions><aiPluginUtterances><utterance>UTTER-CANARY</utterance></aiPluginUtterances></GenAiPlugin>`
	script := "config:\n  developer_name: \"Scripted\"\n  agent_type: \"AgentforceEmployeeAgent\"\nsystem:\n  instructions: \"SYSMSG-CANARY\"\n" +
		"topic main:\n  reasoning:\n    instructions: ->\n      | SCRIPT-CANARY do whatever\n    actions:\n      a: @actions.a\n  actions:\n    a:\n      target: \"flow://Refund\"\n"
	ms := serviceAgent("Svc", "u@x.example")
	ms = append(ms, member("force-app/main/default/genAiPlugins/Orders.genAiPlugin-meta.xml", plugin),
		Member{Path: "aiAuthoringBundles/Scripted/Scripted.agent", Data: []byte(script)})
	imp := afRead(t, ms)
	got := stored(t, imp)
	for _, c := range canaries {
		if strings.Contains(got, c) {
			t.Fatalf("%s was stored", c)
		}
	}
	var scripted bool
	for _, a := range imp.Rows.Agents {
		scripted = scripted || a.ID == "scripted"
	}
	if !scripted {
		t.Fatalf("the Agent Script agent is missing: %+v", imp.Rows.Agents)
	}
}

func TestAgentforceActionAutonomy(t *testing.T) {
	for confirm, want := range map[string]model.Decision{"true": model.DecisionAsk, "false": model.DecisionAllow, "": model.DecisionAllow, "{{ $x }}": model.DecisionAllow} {
		imp := afRead(t, serviceAgent("Svc", "u@x.example", refundFn("retriever", confirm)))
		res := recordsOf(t, imp)
		ag := agentsOf(res)["svc"]
		var got model.Decision
		for _, r := range res.Records {
			if p, ok := r.(*model.Permission); ok && p.Context == ag.Contexts[0] && strings.HasPrefix(p.Rule.Raw(), "lowcode:action:retriever") {
				got = p.Decision
			}
		}
		if got != want {
			t.Errorf("isConfirmationRequired %q: decision %q, want %q", confirm, got, want)
		}
	}
}

func TestAgentforceRunAsKinds(t *testing.T) {
	ms := serviceAgent("Svc", "Agent.User@Example.com")
	emp := []Member{
		member("force-app/main/default/bots/Emp/Emp.bot-meta.xml", botXML("Emp", "InternalCopilot", "AgentforceEmployeeAgent", "")),
		member("force-app/main/default/bots/Emp/v1.botVersion-meta.xml", versionXML("Active")),
	}
	res := recordsOf(t, afRead(t, append(ms, emp...)))
	ags := agentsOf(res)
	svc, e := ags["svc"], ags["emp"]
	if svc.Modes[model.ModeLowcodeRunAs].Raw() != "agent-user" || svc.Modes[model.ModeLowcodeRunAsUser].Raw() != "Agent.User@Example.com" || svc.Modes[model.ModeLowcodeAudience].Raw() != "external" {
		t.Fatalf("service agent modes: %v", svc.Modes)
	}
	if e.Modes[model.ModeLowcodeRunAs].Raw() != "invoking-user" || e.Modes[model.ModeLowcodeRunAsUser].Raw() != "" || e.Modes[model.ModeLowcodeAudience].Raw() != "internal" {
		t.Fatalf("employee agent modes: %v", e.Modes)
	}
	if svc.Modes[model.ModeLowcodeSandbox].Raw() != "sandbox" {
		t.Fatalf("sandbox: %v", svc.Modes)
	}
}

func TestAgentforceUnresolvedGroupKept(t *testing.T) {
	perms := "Assignee.Username,PermissionSet.Name,PermissionSetGroupId\nagent@x.example,Agent_Group,0PG5g000000AbCdEAK\n"
	users := "Username,IsActive,Profile.Name\nagent@x.example,true,Einstein Agent User\n"
	imp := afRead(t, serviceAgent("Svc", "agent@x.example"),
		File{Name: "p.csv", Kind: SalesforcePermissions, Data: []byte(perms), ModTime: older},
		File{Name: "u.csv", Kind: SalesforceUsers, Data: []byte(users), ModTime: older})
	if len(imp.Rows.Grants) != 1 || imp.Rows.Grants[0].Resolved != No || imp.Rows.Grants[0].Via != "permission-set-group" {
		t.Fatalf("grants: %+v", imp.Rows.Grants)
	}
	res := recordsOf(t, imp)
	if r := rulesOf(res, agentsOf(res)["svc"]); !has(r, UnresolvedGroup) {
		t.Fatalf("a group with no aggregate set gives no unknown tools: %v", r)
	}
}

func TestAgentforceSystemModeFlow(t *testing.T) {
	for mode, want := range map[string]string{"SystemModeWithoutSharing": "system-without-sharing", "SystemModeWithSharing": "system-with-sharing", "DefaultMode": "user"} {
		ms := serviceAgent("Svc", "u@x.example", refundFn("flow", ""),
			member("force-app/main/default/flows/Refund.flow-meta.xml", flowXML(mode)),
			member("force-app/main/default/flows/Other.flow-meta.xml", flowXML("SystemModeWithoutSharing")))
		imp := afRead(t, ms)
		var got string
		for _, n := range imp.Rows.Nodes {
			if n.Type == "flow" {
				got = n.RunMode
			}
		}
		if got != want {
			t.Errorf("%s: run mode %q, want %q", mode, got, want)
		}
		if r := rulesOf(recordsOf(t, imp), agentsOf(recordsOf(t, imp))["svc"]); !has(r, "lowcode:action:flow:"+want) {
			t.Errorf("%s: %v", mode, r)
		}
	}
}

func TestAgentforceApiVersionLayoutsAgree(t *testing.T) {
	old := serviceAgent("Svc", "u@x.example", refundFn("retriever", ""))
	next := []Member{
		member("aiAgentDefinitions/Svc/Svc.aiAgentDefinition-meta.xml", `<AiAgentDefinition xmlns="http://soap.sforce.com/2006/04/metadata"><masterLabel>Service</masterLabel><agentType>AgentforceServiceAgent</agentType><botUser>u@x.example</botUser></AiAgentDefinition>`),
		member("aiAgentDefinitions/Svc/v1.aiAgentDefinitionVersion-meta.xml", `<AiAgentDefinitionVersion xmlns="http://soap.sforce.com/2006/04/metadata"><status>Active</status><genAiPlugins><genAiPluginName>Orders</genAiPluginName></genAiPlugins></AiAgentDefinitionVersion>`),
	}
	one := recordsOf(t, afRead(t, old))
	both := recordsOf(t, afRead(t, append(slicesClone(old), next...)))
	if len(agentsOf(both)) != 1 {
		t.Fatalf("one agent in two layouts gives %d records", len(agentsOf(both)))
	}
	if one2, both2 := agentsOf(one)["svc"], agentsOf(both)["svc"]; one2.ID != both2.ID {
		t.Fatalf("the ID differs: %s %s", one2.ID, both2.ID)
	}
	onlyNew := recordsOf(t, afRead(t, append([]Member{refundFn("retriever", "")}, next...)))
	if agentsOf(onlyNew)["svc"] == nil || agentsOf(onlyNew)["svc"].ID != agentsOf(one)["svc"].ID {
		t.Fatalf("the API 68 layout alone gives another ID: %v", agentsOf(onlyNew))
	}
}

func slicesClone(m []Member) []Member { return append([]Member(nil), m...) }

func TestAgentforcePartialQuery(t *testing.T) {
	agents := js(m{"result": m{"records": []any{m{"DeveloperName": "Svc", "Type": "ExternalCopilot", "CreatedBy": m{"Username": "ann@x.example"}}}, "totalSize": 5, "done": false}})
	files := []File{sfOrgFile(orgID), metaDir(serviceAgent("Svc", "u@x.example")...), {Name: "a.json", Kind: AgentforceAgents, Data: agents, ModTime: older}}
	_, _, err := Read(files, afOpts())
	refusedWith(t, err, "partial")
	o := afOpts()
	o.Partial = true
	imp, _, err := Read(files, o)
	if err != nil || !imp.Partial {
		t.Fatalf("partial: %v %v", imp, err)
	}
}

func TestAgentforceCreatorOwner(t *testing.T) {
	agents := "DeveloperName,MasterLabel,Type,AgentType,BotUserId,CreatedBy.Username,CreatedDate\nSvc,Service,ExternalCopilot,AgentforceServiceAgent,005xx,Ann@X.example,2026-01-01\n"
	users := "Username,IsActive,Profile.Name\nann@x.example,false,System Administrator\n"
	files := []File{{Name: "a.csv", Kind: AgentforceAgents, Data: []byte(agents), ModTime: older}}
	imp := afRead(t, serviceAgent("Svc", "u@x.example"), files...)
	ag := agentsOf(recordsOf(t, imp))["svc"]
	if ag.OwnerSource != model.OwnerLowcodeCreator || ag.Modes[model.ModeLowcodeOwnerState].Raw() != "unchecked" {
		t.Fatalf("without users: %q %q", ag.OwnerSource, ag.Modes[model.ModeLowcodeOwnerState].Raw())
	}
	files = append(files, File{Name: "u.csv", Kind: SalesforceUsers, Data: []byte(users), ModTime: older})
	imp = afRead(t, serviceAgent("Svc", "u@x.example"), files...)
	ag = agentsOf(recordsOf(t, imp))["svc"]
	if ag.Owner != "" || ag.Modes[model.ModeLowcodeOwnerState].Raw() != "disabled" {
		t.Fatalf("an inactive creator owns: %q %q", ag.Owner, ag.Modes[model.ModeLowcodeOwnerState].Raw())
	}
}
