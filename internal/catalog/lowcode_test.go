package catalog

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func TestLowCodeCatalogFollowsItsSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/lowcode-catalog.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, err := data.ReadFile("data/lowcode.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(b); err != nil {
		t.Fatal(err)
	}
	c := mustBuiltin(t)
	if len(c.LowCode) < 40 || len(c.LowCodeAIHosts) < 5 || len(c.LowCodeAISteps) < 1 || len(c.LowCodeSysPerms) < 7 {
		t.Fatalf("low-code catalogue too small: %d entries", len(c.LowCode))
	}
}

// Entries whose identifier no vendor page names must be checked on a real
// export; this lists them so that the first real export settles each one.
func TestLowCodeUnconfirmedEntriesAreListed(t *testing.T) {
	c := mustBuiltin(t)
	var open []string
	for _, e := range c.LowCode {
		if !e.Confirmed {
			open = append(open, e.Platform+":"+e.Match)
		}
	}
	for _, s := range c.LowCodeAISteps {
		if !s.Confirmed {
			open = append(open, "ai-step:"+s.App)
		}
	}
	for _, p := range c.LowCodeSysPerms {
		if !p.Confirmed {
			open = append(open, "permission:"+p.Name)
		}
	}
	for _, want := range []string{"n8n:@n8n/n8n-nodes-langchain.chatTrigger", "n8n:n8n-nodes-base.formTrigger", "n8n:n8n-nodes-base.gmail",
		"n8n:@n8n/n8n-nodes-langchain.toolWorkflow", "zapier:Webhooks by Zapier/Catch Hook", "ai-step:ChatGPT", "permission:ModifyAllData"} {
		if !slices.Contains(open, want) {
			t.Errorf("%s should be marked unconfirmed", want)
		}
	}
	t.Logf("%d entries wait for a real export", len(open))
}

func TestLowCodeLookup(t *testing.T) {
	c := mustBuiltin(t)
	cases := []struct {
		name                string
		platform, typ, op   string
		known, unknownTools bool
		admin               bool
		role                string
		classes             []model.Class
	}{
		{"code node", "n8n", "n8n-nodes-base.code", "", true, false, false, "code", []model.Class{model.ExecuteCode}},
		{"the tool form of the code node is the code tool", "n8n", "@n8n/n8n-nodes-langchain.toolCode", "", true, false, false, "code", []model.Class{model.ExecuteCode}},
		{"an exact type is not a prefix of another", "n8n", "n8n-nodes-base.codeX", "", false, false, false, "", nil},
		{"a case change is another type", "n8n", "n8n-nodes-base.Code", "", false, false, false, "", nil},
		{"community package", "n8n", "n8n-nodes-agent", "", false, false, false, "", nil},
		{"agent from a community package is not the n8n agent", "n8n", "agent", "", false, false, false, "", nil},
		{"model by prefix", "n8n", "@n8n/n8n-nodes-langchain.lmChatOpenAi", "", true, false, false, "model", nil},
		{"http request", "n8n", "n8n-nodes-base.httpRequest", "", true, false, false, "tool", []model.Class{model.CommunicateOut, model.IngestUntrusted}},
		{"http request as a tool", "n8n", "n8n-nodes-base.httpRequestTool", "", true, false, false, "tool", []model.Class{model.CommunicateOut, model.IngestUntrusted}},
		{"n8n api node is admin", "n8n", "n8n-nodes-base.n8n", "", true, false, true, "tool", []model.Class{model.ManageIdentity, model.WriteData}},
		{"gmail send", "n8n", "n8n-nodes-base.gmail", "send", true, false, false, "tool", []model.Class{model.CommunicateOut}},
		{"gmail read", "n8n", "n8n-nodes-base.gmail", "getAll", true, false, false, "tool", []model.Class{model.IngestUntrusted, model.ReadPrivateData}},
		{"gmail operation not listed", "n8n", "n8n-nodes-base.gmail", "delete", true, true, false, "tool", nil},
		{"gmail without operation", "n8n", "n8n-nodes-base.gmail", "", true, true, false, "tool", nil},
		{"mcp client", "n8n", "@n8n/n8n-nodes-langchain.mcpClientTool", "", true, true, false, "mcp-client", []model.Class{model.CommunicateOut, model.IngestUntrusted}},
		{"zapier webhook trigger by title", "zapier", "Webhooks by Zapier", "Catch Hook", true, false, false, "trigger", nil},
		{"zapier names compare without case or spaces", "zapier", "webhooks-by-zapier", "catch_hook", true, false, false, "trigger", nil},
		{"zapier unknown app", "zapier", "Gmail", "Send Email", false, false, false, "", nil},
		{"zapier code", "zapier", "Code by Zapier", "", true, false, false, "code", []model.Class{model.ExecuteCode}},
		{"agentforce retriever", "agentforce", "retriever", "", true, false, false, "tool", []model.Class{model.ReadPrivateData}},
		{"agentforce apex is unknown tools", "agentforce", "apex", "", true, true, false, "tool", nil},
		{"agentforce flow in system mode is admin", "agentforce", "flow", "system-without-sharing", true, true, true, "tool", nil},
		{"agentforce flow", "agentforce", "flow", "", true, true, false, "tool", nil},
		{"agentforce stub has no class", "agentforce", "stub", "", true, false, false, "tool", nil},
		{"a type of another platform is not found", "agentforce", "n8n-nodes-base.code", "", false, false, false, "", nil},
	}
	for _, tc := range cases {
		g := c.LowCodeLookup(tc.platform, tc.typ, tc.op)
		if g.Known != tc.known || g.UnknownTools != tc.unknownTools || g.Admin != tc.admin || g.Role != tc.role || !slices.Equal(g.Classes, tc.classes) {
			t.Errorf("%s: got %+v", tc.name, g)
		}
	}
}

func TestLowCodeAIHostsAndSteps(t *testing.T) {
	c := mustBuiltin(t)
	for host, want := range map[string]bool{"api.openai.com": true, "API.OpenAI.com.": true, "my-res.openai.azure.com": true,
		"openai.azure.com": false, "api.openai.com.evil.example": false, "example.com": false, "": false} {
		if got := c.LowCodeAIHost(host); got != want {
			t.Errorf("host %q: %v, want %v", host, got, want)
		}
	}
	if !c.LowCodeAIStep("AI by Zapier") || !c.LowCodeAIStep("ai-by-zapier") || c.LowCodeAIStep("Gmail") || c.LowCodeAIStep("") {
		t.Error("AI step matching is wrong")
	}
	if p, ok := c.LowCodeSystemPermission("modifyalldata"); !ok || !p.Admin {
		t.Error("ModifyAllData should be an admin permission")
	}
	if _, ok := c.LowCodeSystemPermission("ViewSetup"); ok {
		t.Error("an unlisted permission is not found")
	}
}

func TestParseLowCodeRefusesBadEntries(t *testing.T) {
	good := `{"schema":"muster.lowcode-catalog/1.0","entries":[%s],"ai_hosts":[],"ai_steps":[],"system_permissions":[]}`
	entry := `{"platform":"n8n","match":"x","role":"tool","classes":["write-data"],"admin":false,"secrets":false,"confirmed":true,"source":"https://example.com/p"}`
	if _, err := ParseLowCode([]byte(strings.Replace(good, "%s", entry, 1))); err != nil {
		t.Fatalf("good entry refused: %v", err)
	}
	bad := map[string]string{
		"platform":  strings.Replace(entry, `"n8n"`, `"make"`, 1),
		"class":     strings.Replace(entry, `"write-data"`, `"fly"`, 1),
		"source":    strings.Replace(entry, `https://example.com/p`, `http://example.com/p`, 1),
		"trigger":   strings.Replace(entry, `"role":"tool"`, `"role":"trigger"`, 1),
		"duplicate": entry + "," + entry,
		"field":     strings.Replace(entry, `"admin":false`, `"admin":false,"extra":1`, 1),
	}
	for name, e := range bad {
		if _, err := ParseLowCode([]byte(strings.Replace(good, "%s", e, 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
