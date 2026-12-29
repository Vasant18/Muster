package lowcode

import (
	"errors"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
)

var fuzzEngine *redact.Engine

func fuzzEng(f *testing.F) *redact.Engine {
	if fuzzEngine == nil {
		e, err := redact.Default()
		if err != nil {
			f.Fatal(err)
		}
		fuzzEngine = e
	}
	return fuzzEngine
}

// fuzzRead reads one file as a kind. A file is read or refused; nothing else
// may happen, and whatever is read must store, decode and map to records.
func fuzzRead(t *testing.T, c *catalog.Catalog, platform string, files []File, partial bool) {
	start := time.Now()
	defer func() {
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("one small file took %s", d)
		}
	}()
	o := opts(platform, orgID)
	o.Partial, o.Engine = partial, fuzzEngine
	o.Complete = platform == Zapier
	imp, _, err := Read(files, o)
	if err != nil {
		var re *RefusedError
		if !errors.As(err, &re) {
			t.Fatalf("an error that is not a refusal: %v", err)
		}
		return
	}
	if imp == nil {
		t.Fatal("no import and no refusal")
	}
	gz, _, err := Encode(imp, fuzzEngine, testKey)
	if err != nil {
		var re *RefusedError
		if !errors.As(err, &re) {
			t.Fatalf("encode: %v", err)
		}
		return
	}
	back, err := Decode(gz)
	if err != nil {
		t.Fatalf("a stored import does not decode: %v", err)
	}
	Records(back, c)
}

func FuzzN8nWorkflows(f *testing.F) {
	fuzzEng(f)
	f.Add([]byte(`[{"id":"w","name":"n","active":true,"nodes":[{"id":"1","name":"a","type":"n8n-nodes-base.webhook","parameters":{"authentication":"none","path":"x"},"credentials":{"t":{"id":"1","name":"n"}}}],"connections":{"a":{"ai_tool":[[{"node":"a"}]]}}}]`))
	f.Add([]byte(`{"data":[{"id":"w","nodes":[]}],"nextCursor":"c"}`))
	f.Add([]byte(`{"id":"w","nodes":[{"type":"n8n-nodes-base.executeWorkflow","parameters":{"workflowId":{"value":"w"}}}]}`))
	f.Add([]byte(`[{"id":1,"nodes":[null,1,"x",{"disabled":"={{ 1 }}","name":["a"]}]}]`))
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzRead(t, c, N8n, []File{{Name: "w.json", Kind: N8nWorkflows, Data: data, ModTime: older}}, true)
	})
}

func FuzzZapierExport(f *testing.F) {
	fuzzEng(f)
	f.Add([]byte(`[{"id":"1","title":"t","state":"on","zdl":{"steps":[{"id":"a","app":"Webhooks by Zapier","type":"trigger","action":"Catch Hook","params":{"k":"v"}}]}}]`))
	f.Add([]byte(`{"acct":[{"id":"1","name":"a","state":"off","instructions":"x"}]}`))
	f.Add([]byte(`{"id":"1","steps":[[1],null,{"app":5}]}`))
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, k := range []Kind{ZapierZaps, ZapierAgents, ZapierMCP} {
			fuzzRead(t, c, Zapier, []File{{Name: "z.json", Kind: k, Data: data, ModTime: older}}, false)
		}
	})
}

func FuzzLowcodeCSV(f *testing.F) {
	fuzzEng(f)
	f.Add("connection_id,app,title,owner_email\nc1,Gmail,T,a@b.example\n", 0)
	f.Add("Username,IsActive,Profile.Name\na@b.example,true,Admin\n", 1)
	f.Add("Assignee.Username,PermissionSet.Name,PermissionSet.PermissionsModifyAllData,PermissionSetGroupId\na,b,true,\n", 2)
	f.Add(`[{"id":"u1","email":"a@b.example","isPending":false}]`, 3)
	f.Add("\ufeffemail\n=cmd|'/c calc'!A0\n", 4)
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	kinds := []Kind{ZapierConnections, SalesforceUsers, SalesforcePermissions, N8nUsers, ZapierMembers, AgentforceAgents}
	f.Fuzz(func(t *testing.T, data string, k int) {
		kind := kinds[((k%len(kinds))+len(kinds))%len(kinds)]
		platform, _ := PlatformOf(kind)
		fl := File{Name: "t", Kind: kind, Data: []byte(data), ModTime: older}
		switch platform {
		case N8n:
			fuzzRead(t, c, platform, []File{n8nFile(wfOf("w", "W", true, nodeOf("A", typAgent, nil))), fl}, true)
		case Zapier:
			fuzzRead(t, c, platform, []File{zapFile(zap("1", "Z", "on", step("a", "AI by Zapier", "trigger", "x", nil))), fl}, true)
		default:
			fuzzRead(t, c, platform, []File{sfOrgFile(orgID), metaDir(serviceAgent("Svc", "a@b.example")...), fl}, true)
		}
	})
}

func FuzzSalesforceXML(f *testing.F) {
	fuzzEng(f)
	f.Add(xmlHead+botXML("L", "ExternalCopilot", "t", "u@x"), 0)
	f.Add(xmlHead+pluginXML("A", "B"), 1)
	f.Add(xmlHead+functionXML("T", "flow", "true"), 2)
	f.Add(xmlHead+flowXML("SystemModeWithoutSharing"), 3)
	f.Add(xmlHead+plannerXML([]string{"P"}, []string{"F"}), 4)
	f.Add(`<!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>`, 0)
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	paths := []string{"bots/B/B.bot-meta.xml", "bots/B/v1.botVersion-meta.xml", "genAiPlannerBundles/B/B.genAiPlannerBundle", "genAiPlugins/P.genAiPlugin-meta.xml",
		"genAiFunctions/F/F.genAiFunction-meta.xml", "flows/F.flow-meta.xml", "aiAgentDefinitions/B/B.aiAgentDefinition-meta.xml", "aiAgentDefinitions/B/v1.aiAgentDefinitionVersion-meta.xml"}
	f.Fuzz(func(t *testing.T, data string, k int) {
		p := paths[((k%len(paths))+len(paths))%len(paths)]
		ms := append(serviceAgent("B", "u@x.example", refundFn("flow", "")), Member{Path: p, Data: []byte(data)})
		fuzzRead(t, c, Agentforce, []File{sfOrgFile(orgID), metaDir(ms...)}, true)
	})
}

func FuzzAgentScript(f *testing.F) {
	fuzzEng(f)
	f.Add("config:\n  developer_name: \"A\"\n  agent_type: \"AgentforceServiceAgent\"\naccess:\n  default_agent_user: \"u@x\"\nactions:\n  a:\n    target: \"flow://F\"\n")
	f.Add("target: ${x}\ntarget: {{ y }}\n\t\x00weird: :: ::\n")
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data string) {
		parseAgentScript([]byte(data))
		ms := []Member{{Path: "aiAuthoringBundles/A/A.agent", Data: []byte(data)}}
		fuzzRead(t, c, Agentforce, []File{sfOrgFile(orgID), metaDir(ms...)}, true)
	})
}

func FuzzLowcodeStore(f *testing.F) {
	eng := fuzzEng(f)
	good, _, err := Encode(sampleN8n(f), eng, testKey)
	if err == nil {
		f.Add(good)
	}
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255})
	f.Add([]byte("not gzip"))
	c, err := catalog.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		imp, err := Decode(data)
		if err != nil {
			return
		}
		Records(imp, c)
		if _, _, err := Encode(imp, eng, testKey); err != nil {
			var re *RefusedError
			if !errors.As(err, &re) {
				t.Fatal(err)
			}
		}
	})
}
