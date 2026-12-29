package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

const (
	lcOrg  = "00D5g000001AbCdEAK"
	lcAcct = "acct-1"
)

// lowcodeTenant is a tenant that lists one n8n instance, one Zapier account
// and one Salesforce org.
func lowcodeTenant(t *testing.T) *testApp {
	t.Helper()
	ta := newTestApp(t)
	ta.initAcme(t)
	p := ta.tenantPath("tenant.toml")
	write(t, p, "lowcode_accounts = [\"n8n:"+lcAcct+"\", \"zapier:z1\", \"agentforce:"+lcOrg+"\"]\n"+string(read(t, p)))
	return ta
}

func (ta *testApp) lowcodeFiles(t *testing.T) []string {
	t.Helper()
	m, _ := filepath.Glob(ta.tenantPath("lowcode/*"))
	return m
}

func lcJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// n8nHook is a workflow with an agent node, a webhook trigger without
// authentication and an HTTP tool, which holds a credential reference.
func n8nHook(t *testing.T, name, secret string) string {
	t.Helper()
	node := func(n, typ string, params map[string]any, cred map[string]any) map[string]any {
		x := map[string]any{"id": "id-" + n, "name": n, "type": typ, "typeVersion": 1, "parameters": params}
		if cred != nil {
			x["credentials"] = cred
		}
		return x
	}
	wf := map[string]any{"id": "wf-1", "name": name, "active": true,
		"nodes": []any{
			node("Hook", "n8n-nodes-base.webhook", map[string]any{"path": "7f0a1c2e-5b3d-4e8a-9c1f-2d3e4f5a6b7c", "authentication": "none", "httpMethod": "POST"}, nil),
			node("Agent", "@n8n/n8n-nodes-langchain.agent", map[string]any{"options": map[string]any{"systemMessage": secret}}, nil),
			node("Send", "n8n-nodes-base.httpRequestTool", map[string]any{"url": "https://api.example.test/send", "method": "POST", "sendHeaders": true,
				"headerParameters": map[string]any{"parameters": []any{map[string]any{"name": "X-Key", "value": secret}}}},
				map[string]any{"httpHeaderAuth": map[string]any{"id": "c1", "name": "Support key"}}),
		},
		"connections": map[string]any{
			"Hook": map[string]any{"main": []any{[]any{map[string]any{"node": "Agent", "type": "main", "index": 0}}}},
			"Send": map[string]any{"ai_tool": []any{[]any{map[string]any{"node": "Agent", "type": "ai_tool", "index": 0}}}},
		},
		"pinData": map[string]any{"Hook": []any{map[string]any{"json": map[string]any{"token": secret}}}},
	}
	return lcJSON(t, []any{wf})
}

func (ta *testApp) importN8n(t *testing.T, extra []string, files ...string) int {
	t.Helper()
	args := append([]string{"import-lowcode", "n8n", "--account", lcAcct}, extra...)
	return ta.do(append(args, files...)...)
}

func TestLowcodeImportGoesIntoTheCensus(t *testing.T) {
	ta := lowcodeTenant(t)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(7))
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", secret))
	if c := ta.importN8n(t, nil, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("import-lowcode: exit %d: %s", c, ta.err.String())
	}
	stored := ta.lowcodeFiles(t)
	if len(stored) != 1 {
		t.Fatalf("stored files: %v", stored)
	}
	if fi, _ := os.Stat(stored[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("stored import mode %v", fi.Mode().Perm())
	}
	if !strings.HasSuffix(stored[0], ".json.gz") || !strings.Contains(filepath.Base(stored[0]), "-n8n-") {
		t.Errorf("stored name %s", stored[0])
	}
	if !strings.Contains(ta.out.String(), "stored") || strings.Contains(ta.out.String()+ta.err.String(), secret) {
		t.Errorf("output: %s%s", ta.out.String(), ta.err.String())
	}
	body := gunzipFile(t, stored[0])
	if strings.Contains(body, secret) || strings.Contains(body, `"json":`) {
		t.Errorf("a field the importer does not read was kept:\n%s", body)
	}
	schema, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/lowcode-import.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema.Validate([]byte(body)); err != nil {
		t.Errorf("stored import: %v", err)
	}

	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	if !strings.Contains(ta.out.String(), "0 host(s), 1 low-code account(s)") {
		t.Errorf("census: %s", ta.out.String())
	}
	files := reportFiles(t, ta)
	for _, want := range []string{`"workflow-agent"`, `"MS-086"`, `"MS-089"`, "Support intake", `"platform-reference"`} {
		if !strings.Contains(files["census.json"], want) {
			t.Errorf("census.json has no %s", want)
		}
	}
	for name, text := range files {
		for _, probe := range pl.probes() {
			if strings.Contains(text, probe) {
				t.Errorf("%s holds a planted secret", name)
			}
		}
	}
	if !strings.Contains(files["audit.csv"], "lowcode:n8n:"+lcAcct) {
		t.Errorf("the audit does not show the account:\n%s", files["audit.csv"])
	}
	cs, err := schemacheck.Compile(read(t, "../../docs/architecture/formats/census.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.Validate([]byte(files["census.json"])); err != nil {
		t.Errorf("census.json: %v", err)
	}
}

func TestLowcodeNothingUnderMusterHomeHoldsAnOriginal(t *testing.T) {
	ta := lowcodeTenant(t)
	var pl planted
	secret := pl.add(tokens.Shapes["github-classic"].Good(9))
	canary := "CANARY-WORKFLOW-TITLE-" + strings.Repeat("q", 12)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", secret+" "+canary))
	if c := ta.importN8n(t, nil, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %s", ta.err.String())
	}
	reportFiles(t, ta)
	_ = filepath.Walk(ta.env["MUSTER_HOME"], func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		b := read(t, p)
		if strings.HasSuffix(p, ".gz") {
			b = []byte(gunzipFile(t, p))
		}
		for _, probe := range append(pl.probes(), canary) {
			if strings.Contains(string(b), probe) {
				t.Errorf("%s holds text from an original file", p)
			}
		}
		return nil
	})
}

func TestLowcodeWrongAccountRefused(t *testing.T) {
	ta := lowcodeTenant(t)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))
	c := ta.do("import-lowcode", "n8n", "--account", "other", "n8n-workflows="+wf)
	if c != exitRefused || !strings.Contains(ta.err.String(), "lowcode_accounts") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.lowcodeFiles(t)) != 0 {
		t.Error("something was stored")
	}
	if c := ta.do("import-lowcode", "zapier", "--account", lcAcct, "zapier-zaps="+wf); c != exitRefused {
		t.Errorf("the account of another platform: exit %d", c)
	}
	// An Agentforce folder of another org is refused.
	dir := filepath.Join(ta.dir, "meta")
	write(t, filepath.Join(dir, "bots", "Svc", "Svc.bot-meta.xml"), `<Bot xmlns="http://soap.sforce.com/2006/04/metadata"><label>S</label></Bot>`)
	org := ta.export(t, "sf-org.json", lcJSON(t, map[string]any{"result": map[string]any{"records": []any{map[string]any{"Id": "00D5g000001ZzZzEAK"}}, "totalSize": 1, "done": true}}))
	ta.err.Reset()
	if c := ta.do("import-lowcode", "agentforce", "--account", lcOrg, "sf-org="+org, "agentforce-metadata="+dir); c != exitRefused || !strings.Contains(ta.err.String(), "account-mismatch") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestLowcodeUsageAndKinds(t *testing.T) {
	ta := lowcodeTenant(t)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))
	for name, args := range map[string][]string{
		"no account":      {"import-lowcode", "n8n", "n8n-workflows=" + wf},
		"no files":        {"import-lowcode", "n8n", "--account", lcAcct},
		"unknown":         {"import-lowcode", "make", "--account", lcAcct, "n8n-workflows=" + wf},
		"kind of another": {"import-lowcode", "n8n", "--account", lcAcct, "zapier-zaps=" + wf},
		"made-up kind":    {"import-lowcode", "n8n", "--account", lcAcct, "nothing=" + wf},
		"no path":         {"import-lowcode", "n8n", "--account", lcAcct, "n8n-workflows="},
	} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
	}
	if c := ta.do("import-lowcode", "n8n", "--account", lcAcct, "n8n-workflows="+filepath.Join(ta.dir, "none.json")); c == exitOK {
		t.Error("a missing file was accepted")
	}
	if c := ta.importN8n(t, []string{"--complete"}, "n8n-workflows="+wf); c != exitUsage && c != exitRefused {
		t.Errorf("--complete on n8n: exit %d", c)
	}
	if len(ta.lowcodeFiles(t)) != 0 {
		t.Error("a refused import left a file behind")
	}
}

func TestLowcodeHostileFilesRefused(t *testing.T) {
	ta := lowcodeTenant(t)
	cases := map[string]string{
		"html":      "<!DOCTYPE html><html><body>Sign in</body></html>",
		"truncated": `[{"id":"wf-1","name":"Su`,
		"zip":       "PK\x03\x04\x14\x00\x00\x00",
		"utf16":     "\xff\xfe[\x00]\x00",
		"huge":      "[" + strings.Repeat("0,", lowcode.MaxFileBytes/2+4) + "0]",
	}
	for name, body := range cases {
		p := ta.export(t, name+".json", body)
		ta.err.Reset()
		if c := ta.importN8n(t, nil, "n8n-workflows="+p); c != exitRefused || !strings.Contains(ta.err.String(), "refused") {
			t.Errorf("%s: exit %d: %s", name, c, ta.err.String())
		}
	}
	if c := ta.importN8n(t, nil, "n8n-workflows="+filepath.Join(ta.dir, "exports")); c != exitRefused {
		t.Errorf("a folder: exit %d", c)
	}
	if len(ta.lowcodeFiles(t)) != 0 {
		t.Error("a refused file left an import behind")
	}
}

func TestLowcodeFifoNeverOpened(t *testing.T) {
	ta := lowcodeTenant(t)
	p := filepath.Join(ta.dir, "exports", "pipe.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("no fifo here")
	}
	done := make(chan int, 1)
	go func() { done <- ta.importN8n(t, nil, "n8n-workflows="+p) }()
	select {
	case c := <-done:
		if c != exitRefused {
			t.Errorf("exit %d", c)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the importer opened a pipe and blocked")
	}
}

func TestLowcodePartialRefusedUnlessAsked(t *testing.T) {
	ta := lowcodeTenant(t)
	page := `{"data":` + n8nHook(t, "Support intake", "x") + `,"nextCursor":"abc"}`
	p := ta.export(t, "n8n-workflows.json", page)
	if c := ta.importN8n(t, nil, "n8n-workflows="+p); c != exitRefused || !strings.Contains(ta.err.String(), "partial") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.lowcodeFiles(t)) != 0 {
		t.Fatal("a refused partial set was stored")
	}
	if c := ta.importN8n(t, []string{"--partial"}, "n8n-workflows="+p); c != exitOK || !strings.Contains(ta.out.String(), "partial") {
		t.Fatalf("exit %d: %s%s", c, ta.out.String(), ta.err.String())
	}
}

func TestLowcodePartialNeverProvesAbsence(t *testing.T) {
	ta := lowcodeTenant(t)
	two := lcJSON(t, []any{
		map[string]any{"id": "wf-1", "name": "Support intake", "active": true, "nodes": []any{
			map[string]any{"id": "a", "name": "Agent", "type": "@n8n/n8n-nodes-langchain.agent", "typeVersion": 1}}, "connections": map[string]any{}},
		map[string]any{"id": "wf-2", "name": "Billing helper", "active": true, "nodes": []any{
			map[string]any{"id": "a", "name": "Agent", "type": "@n8n/n8n-nodes-langchain.agent", "typeVersion": 1}}, "connections": map[string]any{}},
	})
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-01"}, "n8n-workflows="+ta.export(t, "a.json", two)); c != exitOK {
		t.Fatalf("complete import: exit %d: %s", c, ta.err.String())
	}
	one := `{"data":[{"id":"wf-1","name":"Support intake","active":true,"nodes":[{"id":"a","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent","typeVersion":1}],"connections":{}}],"nextCursor":"abc"}`
	ta.later(time.Hour)
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-05", "--partial"}, "n8n-workflows="+ta.export(t, "b.json", one)); c != exitOK {
		t.Fatalf("partial import: exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: exit %d: %s", c, ta.err.String())
	}
	js := reportFiles(t, ta)["census.json"]
	for _, want := range []string{"Billing helper", "Support intake", "lowcode-import-partial", "carried"} {
		if !strings.Contains(js, want) {
			t.Errorf("census.json has no %q", want)
		}
	}
}

func TestLowcodeOlderImportRefused(t *testing.T) {
	ta := lowcodeTenant(t)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-05"}, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	ta.err.Reset()
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-02"}, "n8n-workflows="+wf); c != exitRefused || !strings.Contains(ta.err.String(), "older") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.lowcodeFiles(t)) != 1 {
		t.Error("the older import was stored")
	}
	if c := ta.importN8n(t, []string{"--exported-at", "2999-01-01"}, "n8n-workflows="+wf); c != exitRefused {
		t.Errorf("an export from the future: exit %d", c)
	}
}

func TestLowcodeTenantIsolation(t *testing.T) {
	ta := lowcodeTenant(t)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))
	if c := ta.importN8n(t, nil, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
		t.Fatalf("init: %s", ta.err.String())
	}
	if c := ta.do("import-lowcode", "n8n", "--tenant", "globex", "--account", lcAcct, "n8n-workflows="+wf); c != exitRefused {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census", "--tenant", "globex"); c == exitOK {
		t.Errorf("a census without any input succeeded: %s", ta.out.String())
	}
	if m, _ := filepath.Glob(ta.env["MUSTER_HOME"] + "/tenants/globex/lowcode/*"); len(m) != 0 {
		t.Errorf("acme's import is in globex: %v", m)
	}
	// An import copied into another tenant's folder is refused, not read.
	src := ta.lowcodeFiles(t)[0]
	dst := ta.env["MUSTER_HOME"] + "/tenants/globex/lowcode"
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, filepath.Base(src)), read(t, src), 0o400); err != nil {
		t.Fatal(err)
	}
	p := ta.env["MUSTER_HOME"] + "/tenants/globex/tenant.toml"
	write(t, p, "lowcode_accounts = [\"n8n:"+lcAcct+"\"]\n"+string(read(t, p)))
	ta.err.Reset()
	if c := ta.do("census", "--tenant", "globex"); c == exitOK || !strings.Contains(ta.err.String(), "another tenant") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestLowcodeCensusLeavesOutAnAccountThatIsNoLongerListed(t *testing.T) {
	ta := lowcodeTenant(t)
	if c := ta.importN8n(t, nil, "n8n-workflows="+ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	p := ta.tenantPath("tenant.toml")
	write(t, p, strings.Replace(string(read(t, p)), `"n8n:`+lcAcct+`", `, "", 1))
	ta.err.Reset()
	ta.out.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "no longer in lowcode_accounts") || strings.Contains(ta.out.String(), "low-code account") {
		t.Errorf("exit %d: %s%s", c, ta.out.String(), ta.err.String())
	}
}

func TestLowcodeNotEvaluatedReported(t *testing.T) {
	ta := lowcodeTenant(t)
	zaps := `{"data":[{"id":"z-1","title":"Mail triage","state":"on","steps":[{"app":"Webhooks by Zapier","action":"Catch Hook","type":"read"},{"app":"AI by Zapier","action":"Analyze","type":"write"}]}]}`
	if c := ta.do("import-lowcode", "zapier", "--account", "z1", "--complete", "zapier-zaps="+ta.export(t, "zaps.json", zaps)); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	for _, want := range []string{"MS-088 was not evaluated", "MS-022 was not evaluated"} {
		if !strings.Contains(strings.ReplaceAll(files["report.md"], `\`, ""), want) || !strings.Contains(strings.ReplaceAll(files["census.json"], `\`, ""), want) {
			t.Errorf("the report does not say %q", want)
		}
	}
	if !strings.Contains(files["report.md"], "Low-code imports") {
		t.Errorf("no low-code section:\n%s", files["report.md"])
	}
}

func TestLowcodeHostileStringsEscaped(t *testing.T) {
	ta := lowcodeTenant(t)
	name := "=HYPERLINK(\"http://x\") Intake \x1b[31mred\x1b]0;title\x07 \u202egnp.exe \u2800 \u0085 x"
	if c := ta.importN8n(t, nil, "n8n-workflows="+ta.export(t, "n8n-workflows.json", n8nHook(t, name, "x"))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.out.Reset()
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	all := map[string]string{"stdout": ta.out.String(), "stderr": ta.err.String(), "report.md": files["report.md"],
		"report.html": files["report.html"], "audit.csv": files["audit.csv"]}
	for where, text := range all {
		for _, bad := range []string{"\x1b", "\u202e", "\u2800", "\u0085", "\x07"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s holds %q unescaped", where, bad)
			}
		}
	}
	for _, line := range strings.Split(files["audit.csv"], "\n") {
		if strings.HasPrefix(line, "=") || strings.HasPrefix(line, "\"=") {
			t.Errorf("audit.csv line starts with a formula: %q", line)
		}
	}
}

func agentforceFolder(t *testing.T, ta *testApp) string {
	t.Helper()
	dir := filepath.Join(ta.dir, "meta")
	base := filepath.Join(dir, "force-app", "main", "default")
	const ns = ` xmlns="http://soap.sforce.com/2006/04/metadata"`
	write(t, filepath.Join(base, "bots", "Svc", "Svc.bot-meta.xml"), `<Bot`+ns+`><label>Service</label><type>ExternalCopilot</type><agentType>AgentforceServiceAgent</agentType><botUser>svc@x.example</botUser></Bot>`)
	write(t, filepath.Join(base, "bots", "Svc", "v1.botVersion-meta.xml"), `<BotVersion`+ns+`><status>Active</status></BotVersion>`)
	write(t, filepath.Join(base, "genAiPlannerBundles", "Svc", "Svc.genAiPlannerBundle"), `<GenAiPlannerBundle`+ns+`><masterLabel>P</masterLabel><genAiPlugins><genAiPluginName>Orders</genAiPluginName></genAiPlugins></GenAiPlannerBundle>`)
	write(t, filepath.Join(base, "genAiPlugins", "Orders.genAiPlugin-meta.xml"), `<GenAiPlugin`+ns+`><masterLabel>Orders</masterLabel><genAiFunctions><functionName>Refund</functionName></genAiFunctions></GenAiPlugin>`)
	write(t, filepath.Join(base, "genAiFunctions", "Refund", "Refund.genAiFunction-meta.xml"), `<GenAiFunction`+ns+`><masterLabel>Refund</masterLabel><invocationTarget>Refund</invocationTarget><invocationTargetType>apex</invocationTargetType></GenAiFunction>`)
	return dir
}

func (ta *testApp) importAgentforce(t *testing.T, dir string) int {
	t.Helper()
	org := ta.export(t, "sf-org.json", lcJSON(t, map[string]any{"result": map[string]any{"records": []any{map[string]any{"Id": lcOrg, "Name": "Acme", "IsSandbox": true}}, "totalSize": 1, "done": true}}))
	return ta.do("import-lowcode", "agentforce", "--account", lcOrg, "sf-org="+org, "agentforce-metadata="+dir)
}

func TestAgentforceFolderConfined(t *testing.T) {
	ta := lowcodeTenant(t)
	dir := agentforceFolder(t, ta)
	outside := filepath.Join(ta.dir, "outside")
	canary := "CANARY-OUTSIDE-FOLDER"
	write(t, filepath.Join(outside, "Evil.bot-meta.xml"), `<Bot xmlns="http://soap.sforce.com/2006/04/metadata"><label>`+canary+`</label></Bot>`)
	if err := os.Symlink(outside, filepath.Join(dir, "linked-folder")); err != nil {
		t.Skip("no symlinks here")
	}
	if err := os.Symlink(filepath.Join(outside, "Evil.bot-meta.xml"), filepath.Join(dir, "Evil.bot-meta.xml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "passwd.bot-meta.xml")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe.bot-meta.xml"), 0o600); err != nil {
		t.Skip("no fifo here")
	}
	done := make(chan int, 1)
	go func() { done <- ta.importAgentforce(t, dir) }()
	var c int
	select {
	case c = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the importer blocked on a pipe")
	}
	// A link is never followed; it makes the folder partial, which is refused unless asked for.
	if c != exitRefused || !strings.Contains(ta.err.String(), "partial") {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if len(ta.lowcodeFiles(t)) != 0 {
		t.Fatal("a partial folder was stored without --partial")
	}
	ta.err.Reset()
	org := ta.export(t, "sf-org2.json", lcJSON(t, map[string]any{"result": map[string]any{"records": []any{map[string]any{"Id": lcOrg}}, "totalSize": 1, "done": true}}))
	if c := ta.do("import-lowcode", "agentforce", "--account", lcOrg, "--partial", "sf-org="+org, "agentforce-metadata="+dir); c != exitOK {
		t.Fatalf("--partial: exit %d: %s", c, ta.err.String())
	}
	stored := ta.lowcodeFiles(t)
	if len(stored) != 1 {
		t.Fatalf("stored: %v", stored)
	}
	body := gunzipFile(t, stored[0])
	if strings.Contains(body, canary) || strings.Contains(body, "root:") {
		t.Errorf("a file outside the folder was read:\n%s", body)
	}
	if !strings.Contains(body, "Service") {
		t.Errorf("the agent in the folder is missing:\n%s", body)
	}
}

func TestAgentforceImportAndCensus(t *testing.T) {
	ta := lowcodeTenant(t)
	if c := ta.importAgentforce(t, agentforceFolder(t, ta)); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	files := reportFiles(t, ta)
	if !strings.Contains(files["census.json"], "agentforce") || !strings.Contains(files["census.json"], "Service") {
		t.Errorf("the agent is not in the census:\n%s", files["census.json"])
	}
	flat := strings.ReplaceAll(files["census.json"], `\`, "")
	for _, want := range []string{"MS-086 was not evaluated", "MS-087 was not evaluated"} {
		if !strings.Contains(flat, want) {
			t.Errorf("no %q", want)
		}
	}
}

func TestLowcodeStoredImportUnderAnotherNameRefused(t *testing.T) {
	ta := lowcodeTenant(t)
	if c := ta.importN8n(t, nil, "n8n-workflows="+ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	src := ta.lowcodeFiles(t)[0]
	renamed := filepath.Join(filepath.Dir(src), "20270101T000000Z-n8n-000000000000.json.gz")
	if err := os.Rename(src, renamed); err != nil {
		t.Fatal(err)
	}
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "name does not match") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}

func TestLowcodeCensusLeavesOutAnImportOlderThanWhatItRead(t *testing.T) {
	ta := lowcodeTenant(t)
	wf := ta.export(t, "n8n-workflows.json", n8nHook(t, "Support intake", "x"))
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-01"}, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	ta.later(time.Hour)
	if c := ta.importN8n(t, []string{"--exported-at", "2027-01-05"}, "n8n-workflows="+wf); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	if c := ta.do("census"); c != exitOK {
		t.Fatalf("census: %d %s", c, ta.err.String())
	}
	var newest string
	for _, f := range ta.lowcodeFiles(t) {
		if strings.Contains(gunzipFile(t, f), `"exported_at":"2027-01-05`) {
			newest = f
		}
	}
	if newest == "" {
		t.Fatal("the newer import is not stored")
	}
	if err := os.Remove(newest); err != nil {
		t.Fatal(err)
	}
	ta.later(time.Hour)
	ta.err.Reset()
	if c := ta.do("census"); c == exitOK || !strings.Contains(ta.err.String(), "newer import") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}
