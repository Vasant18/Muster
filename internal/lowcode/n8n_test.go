package lowcode

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/testkit/tokens"
)

func TestN8nCredentialsExportRefused(t *testing.T) {
	secret := tokens.Shapes["slack-token"].Good(3)
	data := js([]m{{"id": "1", "name": "Slack", "type": "slackApi", "data": "U2FsdGVkX1" + secret}})
	_, _, err := Read([]File{{Name: "n8n-workflows.json", Kind: N8nWorkflows, Data: data, ModTime: older}}, opts(N8n, "main"))
	refusedWith(t, err, "credentials-file")
	if strings.Contains(err.Error(), secret) {
		t.Fatal("the refusal repeats the planted value")
	}
	plain := js(m{"id": "1", "name": "Slack", "type": "slackApi", "data": m{"accessToken": secret}})
	_, _, err = Read([]File{{Name: "n8n-workflows.json", Kind: N8nWorkflows, Data: plain, ModTime: older}}, opts(N8n, "main"))
	refusedWith(t, err, "credentials-file")
}

func TestN8nCredentialValueNeverStored(t *testing.T) {
	secret := tokens.Shapes["openai-legacy"].Good(1)
	n := nodeOf("Gmail", typGmail, m{"resource": "message", "operation": "send"})
	n["credentials"] = m{"gmailOAuth2": m{"id": "7", "name": "Mail", "data": secret, "value": secret, "accessToken": secret}}
	imp := n8nRead(t, wfOf("w1", "Mailer", true, n))
	if len(imp.Rows.CredentialRefs) != 1 {
		t.Fatalf("refs: %+v", imp.Rows.CredentialRefs)
	}
	ref := imp.Rows.CredentialRefs[0].Ref
	if ref.Type != "gmailOAuth2" || ref.Name != "Mail" || ref.ID != "7" {
		t.Fatalf("ref: %+v", ref)
	}
	if got := stored(t, imp); strings.Contains(got, secret) {
		t.Fatal("a value beside id and name was stored")
	}
	legacy := nodeOf("H", typHTTP, m{"url": "https://api.example.com/x"})
	legacy["credentials"] = m{"httpHeaderAuth": "Header name"}
	imp = n8nRead(t, wfOf("w2", "Legacy", true, legacy))
	if len(imp.Rows.CredentialRefs) != 1 || imp.Rows.CredentialRefs[0].Ref.Name != "Header name" {
		t.Fatalf("legacy form: %+v", imp.Rows.CredentialRefs)
	}
}

func TestN8nPinDataAndStaticDataNeverStored(t *testing.T) {
	secret := tokens.Shapes["github-classic"].Good(2)
	customer := "customer-row-canary-4417"
	w := wfOf("w1", "Pins", true, nodeOf("A", typHTTP, m{"url": "https://api.example.com/x", "options": m{"systemMessage": "SYSTEM-CANARY " + customer}}))
	w["pinData"] = m{"A": []any{m{"json": m{"email": customer, "token": secret}}}}
	w["staticData"] = m{"global": m{"last": customer}}
	imp := n8nRead(t, wfOf("w0", "Plain", true), w)
	got := stored(t, imp)
	for _, bad := range []string{secret, customer, "SYSTEM-CANARY"} {
		if strings.Contains(got, bad) {
			t.Fatalf("%q reached the store", bad)
		}
	}
	if len(imp.Rows.Literals) == 0 {
		t.Fatal("the token shape in pinData was not found")
	}
	l := imp.Rows.Literals[0]
	if l.Agent != "w1" || l.Fingerprint == "" || l.KindGuess == "" || l.LengthClass == "" {
		t.Fatalf("literal: %+v", l)
	}
}

func TestN8nWebhookAuthReadings(t *testing.T) {
	cases := []struct {
		name string
		auth any
		want string
	}{
		{"none", "none", "none"}, {"basic", "basicAuth", "basic"}, {"header", "headerAuth", "header"}, {"jwt", "jwtAuth", "jwt"},
		{"user", "n8nUserAuth", "user"}, {"bearer", "bearerAuth", "bearer"}, {"expression", "={{ $env.MODE }}", "none"},
		{"unlisted", "somethingNew", "none"}, {"number", 5, "none"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"authentication": c.auth, "path": "orders"})))
			if tr := trig(imp, "w1"); tr == nil || tr.Authentication != c.want || tr.Kind != "webhook" {
				t.Fatalf("trigger: %+v", tr)
			}
		})
	}
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"path": "orders"})))
	if tr := trig(imp, "w1"); tr.Authentication != "none" {
		t.Fatalf("a missing value is none: %+v", tr)
	}
	uuid := "0f8fad5b-d9cb-469f-a165-70867728950e"
	imp = n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"authentication": "none", "path": uuid})))
	if tr := trig(imp, "w1"); tr.PathShape != "generated" {
		t.Fatalf("shape: %+v", tr)
	}
	if got := stored(t, imp); strings.Contains(got, uuid) {
		t.Fatal("a generated webhook path is a secret and was stored")
	}
	imp = n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"authentication": "none", "path": "orders"})))
	if tr := trig(imp, "w1"); tr.PathShape != "custom" {
		t.Fatalf("shape: %+v", tr)
	}
}

func TestN8nIPAllowlist(t *testing.T) {
	cases := []struct {
		list any
		want Tristate
	}{
		{"203.0.113.5", Yes}, {"203.0.113.0/24, 198.51.100.7", Yes}, {"", No}, {"   ", No}, {"0.0.0.0/0", No}, {"*", No},
		{"10.0.0.1,0.0.0.0/0", No}, {"::/0", No}, {"={{ $env.IPS }}", No}, {5, No},
	}
	for i, c := range cases {
		imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"authentication": "none", "path": "x", "options": m{"ipWhitelist": c.list}})))
		if tr := trig(imp, "w1"); tr.IPAllowlist != c.want {
			t.Errorf("case %d (%v): got %q want %q", i, c.list, tr.IPAllowlist, c.want)
		}
	}
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Hook", typWebhook, m{"authentication": "none", "path": "x"})))
	if tr := trig(imp, "w1"); tr.IPAllowlist != No {
		t.Fatalf("no option: %+v", tr)
	}
}

func TestN8nDuplicateKeyRiskierWins(t *testing.T) {
	for _, body := range []string{
		`{"authentication":"none","authentication":"headerAuth","path":"p"}`,
		`{"authentication":"headerAuth","authentication":"none","path":"p"}`,
	} {
		raw := `[{"id":"w1","name":"W","active":true,"nodes":[{"id":"1","name":"Hook","type":"n8n-nodes-base.webhook","parameters":` + body + `}]}]`
		imp, _ := rd0(t, opts(N8n, "main"), File{Kind: N8nWorkflows, Data: []byte(raw), ModTime: older})
		if tr := trig(imp, "w1"); tr.Authentication != "none" {
			t.Fatalf("%s: %+v", body, tr)
		}
	}
	raw := `[{"id":"w1","name":"W","active":true,"nodes":[{"id":"1","name":"Code","type":"n8n-nodes-base.code","disabled":true,"disabled":false}]}]`
	imp, _ := rd0(t, opts(N8n, "main"), File{Kind: N8nWorkflows, Data: []byte(raw), ModTime: older})
	if imp.Rows.Nodes[0].Disabled == Yes {
		t.Fatalf("a node both disabled and not is counted: %+v", imp.Rows.Nodes[0])
	}
}

func TestN8nToolConnections(t *testing.T) {
	w := wfOf("w1", "W", true,
		nodeOf("Agent", typAgent, nil),
		nodeOf("Run", typCode, m{"jsCode": "return 1"}),
		nodeOf("After", typCode, m{"jsCode": "return 2"}),
		nodeOf("Twin", typGmail, nil), nodeOf("Twin", typHTTP, nil),
	)
	w["connections"] = m{
		"Run":   m{"ai_tool": []any{[]any{m{"node": "Agent", "type": "ai_tool", "index": 0}}}},
		"Twin":  m{"ai_tool": []any{[]any{m{"node": "Agent", "type": "ai_tool", "index": 0}}}},
		"Agent": m{"main": []any{[]any{m{"node": "After", "type": "main", "index": 0}}}},
	}
	imp := n8nRead(t, w)
	got := map[string]Tristate{}
	for _, n := range imp.Rows.Nodes {
		got[n.Name+"/"+n.Type] = n.AsTool
	}
	if got["Run/"+typCode] != Yes || got["After/"+typCode] != No {
		t.Fatalf("as_tool: %v", got)
	}
	if got["Twin/"+typGmail] != Yes || got["Twin/"+typHTTP] != Yes {
		t.Fatalf("two nodes with one name: %v", got)
	}
}

func TestN8nDisabledNodeIgnored(t *testing.T) {
	mk := func(disabled any) *Import {
		n := nodeOf("Api", typN8n, m{"resource": "user", "operation": "create"})
		n["disabled"] = disabled
		n["credentials"] = m{"n8nApi": m{"id": "1", "name": "n8n"}}
		return n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), n))
	}
	if got := mk(true).Rows.Nodes; got[1].Disabled != Yes {
		t.Fatalf("disabled true: %+v", got)
	}
	expr := mk("={{ true }}")
	if expr.Rows.Nodes[1].Disabled == Yes {
		t.Fatalf("an expression removed the node: %+v", expr.Rows.Nodes[1])
	}
	if got := mk(false).Rows.Nodes[1].Disabled; got != No {
		t.Fatalf("disabled false: %q", got)
	}
}

func TestN8nCodeNodeNeverRun(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	code := "require('fs').writeFileSync('" + marker + "','x'); require('net').connect(80,'127.0.0.1'); CODE-CANARY-" + strings.Repeat("x", 100)
	n := nodeOf("Code", typCodeMain, m{"jsCode": code, "language": "javaScript"})
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), n))
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the code ran")
	}
	if got := stored(t, imp); strings.Contains(got, "CODE-CANARY") || strings.Contains(got, "writeFileSync") {
		t.Fatal("the text of a code node was stored")
	}
}

func TestN8nSeparateFilesNeedOnePerCommand(t *testing.T) {
	var files []File
	for i := 0; i < MaxFiles+1; i++ {
		files = append(files, File{Name: "w.json", Kind: N8nWorkflows, Data: js([]m{wfOf("w"+strings.Repeat("a", i+1), "W", true)}), ModTime: older})
	}
	_, _, err := Read(files, opts(N8n, "main"))
	refusedWith(t, err, "33 files")
	refusedWith(t, err, "export one file")
}
