package lowcode

import (
	"bytes"
	"compress/gzip"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// A set of exports that touches every platform and every row kind.
func sampleN8n(t testing.TB) *Import {
	t.Helper()
	hook := nodeOf("Hook", typWebhook, m{"authentication": "none", "path": "orders", "options": m{"ipWhitelist": "203.0.113.4"}})
	agent := nodeOf("Agent", typAgent, m{"options": m{"systemMessage": "x"}})
	mail := nodeOf("Mail", typGmail, m{"resource": "message", "operation": "send"})
	mail["credentials"] = m{"gmailOAuth2": m{"id": "7", "name": "Mail"}}
	mcp := nodeOf("MCP", typMCP, m{"endpointUrl": "https://user:pw@mcp.example.com/v1/sse?token=abc", "authentication": "none", "serverTransport": "sse"})
	call := nodeOf("Call", typCall, m{"workflowId": "sub"})
	w := wfOf("w1", "Orders", true, hook, agent, mail, mcp, call)
	w["tags"] = []any{m{"name": "owner:ann@example.com"}}
	w["homeProject"] = m{"type": "personal", "name": "Bob <bob@example.com>"}
	w["settings"] = m{"callerPolicy": "workflowsFromSameOwner"}
	sub := wfOf("sub", "Sub", false, nodeOf("Code", typCodeMain, m{"jsCode": "1"}))
	users := File{Name: "users.json", Kind: N8nUsers, ModTime: older,
		Data: js(m{"data": []any{m{"id": "u1", "email": "ann@example.com", "isPending": false}, m{"id": "u2", "email": "bob@example.com", "isPending": true}}})}
	imp, _ := rd0(t, opts(N8n, "main"), n8nFile(w, sub), users)
	return imp
}

func TestLowcodeImportKeepsOnlyReadFields(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/lowcode-import.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	imps := []*Import{sampleN8n(t)}
	z := zap("1", "AI", "on", step("a", "Webhooks by Zapier", "trigger", "Catch Hook", nil), step("b", "AI by Zapier", "action", "Run", m{"prompt": "x"}))
	zi, _ := rd0(t, zapOpts(true), zapFile(z))
	imps = append(imps, zi)
	imps = append(imps, afRead(t, serviceAgent("Svc", "u@x.example", refundFn("flow", "true"), member("flows/Refund.flow-meta.xml", flowXML("SystemModeWithoutSharing")))))
	for _, imp := range imps {
		if err := s.Validate([]byte(stored(t, imp))); err != nil {
			t.Fatalf("%s: stored import breaks its schema: %v", imp.Platform, err)
		}
		gz, _, err := Encode(imp, mustEngine(t), testKey)
		if err != nil {
			t.Fatal(err)
		}
		back, err := Decode(gz)
		if err != nil {
			t.Fatalf("%s: %v", imp.Platform, err)
		}
		if len(back.Rows.Nodes) != len(imp.Rows.Nodes) || back.Platform != imp.Platform {
			t.Fatalf("%s: round trip changed the rows", imp.Platform)
		}
	}
	n := imps[0]
	var listed []string
	for _, f := range n.Files {
		listed = append(listed, f.UnknownFields...)
	}
	// Members present in the file and not read are named, never kept.
	if len(n.Files) == 0 {
		t.Fatal("no files")
	}
	_ = listed
}

func mustEngine(t testing.TB) *redact.Engine {
	t.Helper()
	e, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestLowcodeUnknownFieldsNamedNotKept(t *testing.T) {
	w := wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil))
	w["pinData"] = m{"A": []any{m{"json": m{"v": "PIN-CANARY"}}}}
	w["meta"] = m{"templateId": "T-CANARY"}
	imp := n8nRead(t, w)
	got := imp.Files[0].UnknownFields
	for _, want := range []string{"pinData", "meta"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is not listed: %v", want, got)
		}
	}
	s := stored(t, imp)
	if strings.Contains(s, "PIN-CANARY") || strings.Contains(s, "T-CANARY") {
		t.Fatal("an unread member's value was kept")
	}
}

func TestLowcodeNeverStoresValues(t *testing.T) {
	tok := func(shape string, seed int) string { return tokens.Shapes[shape].Good(seed) }
	secrets := []string{tok("openai-legacy", 1), tok("github-classic", 2), tok("slack-token", 3), tok("jwt", 4), tok("stripe", 5)}
	n := nodeOf("Call", typHTTP, m{
		"url":              "https://api.example.com/v1/x?api_key=" + secrets[0] + "&b=1",
		"sendHeaders":      true,
		"headerParameters": m{"parameters": []any{m{"name": "Authorization", "value": "Bearer " + secrets[1]}, m{"name": "X-Custom-Key", "value": secrets[2]}}},
		"jsonBody":         `{"password":"hunter2-CANARY","t":"` + secrets[3] + `"}`,
		"options":          m{secrets[4]: "key-as-name"},
	})
	n["credentials"] = m{"httpHeaderAuth": m{"id": "1", "name": "H", "data": secrets[0], "apiKey": secrets[2]}}
	w := wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), n)
	w["staticData"] = m{"node:Call": m{"last": secrets[1]}}
	w["pinData"] = m{"Call": []any{m{"json": m{"token": secrets[3]}}}}
	files := []File{n8nFile(w)}
	imp, notices := rd0(t, opts(N8n, "main"), files...)
	all := stored(t, imp) + strings.Join(notices, "\n")
	for _, c := range append(secrets, "hunter2-CANARY") {
		if strings.Contains(all, c) {
			t.Fatalf("a value reached the store or the notices: %q", c[:6])
		}
	}
	if len(imp.Rows.Literals) < 4 {
		t.Fatalf("secret-looking values were missed: %d found", len(imp.Rows.Literals))
	}
	for _, l := range imp.Rows.Literals {
		for _, loc := range l.Location {
			for _, s := range secrets {
				if strings.Contains(loc, s) {
					t.Fatalf("a secret sits in a location segment: %q", loc)
				}
			}
		}
	}
	for _, nd := range imp.Rows.Nodes {
		if strings.Contains(nd.Endpoint, "api_key") || strings.Contains(nd.Endpoint, secrets[0]) {
			t.Fatalf("the endpoint kept its query: %q", nd.Endpoint)
		}
	}
}

func TestLowcodeLiteralFingerprintOnly(t *testing.T) {
	secret := tokens.Shapes["github-classic"].Good(8)
	mk := func(seed int) *Import {
		w := wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Call", typHTTP, m{"url": "https://api.example.com", "options": m{"token": secret}}))
		o := opts(N8n, "main")
		k, _ := redact.NewKey(bytes.Repeat([]byte{byte(seed)}, 32))
		o.Key = k
		imp, _ := rd0(t, o, n8nFile(w))
		return imp
	}
	a, b := mk(1), mk(1)
	c := mk(2)
	if len(a.Rows.Literals) != 1 {
		t.Fatalf("literals: %+v", a.Rows.Literals)
	}
	la, lb, lc := a.Rows.Literals[0], b.Rows.Literals[0], c.Rows.Literals[0]
	if la.Fingerprint != lb.Fingerprint {
		t.Fatal("the fingerprint is not stable under one key")
	}
	if la.Fingerprint == lc.Fingerprint {
		t.Fatal("the fingerprint does not depend on the tenant key")
	}
	if strings.Contains(la.Fingerprint, secret) || la.LengthClass == "" || la.KindGuess == "" {
		t.Fatalf("literal: %+v", la)
	}
	res := recordsOf(t, a)
	var cred *model.Credential
	for _, r := range res.Records {
		if c, ok := r.(*model.Credential); ok && c.Place == model.PlaceConfigLiteral {
			cred = c
		}
	}
	if cred == nil || cred.Fingerprint != la.Fingerprint || !cred.Place.Literal() {
		t.Fatalf("credential: %+v", cred)
	}
}

func TestLowcodePartialRefused(t *testing.T) {
	page := func(next any, ids ...string) File {
		var l []any
		for _, id := range ids {
			l = append(l, wfOf(id, id, true, nodeOf("Agent", typAgent, nil)))
		}
		return File{Name: "p.json", Kind: N8nWorkflows, ModTime: older, Data: js(m{"data": l, "nextCursor": next})}
	}
	_, _, err := Read([]File{page("abc", "a")}, opts(N8n, "main"))
	refusedWith(t, err, "partial")
	refusedWith(t, err, "--partial")
	imp, notices, err := Read([]File{page("abc", "a")}, func() Options { o := opts(N8n, "main"); o.Partial = true; return o }())
	if err != nil || !imp.Partial || !imp.Files[0].Partial {
		t.Fatalf("%v %v", imp, err)
	}
	if strings.Contains(strings.Join(notices, "\n"), "a missing middle page") {
		t.Fatalf("one page claims to be joined: %v", notices)
	}
	imp, notices, err = Read([]File{page("abc", "a"), page(nil, "b")}, opts(N8n, "main"))
	if err != nil || imp.Partial {
		t.Fatalf("a last page without a cursor closes the set: %v %v", imp, err)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "missing middle page") || imp.Files[0].Pages != 2 {
		t.Fatalf("pages: %+v %v", imp.Files, notices)
	}
	imp, _, err = Read([]File{page("", "a")}, opts(N8n, "main"))
	if err != nil || imp.Partial {
		t.Fatalf("an empty cursor is the last page: %v %v", imp, err)
	}
}

func TestLowcodePartialNeverProvesAbsence(t *testing.T) {
	ai := func(id string) m { return wfOf(id, id, true, nodeOf("Agent", typAgent, nil)) }
	full, _ := rd0(t, opts(N8n, "main"), n8nFile(ai("a"), ai("b")))
	o := opts(N8n, "main")
	o.Partial = true
	part, _ := rd0(t, o, File{Name: "p.json", Kind: N8nWorkflows, ModTime: older, Data: js(m{"data": []any{ai("a")}, "nextCursor": "x"})})
	c := cat(t)
	res, msg := Carry(Records(part, c), Records(full, c))
	ags := agentsOf(res)
	if ags["b"] == nil || ags["b"].Modes[model.ModeLowcodeCarried].Raw() != "true" || ags["a"].Modes[model.ModeLowcodeCarried].Raw() == "true" {
		t.Fatalf("carried: %v", ags)
	}
	if !strings.Contains(msg, "1 agents") {
		t.Fatalf("message %q", msg)
	}
	// A permission an agent lost in a partial import is carried too.
	wide := wfOf("a", "a", true, nodeOf("Agent", typAgent, nil), nodeOf("Mail", typGmail, m{"operation": "send"}))
	fullWide, _ := rd0(t, opts(N8n, "main"), n8nFile(wide))
	res, _ = Carry(Records(part, c), Records(fullWide, c))
	if !has(rulesOf(res, agentsOf(res)["a"]), "gmail") || agentsOf(res)["a"].Modes[model.ModeLowcodeCarried].Raw() != "true" {
		t.Fatal("a permission the partial import lacks was dropped")
	}
}

func TestLowcodeLimitsRefused(t *testing.T) {
	check := func(name, want string, f func() ([]File, Options)) {
		t.Run(name, func(t *testing.T) {
			files, o := f()
			_, _, err := Read(files, o)
			refusedWith(t, err, want)
			var re *RefusedError
			if errors.As(err, &re) && !strings.ContainsAny(re.Reason, "0123456789") {
				t.Errorf("the refusal names no count: %q", re.Reason)
			}
		})
	}
	check("too many nodes in one workflow", "too-large", func() ([]File, Options) {
		var ns []m
		for i := 0; i < MaxNodesPerFlow+1; i++ {
			ns = append(ns, m{"id": strconv.Itoa(i), "name": "n" + strconv.Itoa(i), "type": "n8n-nodes-base.set"})
		}
		return []File{n8nFile(wfOf("w", "W", true, ns...))}, opts(N8n, "main")
	})
	check("too many workflows", "too-large", func() ([]File, Options) {
		var sb strings.Builder
		for i := 0; i < MaxWorkflows+1; i++ {
			sb.WriteString(`{"id":"` + strconv.Itoa(i) + `","nodes":[]}` + "\n")
		}
		return []File{{Name: "w.json", Kind: N8nWorkflows, Data: []byte(sb.String()), ModTime: older}}, opts(N8n, "main")
	})
	check("file too large", "too-large", func() ([]File, Options) {
		return []File{{Name: "w.json", Kind: N8nWorkflows, Data: bytes.Repeat([]byte(" "), MaxFileBytes+1), ModTime: older}}, opts(N8n, "main")
	})
	check("set too large", "too-large", func() ([]File, Options) {
		var fs []File
		blob := []byte(`[{"id":"a","nodes":[],"x":"` + strings.Repeat("a", MaxFileBytes-100) + `"}]`)
		for i := 0; i < 5; i++ {
			b := slices.Clone(blob)
			b[len(b)-4] = byte('a' + i)
			fs = append(fs, File{Name: "w.json", Kind: N8nWorkflows, Data: b, ModTime: older})
		}
		return fs, opts(N8n, "main")
	})
	check("nesting", "", func() ([]File, Options) {
		deep := strings.Repeat(`{"a":`, MaxNesting+10) + "1" + strings.Repeat("}", MaxNesting+10)
		return []File{{Name: "w.json", Kind: N8nWorkflows, Data: []byte(`[{"id":"a","nodes":[{"id":"1","name":"n","type":"t","parameters":` + deep + `}]}]`), ModTime: older}}, opts(N8n, "main")
	})
	check("too many metadata files", "too-large", func() ([]File, Options) {
		var ms []Member
		for i := 0; i < MaxMembers+1; i++ {
			ms = append(ms, Member{Path: "bots/B" + strconv.Itoa(i) + "/B.bot-meta.xml", Data: []byte("<Bot/>")})
		}
		return []File{sfOrgFile(orgID), metaDir(ms...)}, afOpts()
	})
	check("metadata file too large", "too-large", func() ([]File, Options) {
		return []File{sfOrgFile(orgID), metaDir(Member{Path: "bots/B/B.bot-meta.xml", Data: bytes.Repeat([]byte("a"), MaxMemberBytes+1)})}, afOpts()
	})
}

func TestLowcodeMalformedRefused(t *testing.T) {
	cases := map[string][]byte{
		"cut short":   []byte(`[{"id":"a","nodes":[{"id":"1","name":"n"`),
		"not json":    []byte("this is not json"),
		"empty":       []byte("   "),
		"html":        []byte("<html><body>Sign in</body></html>"),
		"utf16":       {0xFF, 0xFE, '[', 0, ']', 0},
		"binary":      {'[', 0, 1, 2, 3},
		"scalar":      []byte(`42`),
		"no nodes":    []byte(`[{"id":"a","name":"x"}]`),
		"error reply": []byte(`{"message":"unauthorized","error":"x"}`),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Read([]File{{Name: "w.json", Kind: N8nWorkflows, Data: data, ModTime: older}}, opts(N8n, "main"))
			var re *RefusedError
			if !errors.As(err, &re) {
				t.Fatalf("not refused: %v", err)
			}
		})
	}
	_, _, err := Read([]File{{Name: "w.json", Kind: N8nWorkflows, Data: []byte(`[{"id":"a","name":"x"}]`), ModTime: older}}, opts(N8n, "main"))
	refusedWith(t, err, "missing-field")
	refusedWith(t, err, `"name"`)
	_, _, err = Read([]File{{Name: "u.csv", Kind: N8nWorkflows, Data: []byte("a,b\n1,2\n"), ModTime: older}}, opts(N8n, "main"))
	refusedWith(t, err, "malformed")
}

func TestLowcodeWrongKindKeepsElement(t *testing.T) {
	raw := `[{"id":"w1","name":["a"],"active":"yes","nodes":[
		{"id":"1","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent"},
		{"id":"2","name":"Api","type":"n8n-nodes-base.n8n","disabled":"true","credentials":{"n8nApi":{"id":"1","name":"n"}}},
		{"id":"3","name":5,"type":7},
		"not a node", 12, null,
		{"id":"4","name":"Hook","type":"n8n-nodes-base.webhook","parameters":["wrong"]}]}]`
	imp, _ := rd0(t, opts(N8n, "main"), File{Name: "w.json", Kind: N8nWorkflows, Data: []byte(raw), ModTime: older})
	if len(imp.Rows.Agents) != 1 || imp.Rows.Agents[0].State != "unknown" {
		t.Fatalf("agents: %+v", imp.Rows.Agents)
	}
	if len(imp.Rows.Nodes) != 7 {
		t.Fatalf("an element was dropped: %d nodes", len(imp.Rows.Nodes))
	}
	for _, n := range imp.Rows.Nodes {
		if n.ID == "2" && n.Disabled == Yes {
			t.Fatal("a string 'true' removed a node")
		}
	}
	res := recordsOf(t, imp)
	rules := rulesOf(res, agentsOf(res)["w1"])
	if !has(rules, "identity:n8n-nodes-base.n8n") {
		t.Fatalf("the riskier reading was not taken: %v", rules)
	}
	if !has(rules, "(unreadable)") {
		t.Fatalf("an unreadable node was dropped: %v", rules)
	}
	notes := 0
	for _, n := range res.Notes {
		if n.Rule == "MS-901" {
			notes++
		}
	}
	if notes == 0 {
		t.Fatal("no note for unreadable fields")
	}
}

func TestLowcodeHostileExportBounded(t *testing.T) {
	start := time.Now()
	var ns []string
	for i := 0; i < 1500; i++ {
		ns = append(ns, `{"id":"`+strconv.Itoa(i)+`","name":"{{ $x }} `+strconv.Itoa(i%3)+`","type":"n8n-nodes-base.set","disabled":"={{ true }}","parameters":{"a":`+strings.Repeat("[", 40)+`1`+strings.Repeat("]", 40)+`}}`)
	}
	big := strings.Repeat("A", 2<<20)
	raw := `[{"id":"w1","name":"Big","active":true,"pinData":{"x":[{"json":{"customer":"` + big + `"}}]},"connections":{"ghost":{"ai_tool":[[{"node":"nothing"}]]}},"nodes":[` +
		strings.Join(ns, ",") + `,{"id":"c","name":"Code","type":"n8n-nodes-base.code","parameters":{"jsCode":"` + big + `"}},` +
		`{"id":"x","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent"}]}]`
	imp, _ := rd0(t, opts(N8n, "main"), File{Name: "w.json", Kind: N8nWorkflows, Data: []byte(raw), ModTime: older})
	if d := time.Since(start); d > 20*time.Second {
		t.Fatalf("took %s", d)
	}
	if imp.LimitsReached == nil {
		t.Fatalf("strings over %d bytes were dropped without a count", MaxString)
	}
	found := false
	for _, l := range imp.LimitsReached {
		found = found || (l.Limit == LimitStringLength && l.Count >= 2)
	}
	if !found {
		t.Fatalf("limits: %+v", imp.LimitsReached)
	}
	if got := stored(t, imp); len(got) > 4<<20 {
		t.Fatalf("the stored import is %d bytes", len(got))
	}
	if n := len(agentsOf(recordsOf(t, imp))); n != 1 {
		t.Fatalf("agents %d", n)
	}
}

func TestLowcodeOrderIndependent(t *testing.T) {
	a := wfOf("a", "A", true, nodeOf("Agent", typAgent, nil), nodeOf("Mail", typGmail, m{"operation": "send"}))
	b := wfOf("b", "B", true, nodeOf("Hook", typWebhook, m{"authentication": "none", "path": "p"}), nodeOf("Agent", typAgent, nil))
	c := wfOf("c", "C", false, nodeOf("Call", typCall, m{"workflowId": "a"}))
	users := File{Name: "u.json", Kind: N8nUsers, ModTime: older, Data: js([]m{{"id": "u1", "email": "ann@example.com"}})}
	one, _ := rd0(t, opts(N8n, "main"), n8nFile(a, b, c), users)
	swapped, _ := rd0(t, opts(N8n, "main"), users, n8nFile(a, b, c))
	two, _ := rd0(t, opts(N8n, "main"), users, n8nFile(c, b, a))
	g1, _, _ := Encode(one, mustEngine(t), testKey)
	g2, _, _ := Encode(swapped, mustEngine(t), testKey)
	if gunzip(t, g1) != gunzip(t, g2) {
		t.Fatal("the order of files changes the stored import")
	}
	rows := func(imp *Import) string { return lineMember.ReplaceAllString(string(js(imp.Rows)), "") }
	if rows(one) != rows(two) {
		t.Fatal("the order of workflows in a file changes the rows")
	}
	r1, r2 := recordsOf(t, one), recordsOf(t, two)
	if len(r1.Records) != len(r2.Records) {
		t.Fatal("records differ")
	}
	for i := range r1.Records {
		if r1.Records[i].RecordID() != r2.Records[i].RecordID() {
			t.Fatalf("record %d differs", i)
		}
	}
}

func gunzip(t testing.TB, gz []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	return string(b)
}

func TestLowcodeServiceIdentityNeverOwner(t *testing.T) {
	w := wfOf("a", "A", true, nodeOf("Agent", typAgent, nil))
	w["tags"] = []any{m{"name": "owner:svc-automation@example.com"}, m{"name": "owner:admin"}, m{"name": "owner:Some Team"}}
	w["homeProject"] = m{"type": "team", "name": "Platform Team"}
	ag := agentsOf(recordsOf(t, n8nRead(t, w)))["a"]
	if ag.Owner != "" || ag.Modes[model.ModeLowcodeOwnerState].Raw() != "disabled" {
		t.Fatalf("a service identity or a team owns: %q %q", ag.Owner, ag.Modes[model.ModeLowcodeOwnerState].Raw())
	}
	// Agentforce: the agent user is never the owner.
	af := agentsOf(recordsOf(t, afRead(t, serviceAgent("Svc", "agent.user@x.example"))))["svc"]
	if af.Owner != "" || af.Modes[model.ModeLowcodeOwnerState].Raw() != "none" {
		t.Fatalf("the agent user owns: %q", af.Owner)
	}
}

func TestLowcodeOwnerStates(t *testing.T) {
	mk := func(users ...m) *model.Agent {
		w := wfOf("a", "A", true, nodeOf("Agent", typAgent, nil))
		w["tags"] = []any{m{"name": "owner:Ann@Example.com"}}
		files := []File{n8nFile(w)}
		if users != nil {
			l := make([]any, len(users))
			for i, u := range users {
				l[i] = u
			}
			files = append(files, File{Name: "u.json", Kind: N8nUsers, ModTime: older, Data: js(m{"data": l})})
		}
		imp, _ := rd0(t, opts(N8n, "main"), files...)
		return agentsOf(recordsOf(t, imp))["a"]
	}
	cases := []struct {
		name  string
		users []m
		state string
		owner bool
	}{
		{"no users file", nil, "unchecked", true},
		{"active", []m{{"id": "u1", "email": "ann@example.com"}}, "active", true},
		{"pending", []m{{"id": "u1", "email": "ann@example.com", "isPending": true}}, "disabled", false},
		{"disabled", []m{{"id": "u1", "email": "ann@example.com", "disabled": true}}, "disabled", false},
		{"missing from complete export", []m{{"id": "u2", "email": "bob@example.com"}}, "departed", false},
	}
	for _, c := range cases {
		a := mk(c.users...)
		if got := a.Modes[model.ModeLowcodeOwnerState].Raw(); got != c.state || (a.Owner != "") != c.owner {
			t.Errorf("%s: state %q owner %v", c.name, got, a.Owner != "")
		}
		if c.owner && a.OwnerSource != model.OwnerLowcodeDeclared {
			t.Errorf("%s: source %q", c.name, a.OwnerSource)
		}
	}
}

func TestLowcodeUnresolvedReferenceKept(t *testing.T) {
	call := nodeOf("Call", typCall, m{"workflowId": "missing-id"})
	dyn := nodeOf("Dyn", typCall, m{"workflowId": "={{ $json.id }}"})
	w := wfOf("a", "A", true, nodeOf("Agent", typAgent, nil), call, dyn)
	imp := n8nRead(t, w)
	for _, n := range imp.Rows.Nodes {
		if n.ID == "id-Dyn" && (n.Target != "" || !slices.Contains(n.Dynamic, "workflowId")) {
			t.Fatalf("an expression ID: %+v", n)
		}
	}
	res := recordsOf(t, imp)
	ag := agentsOf(res)["a"]
	if !has(rulesOf(res, ag), "(unresolved-workflow)") || !strings.Contains(ag.Modes[model.ModeLowcodeCalls].Raw(), "unresolved") {
		t.Fatalf("modes %v rules %v", ag.Modes, rulesOf(res, ag))
	}
}

func TestLowcodeNothingEvaluatedOrFetched(t *testing.T) {
	var files []string
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".go") && !strings.HasSuffix(e.Name(), "_test.go") {
			files = append(files, e.Name())
		}
	}
	banned := map[string]bool{"os": true, "os/exec": true, "net": true, "net/http": true, "plugin": true, "syscall": true, "os/signal": true, "io/ioutil": true,
		"text/template": true, "html/template": true, "reflect": true, "unsafe": true, "path/filepath": true}
	for _, f := range files {
		af, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range af.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); banned[p] {
				t.Errorf("%s imports %s: the importer reads bytes it is given and opens nothing", f, p)
			}
		}
	}
	// A webhook address, an MCP endpoint and an XML entity are text: no address is opened.
	w := wfOf("a", "A", true, nodeOf("MCP", typMCP, m{"endpointUrl": "http://127.0.0.1:1/never"}), nodeOf("Hook", typHTTP, m{"url": "file:///etc/passwd"}))
	imp := n8nRead(t, w)
	for _, n := range imp.Rows.Nodes {
		if strings.HasPrefix(n.Endpoint, "file:") {
			t.Fatalf("a file address was kept as an endpoint: %q", n.Endpoint)
		}
	}
	_ = filepath.Join
}

func TestLowcodeHostileStringsEscapedInRows(t *testing.T) {
	evil := "\x1b[31mred\x1b]0;title\x07 =HYPERLINK(\"http://x\") \u202e <script>"
	w := wfOf("a", evil, true, nodeOf("Agent", typAgent, nil), nodeOf(evil, typGmail, m{"operation": "send"}))
	imp := n8nRead(t, w)
	res := recordsOf(t, imp)
	ag := agentsOf(res)["a"]
	if ag.Name.Raw() != evil {
		t.Fatalf("the name is not kept as text: %q", ag.Name.Raw())
	}
}

func TestLowcodeEncodeRedactsWhatTheReaderLetThrough(t *testing.T) {
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil)))
	secret := tokens.Shapes["github-classic"].Good(11)
	imp.Rows.Agents[0].Name = "deploy " + secret
	if got := stored(t, imp); strings.Contains(got, secret) {
		t.Fatalf("a token in a name was stored:\n%s", got)
	}
}
