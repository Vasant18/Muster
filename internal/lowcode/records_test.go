package lowcode

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

func recordsOf(t testing.TB, imp *Import) Result {
	t.Helper()
	return Records(imp, cat(t))
}

func agentsOf(res Result) map[string]*model.Agent {
	out := map[string]*model.Agent{}
	for _, r := range res.Records {
		if a, ok := r.(*model.Agent); ok {
			out[a.Modes[model.ModeLowcodeID].Raw()] = a
		}
	}
	return out
}

func rulesOf(res Result, agent *model.Agent) []string {
	var ctx model.ID
	if len(agent.Contexts) > 0 {
		ctx = agent.Contexts[0]
	}
	var out []string
	for _, r := range res.Records {
		if p, ok := r.(*model.Permission); ok && p.Context == ctx {
			out = append(out, p.Rule.Raw())
		}
	}
	slices.Sort(out)
	return out
}

func has(rules []string, sub string) bool {
	return slices.ContainsFunc(rules, func(r string) bool { return strings.Contains(r, sub) })
}

func TestN8nCalledWorkflowFollowed(t *testing.T) {
	call := func(id string) m { return nodeOf("Call "+id, typCall, m{"workflowId": m{"value": id}}) }
	caller := wfOf("top", "Top", true, nodeOf("Agent", typAgent, nil), call("sub"), call("ghost"))
	caller["connections"] = tool("Call sub", "Agent")
	sub := wfOf("sub", "Sub", true, nodeOf("Mail", typGmail, m{"operation": "send"}), call("top"))
	res := recordsOf(t, n8nRead(t, caller, sub))
	ags := agentsOf(res)
	if ags["sub"] != nil {
		t.Fatal("a workflow only called by an agent is an agent")
	}
	top := ags["top"]
	if top == nil {
		t.Fatal("no agent record for the caller")
	}
	rules := rulesOf(res, top)
	if !has(rules, "n8n-nodes-base.gmail:send") {
		t.Fatalf("the called workflow's nodes do not count for the caller: %v", rules)
	}
	if !has(rules, "(unresolved-workflow)") {
		t.Fatalf("an unknown ID gives no unknown tools: %v", rules)
	}
	if got := top.Modes[model.ModeLowcodeCalls].Raw(); !strings.Contains(got, "sub") {
		t.Fatalf("calls: %q", got)
	}
}

func TestN8nCalledWorkflowDepthLimit(t *testing.T) {
	var wfs []m
	for i := 0; i < 12; i++ {
		id := "w" + strconv.Itoa(i)
		nodes := []m{nodeOf("Call", typCall, m{"workflowId": "w" + strconv.Itoa(i+1)})}
		if i == 0 {
			nodes = append(nodes, nodeOf("Agent", typAgent, nil))
		}
		if i == 12-1 {
			nodes = []m{nodeOf("Mail", typGmail, m{"operation": "send"})}
		}
		wfs = append(wfs, wfOf(id, id, true, nodes...))
	}
	imp := n8nRead(t, wfs...)
	found := false
	for _, l := range imp.LimitsReached {
		if l.Limit == LimitCallDepth && l.Count > 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("no call-depth count: %+v", imp.LimitsReached)
	}
	res := recordsOf(t, imp)
	top := agentsOf(res)["w0"]
	rules := rulesOf(res, top)
	if has(rules, "gmail") {
		t.Fatalf("a call beyond %d levels was followed: %v", MaxCallDepth, rules)
	}
	if !has(rules, "(unresolved-workflow)") {
		t.Fatalf("a call beyond the limit is not unknown-tools: %v", rules)
	}
	short := wfs[:MaxCallDepth+1]
	short[MaxCallDepth] = wfOf("w"+strconv.Itoa(MaxCallDepth), "end", true, nodeOf("Mail", typGmail, m{"operation": "send"}))
	res = recordsOf(t, n8nRead(t, short...))
	if r := rulesOf(res, agentsOf(res)["w0"]); !has(r, "gmail") || has(r, "(unresolved-workflow)") {
		t.Fatalf("a call at exactly %d levels was cut: %v", MaxCallDepth, r)
	}
}

func TestN8nCalledWorkflowLoopEnds(t *testing.T) {
	a := wfOf("a", "A", true, nodeOf("Agent", typAgent, nil), nodeOf("Call", typCall, m{"workflowId": "b"}))
	b := wfOf("b", "B", true, nodeOf("Call", typCall, m{"workflowId": "a"}), nodeOf("Mail", typGmail, m{"operation": "send"}))
	res := recordsOf(t, n8nRead(t, a, b))
	rules := rulesOf(res, agentsOf(res)["a"])
	if !has(rules, "gmail") || has(rules, "(unresolved-workflow)") {
		t.Fatalf("loop: %v", rules)
	}
}

func TestN8nDisabledNodeGivesNoPermission(t *testing.T) {
	n := nodeOf("Api", typN8n, m{"resource": "user"})
	n["credentials"] = m{"n8nApi": m{"id": "1", "name": "n8n"}}
	live := recordsOf(t, n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), n)))
	if !has(rulesOf(live, agentsOf(live)["w1"]), "identity:n8n-nodes-base.n8n") {
		t.Fatalf("an n8n API node with a credential gives no identity permission: %v", rulesOf(live, agentsOf(live)["w1"]))
	}
	dead := nodeOf("Api", typN8n, m{"resource": "user"})
	dead["credentials"] = n["credentials"]
	dead["disabled"] = true
	res := recordsOf(t, n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), dead)))
	if r := rulesOf(res, agentsOf(res)["w1"]); has(r, "n8n-nodes-base.n8n") {
		t.Fatalf("a disabled node counts: %v", r)
	}
}

func TestLowcodeAgentSelection(t *testing.T) {
	plain := wfOf("plain", "Move rows", true, nodeOf("Hook", typWebhook, m{"authentication": "headerAuth", "path": "a"}), nodeOf("Mail", typGmail, m{"operation": "send"}))
	ai := wfOf("ai", "Has agent", true, nodeOf("Agent", typAgent, nil))
	mcp := wfOf("mcp", "MCP", true, nodeOf("C", typMCP, m{"endpointUrl": "https://mcp.example.com/sse"}))
	trigger := wfOf("srv", "Server", true, nodeOf("T", typMCPTrig, m{"authentication": "none", "path": "x"}))
	host := wfOf("host", "Model call", true, nodeOf("Ask", typHTTP, m{"url": "https://api.openai.com/v1/chat/completions"}))
	tooled := wfOf("tooled", "Tool", true, nodeOf("Run", typCode, m{"jsCode": "1"}), nodeOf("Agent2", "community.agent", nil))
	tooled["connections"] = tool("Run", "Agent2")
	custom := wfOf("custom", "Community", true, nodeOf("A", "community.agent", nil), nodeOf("M", "community.lmChatThing", nil))
	called := wfOf("called", "Called", true, nodeOf("Mail", typGmail, m{"operation": "send"}))
	caller := wfOf("caller", "Caller", true, nodeOf("Agent", typAgent, nil), nodeOf("Call", typCall, m{"workflowId": "called"}))
	disabledAgent := wfOf("offagent", "Off", true, func() m { n := nodeOf("Agent", typAgent, nil); n["disabled"] = true; return n }())
	res := recordsOf(t, n8nRead(t, plain, ai, mcp, trigger, host, tooled, custom, called, caller, disabledAgent))
	ags := agentsOf(res)
	for _, want := range []string{"ai", "mcp", "srv", "host", "tooled", "caller"} {
		if ags[want] == nil {
			t.Errorf("%s is not an agent", want)
		}
	}
	for _, not := range []string{"plain", "custom", "called", "offagent"} {
		if ags[not] != nil {
			t.Errorf("%s is an agent", not)
		}
	}
	if c := ags["host"].Confidence; c != model.Inferred {
		t.Errorf("a model host is %s, want inferred", c)
	}
	if !strings.Contains(strings.Join(res.Info, "\n"), "automation, not agents") {
		t.Errorf("no count of workflows that are not agents: %v", res.Info)
	}
}

func TestLowcodeIDsStable(t *testing.T) {
	w := wfOf("abc123", "First name", true, nodeOf("Agent", typAgent, nil))
	a := agentsOf(recordsOf(t, n8nRead(t, w)))["abc123"]
	w["name"] = "Renamed"
	b := agentsOf(recordsOf(t, n8nRead(t, w)))["abc123"]
	if a.ID != b.ID {
		t.Fatalf("a rename changed the ID: %s %s", a.ID, b.ID)
	}
	want := model.AgentID("acme", "", "n8n", "", "main:abc123")
	if a.ID != want {
		t.Fatalf("id %s, want %s", a.ID, want)
	}
	otherImp, _ := rd0(t, opts(N8n, "other"), n8nFile(w))
	if o := agentsOf(recordsOf(t, otherImp))["abc123"]; o.ID == a.ID {
		t.Fatal("two accounts share an agent ID")
	}
}

func TestLowcodeExposureReadings(t *testing.T) {
	uuid := "0f8fad5b-d9cb-469f-a165-70867728950e"
	hook := func(params m) m {
		return wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Hook", typWebhook, params))
	}
	cases := []struct {
		name     string
		wf       m
		exposure string
		trigger  string
		starts   string
	}{
		{"no authentication, named path", hook(m{"authentication": "none", "path": "orders"}), "anonymous", "webhook:none", "unattended"},
		{"no authentication, generated path", hook(m{"authentication": "none", "path": uuid}), "url-secret", "webhook:none", "unattended"},
		{"header authentication", hook(m{"authentication": "headerAuth", "path": "orders"}), "authenticated", "webhook:header", "unattended"},
		{"expression authentication", hook(m{"authentication": "={{ $env.MODE }}", "path": "orders"}), "anonymous", "webhook:none", "unattended"},
		{"allowlist", hook(m{"authentication": "none", "path": "orders", "options": m{"ipWhitelist": "203.0.113.0/24"}}), "internal", "webhook:none", "unattended"},
		{"allowlist for every address", hook(m{"authentication": "none", "path": "orders", "options": m{"ipWhitelist": "0.0.0.0/0"}}), "anonymous", "webhook:none", "unattended"},
		{"schedule only", wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Tick", "n8n-nodes-base.scheduleTrigger", nil)), "internal", "schedule:not-applicable", "unattended"},
		{"manual only", wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Go", "n8n-nodes-base.manualTrigger", nil)), "internal", "manual:not-applicable", "person"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := agentsOf(recordsOf(t, n8nRead(t, c.wf)))["w1"]
			if a == nil {
				t.Fatal("no agent")
			}
			if got := a.Modes[model.ModeLowcodeExposure].Raw(); got != c.exposure {
				t.Errorf("exposure %q, want %q", got, c.exposure)
			}
			if got := a.Modes[model.ModeLowcodeTrigger].Raw(); got != c.trigger {
				t.Errorf("trigger %q, want %q", got, c.trigger)
			}
			if got := a.Modes[model.ModeLowcodeStarts].Raw(); got != c.starts {
				t.Errorf("starts %q, want %q", got, c.starts)
			}
		})
	}
}

func TestLowcodeLoosestTriggerDecidesExposure(t *testing.T) {
	w := wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil),
		nodeOf("Safe", typWebhook, m{"authentication": "headerAuth", "path": "a"}),
		nodeOf("Open", "n8n-nodes-base.formTrigger", m{"authentication": "none"}))
	a := agentsOf(recordsOf(t, n8nRead(t, w)))["w1"]
	if got := a.Modes[model.ModeLowcodeExposure].Raw(); got == "authenticated" || got == "internal" {
		t.Fatalf("a second, open trigger did not decide the exposure: %q", got)
	}
}

func TestLowcodeLiteralsPerAgentLimitReportedWithCount(t *testing.T) {
	params := m{}
	for i := 0; i < MaxLiterals+50; i++ {
		params["k"+strconv.Itoa(i)] = tokens.Shapes["github-classic"].Good(i + 100)
	}
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Call", typHTTP, params)))
	if len(imp.Rows.Literals) != MaxLiterals {
		t.Fatalf("%d literals kept, want %d", len(imp.Rows.Literals), MaxLiterals)
	}
	found := false
	for _, l := range imp.LimitsReached {
		if l.Limit == LimitLiteralsPerAgt && l.Count == 50 {
			found = true
		}
	}
	if !found {
		t.Fatalf("limits reached: %+v", imp.LimitsReached)
	}
}

func TestAgentforceStableIDIgnoresCase(t *testing.T) {
	a := agentsOf(recordsOf(t, afRead(t, serviceAgent("SupportBot", "u@x.example"))))
	b := agentsOf(recordsOf(t, afRead(t, serviceAgent("supportbot", "u@x.example"))))
	if len(a) != 1 || len(b) != 1 {
		t.Fatalf("agents %d %d", len(a), len(b))
	}
	for id, x := range a {
		if id != strings.ToLower(id) {
			t.Errorf("stable ID %q is not lower case", id)
		}
		if y := b[id]; y == nil || y.ID != x.ID {
			t.Errorf("the same agent under another case has another ID")
		}
	}
}

func TestLowcodeUnknownAuthenticationIsExposed(t *testing.T) {
	imp := n8nRead(t, wfOf("w1", "W", true, nodeOf("Agent", typAgent, nil), nodeOf("Hook", typWebhook, m{"authentication": "headerAuth", "path": "orders"})))
	imp.Rows.Triggers[0].Authentication = "unknown"
	a := agentsOf(recordsOf(t, imp))["w1"]
	if got := a.Modes[model.ModeLowcodeExposure].Raw(); got != "anonymous" {
		t.Fatalf("a trigger whose authentication is unknown is not authenticated: %q", got)
	}
}
