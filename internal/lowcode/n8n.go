package lowcode

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// n8n node types the reader knows how to read. The catalogue decides what a
// type can do; these decide which parameters are read.
const (
	n8nWebhook    = "n8n-nodes-base.webhook"
	n8nChat       = "@n8n/n8n-nodes-langchain.chatTrigger"
	n8nForm       = "n8n-nodes-base.formTrigger"
	n8nMCPTrigger = "@n8n/n8n-nodes-langchain.mcpTrigger"
	n8nHTTP       = "n8n-nodes-base.httpRequest"
	n8nAgent      = "@n8n/n8n-nodes-langchain.agent"
	n8nAgentTool  = "@n8n/n8n-nodes-langchain.agentTool"
)

var (
	n8nMCPClients = []string{"@n8n/n8n-nodes-langchain.mcpClientTool", "@n8n/n8n-nodes-langchain.mcpClient"}
	n8nCalled     = []string{"@n8n/n8n-nodes-langchain.toolWorkflow", "n8n-nodes-base.executeWorkflow"}
	n8nCode       = []string{"@n8n/n8n-nodes-langchain.toolCode", "n8n-nodes-base.code", "n8n-nodes-base.function", "n8n-nodes-base.functionItem", "n8n-nodes-base.executeCommand"}
	n8nScheduled  = map[string]string{"n8n-nodes-base.cron": "schedule", "n8n-nodes-base.scheduleTrigger": "schedule", "n8n-nodes-base.start": "manual",
		"n8n-nodes-base.manualTrigger": "manual", "n8n-nodes-base.executeWorkflowTrigger": "sub-workflow"}
)

// n8nRead is the set of workflow members and node members the reader reads;
// everything else present is listed by name in the manifest.
var (
	n8nWorkflowRead = []string{"id", "name", "active", "createdAt", "updatedAt", "tags", "settings", "shared", "homeProject", "connections", "nodes"}
	n8nNodeRead     = []string{"id", "name", "type", "disabled", "credentials", "parameters"}
)

var uuidShape = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// n8nItems finds the workflows in a document and says whether the document
// holds a credentials export, which is refused.
func n8nItems(f File, root *parse.Node) ([]*parse.Node, error) {
	var items []*parse.Node
	switch root.Kind {
	case parse.List:
		for _, it := range root.Items {
			if inner := apiWrapped(it); inner != nil {
				items = append(items, inner...)
			} else {
				items = append(items, it)
			}
		}
	case parse.Map:
		if inner := apiWrapped(root); inner != nil {
			items = inner
		} else {
			items = []*parse.Node{root}
		}
	default:
		return nil, refuse(f, root.Line, catMalformed, "the JSON is neither a list nor an object")
	}
	for _, it := range items {
		if it.Kind != parse.Map {
			return nil, refuse(f, it.Line, catMalformed, "the element near line %d is not an object", it.Line)
		}
		if !it.Has("nodes") && it.Has("data") && it.Has("type") {
			return nil, refuse(f, it.Line, catCredentials, "this looks like an n8n credentials export (items with type and data and no nodes); delete it, and run no export command with --decrypted. Muster does not need credentials: a workflow names each one it uses")
		}
	}
	return items, nil
}

// apiWrapped returns the workflows inside an API answer {"data": [...]} or
// {"data": {...}} when the object holds nothing else of its own.
func apiWrapped(n *parse.Node) []*parse.Node {
	if n.Kind != parse.Map || n.Has("nodes") {
		return nil
	}
	var out []*parse.Node
	for _, e := range n.Entries {
		switch k := strings.ToLower(e.Key); {
		case k == "data" && e.Value.Kind == parse.List && out == nil:
			out = e.Value.Items
		case k == "data" && e.Value.Kind == parse.Map && out == nil:
			out = []*parse.Node{e.Value}
		case k == "nextcursor", k == "count":
		default:
			return nil
		}
	}
	return out
}

func n8nNext(root *parse.Node) bool {
	if root == nil || root.Kind != parse.Map {
		return false
	}
	for _, c := range root.All("nextCursor") {
		if c.Kind == parse.String && strings.TrimSpace(c.Value) != "" {
			return true
		}
	}
	return false
}

// smallest returns the least text among values, so that a repeated member
// reads the same whatever its order. ok is false when none was text.
func smallest(vals []*parse.Node) (string, bool, bool) {
	best, got, wrong := "", false, false
	for _, v := range vals {
		switch v.Kind {
		case parse.String, parse.Number, parse.Bool:
			if !got || v.Value < best {
				best, got = v.Value, true
			}
		case parse.Null:
		default:
			wrong = true
		}
	}
	return best, got, wrong
}

// readText reads a member that holds text. An expression is never evaluated:
// the value is empty and dyn is set. A value of another kind is wrong.
func readText(vals []*parse.Node) (val string, dyn, wrong bool) {
	var lits []*parse.Node
	for _, v := range vals {
		if v.Kind == parse.String && isExpr(v.Value) {
			dyn = true
			continue
		}
		lits = append(lits, v)
	}
	val, _, wrong = smallest(lits)
	if dyn {
		val = ""
	}
	return strings.TrimSpace(val), dyn, wrong
}

// at follows keys through every repeat of a member.
func at(roots []*parse.Node, path ...string) []*parse.Node {
	cur := roots
	for _, k := range path {
		var next []*parse.Node
		for _, c := range cur {
			next = append(next, c.All(k)...)
		}
		cur = next
	}
	return cur
}

func (r *rd) n8nWorkflows(i int, f File, docs []doc) error {
	seen := map[string]int{}
	total := 0
	for _, d := range docs {
		items, err := n8nItems(f, d.root)
		if err != nil {
			return err
		}
		for _, wf := range items {
			total++
			if total > MaxWorkflows {
				return refuse(f, d.at(wf), catTooLarge, "more than %d workflows; the limit is %d", MaxWorkflows, MaxWorkflows)
			}
			if err := r.n8nWorkflow(i, f, d, wf, seen); err != nil {
				return err
			}
			r.files[i].rows++
		}
	}
	if total == 0 {
		return refuse(f, 0, catMissing, "no workflow found")
	}
	if !r.sawNodes[i] {
		return refuse(f, 0, catMissing, "no workflow has a nodes member; found: %s", r.foundNames(i))
	}
	return nil
}

func (r *rd) n8nWorkflow(i int, f File, d doc, wf *parse.Node, seen map[string]int) error {
	line := d.at(wf)
	var un unreadable
	for _, e := range wf.Entries {
		if !slices.Contains(n8nWorkflowRead, e.Key) {
			r.unknown(i, e.Key)
		}
	}
	nodeMaps := wf.All("nodes")
	if wf.Has("nodes") {
		r.sawNodes[i] = true
	}
	name, _, wrong := readText(wf.All("name"))
	if wrong {
		un.add("name")
	}
	id, _, wrongID := readText(wf.All("id"))
	if wrongID {
		un.add("id")
	}
	if id == "" {
		un.add("id")
		id = "unid:" + n8nFallbackID(wf)
	}
	state := n8nState(wf.All("active"), &un)
	var created, updated string
	created, _, _ = readText(wf.All("createdAt"))
	updated, _, _ = readText(wf.All("updatedAt"))
	callPol, _, _ := readText(at(wf.All("settings"), "callerPolicy"))

	idx, dup := seen[id]
	if !dup {
		r.imp.Rows.Agents = append(r.imp.Rows.Agents, Agent{Where: Where{File: i, Line: line, Unreadable: un}, ID: id, Kind: KindN8nWorkflow, Name: name, State: state,
			CallPol: callPol, Created: created, Updated: updated})
		idx = len(r.imp.Rows.Agents) - 1
		seen[id] = idx
	}
	ag := &r.imp.Rows.Agents[idx]
	if dup {
		ag.State = mergeState(ag.State, state)
		if name != "" && (ag.Name == "" || name < ag.Name) {
			ag.Name = name
		}
		for _, u := range un {
			(*unreadable)(&ag.Unreadable).add(u)
		}
		r.notef("two workflows share one ID (the first on line %d): their nodes are joined", line)
	}
	r.n8nOwners(i, line, id, wf, ag)

	tools, connUn := aiToolSources(wf)
	if connUn {
		(*unreadable)(&ag.Unreadable).add("connections")
	}
	sc := &scanner{eng: r.eng, key: r.opt.Key, rd: r, file: i}
	count := 0
	for _, nm := range nodeMaps {
		if nm.Kind != parse.List {
			(*unreadable)(&ag.Unreadable).add("nodes")
			r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, Node{Where: Where{File: i, Line: d.at(nm), Unreadable: []string{"nodes"}}, Agent: id, ID: "nodes", Type: "(unreadable)", Role: "other", Disabled: No, AsTool: Unknown})
			continue
		}
		for _, n := range nm.Items {
			count++
			if count > MaxNodesPerFlow {
				return refuse(f, line, catTooLarge, "a workflow has more than %d nodes; the limit is %d", MaxNodesPerFlow, MaxNodesPerFlow)
			}
			if err := r.n8nNode(i, f, d, id, count, n, tools, sc); err != nil {
				return err
			}
		}
	}
	if len(r.imp.Rows.Nodes) > MaxNodeRows {
		return refuse(f, line, catTooLarge, "more than %d nodes in the set; the limit is %d", MaxNodeRows, MaxNodeRows)
	}
	for _, e := range wf.Entries {
		if e.Key != "nodes" {
			sc.walk(e.Value, id, "", []string{e.Key}, d.base)
		}
	}
	return nil
}

func n8nFallbackID(wf *parse.Node) string {
	h := sha256.New()
	name, _, _ := readText(wf.All("name"))
	h.Write([]byte(name))
	for _, nl := range wf.All("nodes") {
		for _, n := range nl.Items {
			for _, k := range []string{"id", "name", "type"} {
				v, _, _ := readText(n.All(k))
				h.Write([]byte{0})
				h.Write([]byte(v))
			}
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// n8nState reads active: a workflow that no value says is active is disabled,
// one with a value of another kind is unknown, and unknown counts as enabled.
func n8nState(vals []*parse.Node, un *unreadable) string {
	if len(vals) == 0 {
		return "unknown"
	}
	state := "disabled"
	for _, v := range vals {
		switch {
		case v.Kind == parse.Bool && v.Value == "true":
			return "enabled"
		case v.Kind == parse.Bool:
		default:
			un.add("active")
			state = "unknown"
		}
	}
	return state
}

func mergeState(a, b string) string {
	switch {
	case a == "enabled" || b == "enabled":
		return "enabled"
	case a == "unknown" || b == "unknown":
		return "unknown"
	}
	return "disabled"
}

// aiToolSources lists the names of nodes that have an output on an ai_tool
// connection: the AI Agent decides when to run them. A connections member of
// another kind marks nothing and is reported.
func aiToolSources(wf *parse.Node) (map[string]bool, bool) {
	out := map[string]bool{}
	bad := false
	for _, c := range wf.All("connections") {
		if c.Kind != parse.Map {
			bad = true
			continue
		}
		for _, e := range c.Entries {
			if e.Value.Kind != parse.Map {
				bad = true
				continue
			}
			for _, t := range e.Value.Entries {
				if t.Key == "ai_tool" && t.Value.Kind != parse.Null {
					out[e.Key] = true
				}
			}
		}
	}
	return out, bad
}

func (r *rd) n8nOwners(i, line int, id string, wf *parse.Node, ag *Agent) {
	for _, tl := range wf.All("tags") {
		if tl.Kind != parse.List {
			continue
		}
		for _, t := range tl.Items {
			tag := ""
			switch t.Kind {
			case parse.String:
				tag = t.Value
			case parse.Map:
				tag, _, _ = readText(t.All("name"))
			}
			for _, p := range []string{"owner:", "muster-owner:"} {
				if who, ok := cutPrefixFold(tag, p); ok && strings.TrimSpace(who) != "" {
					r.owner(i, line, id, strings.TrimSpace(who), "owner")
				}
			}
		}
	}
	projects := at(wf.All("homeProject"))
	for _, sh := range at(wf.All("shared")) {
		if sh.Kind != parse.List {
			continue
		}
		for _, it := range sh.Items {
			if role, _, _ := readText(it.All("role")); role == "workflow:owner" {
				projects = append(projects, it.All("project")...)
			}
		}
	}
	for _, p := range projects {
		if p.Kind != parse.Map {
			continue
		}
		kind, _, _ := readText(p.All("type"))
		who, _, _ := readText(p.All("name"))
		switch {
		case kind == "personal" && who != "":
			if _, addr, ok := strings.Cut(who, "<"); ok {
				if a, _, ok := strings.Cut(addr, ">"); ok {
					who = a
				}
			}
			r.owner(i, line, id, strings.TrimSpace(who), "project")
		case kind != "personal" && who != "" && ag.Container == "":
			ag.Container = who
		}
	}
}

func cutPrefixFold(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):], true
	}
	return "", false
}

func (r *rd) n8nNode(i int, f File, d doc, wfID string, idx int, nn *parse.Node, tools map[string]bool, sc *scanner) error {
	line := d.at(nn)
	var un unreadable
	if nn.Kind != parse.Map {
		r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, Node{Where: Where{File: i, Line: line, Unreadable: []string{"node"}}, Agent: wfID, ID: "#" + strconv.Itoa(idx),
			Type: "(unreadable)", Role: "other", Disabled: No, AsTool: Unknown})
		return nil
	}
	for _, e := range nn.Entries {
		if !slices.Contains(n8nNodeRead, e.Key) {
			r.unknown(i, "node."+e.Key)
		}
	}
	name, _, w1 := readText(nn.All("name"))
	typ, tdyn, w2 := readText(nn.All("type"))
	nid, _, w3 := readText(nn.All("id"))
	if w1 || w2 || w3 || typ == "" || tdyn {
		un.add("type")
	}
	if typ == "" {
		typ = "(unreadable)"
	}
	if nid == "" {
		nid = cmpFirst(name, "#"+strconv.Itoa(idx))
	}
	dis := disabledOf(nn.All("disabled"), &un)
	base := strings.TrimSuffix(typ, "Tool")
	node := Node{Where: Where{File: i, Line: line}, Agent: wfID, ID: nid, Name: name, Type: typ, Role: n8nRole(typ), Disabled: dis, AsTool: No}
	switch {
	case tools[name]:
		node.AsTool = Yes
	case strings.HasSuffix(typ, "Tool") && typ != base:
		node.AsTool = Unknown
	}
	params := nn.All("parameters")
	for _, p := range params {
		if p.Kind != parse.Map {
			un.add("parameters")
		}
	}
	var dyn []string
	mark := func(name string, isDyn bool) {
		if isDyn && !slices.Contains(dyn, name) {
			dyn = append(dyn, name)
		}
	}
	switch {
	case typ == n8nWebhook, typ == n8nChat, typ == n8nForm, typ == n8nMCPTrigger:
		r.n8nTrigger(i, line, wfID, nid, typ, dis, params, nn, &un, mark)
	case n8nScheduled[typ] != "":
		r.imp.Rows.Triggers = append(r.imp.Rows.Triggers, Trigger{Where: Where{File: i, Line: line}, Agent: wfID, Node: nid, Kind: n8nScheduled[typ],
			Authentication: "not-applicable", Enabled: enabled(dis)})
	case strings.HasSuffix(typ, "Trigger"):
		r.imp.Rows.Triggers = append(r.imp.Rows.Triggers, Trigger{Where: Where{File: i, Line: line}, Agent: wfID, Node: nid, Kind: "app-event",
			Authentication: "not-applicable", Enabled: enabled(dis)})
	}
	switch {
	case slices.Contains(n8nMCPClients, base) || slices.Contains(n8nMCPClients, typ):
		url1, d1, _ := readText(at(params, "endpointUrl"))
		url2, d2, _ := readText(at(params, "sseEndpoint"))
		mark("endpointUrl", d1)
		mark("sseEndpoint", d2)
		raw := url1
		if raw == "" || (url2 != "" && url2 < raw) {
			raw = cmpFirst(url2, raw)
		}
		node.Endpoint, _ = safeEndpoint(raw)
		auth, ad, aw := readText(at(params, "authentication"))
		mark("authentication", ad)
		node.EndpointAuth = authKind(auth, ad || aw, len(at(params, "authentication")) > 0, "none")
		node.Resource, _, _ = readText(at(params, "serverTransport"))
		node.Operation, _, _ = readText(at(params, "include"))
	case base == n8nHTTP || typ == n8nHTTP:
		raw, d1, _ := readText(at(params, "url"))
		mark("url", d1)
		node.Endpoint, _ = safeEndpoint(raw)
		auth, ad, aw := readText(at(params, "authentication"))
		mark("authentication", ad)
		node.EndpointAuth = httpAuth(auth, ad || aw, params, nn)
		node.Operation, _, _ = readText(at(params, "method"))
	case slices.Contains(n8nCalled, base) || slices.Contains(n8nCalled, typ):
		node.Target = calledWorkflow(params, mark)
	default:
		res, d1, _ := readText(at(params, "resource"))
		op, d2, _ := readText(at(params, "operation"))
		mark("resource", d1)
		mark("operation", d2)
		node.Resource, node.Operation = res, op
	}
	slices.Sort(dyn)
	node.Dynamic = dyn
	node.Unreadable = un
	r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, node)
	r.n8nCredentials(i, line, wfID, nid, nn, &node)
	if len(r.imp.Rows.CredentialRefs) > MaxCredRows {
		return refuse(f, line, catTooLarge, "more than %d credential references; the limit is %d", MaxCredRows, MaxCredRows)
	}
	sc.walk(nn, wfID, nid, nil, d.base)
	return nil
}

// disabledOf reads disabled: yes only when every repeat is the boolean true.
// A value of another kind, such as an expression, leaves the node counted.
func disabledOf(vals []*parse.Node, un *unreadable) Tristate {
	if len(vals) == 0 {
		return No
	}
	all, wrong := true, false
	for _, v := range vals {
		switch {
		case v.Kind == parse.Bool && v.Value == "true":
		case v.Kind == parse.Bool:
			all = false
		default:
			all, wrong = false, true
		}
	}
	switch {
	case all:
		return Yes
	case wrong:
		un.add("disabled")
		return Unknown
	}
	return No
}

func cmpFirst(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func enabled(dis Tristate) Tristate {
	switch dis {
	case Yes:
		return No
	case No:
		return Yes
	}
	return Unknown
}

// n8nRole is the structural role of a node type, from the types the reader knows.
func n8nRole(typ string) string {
	base := strings.TrimSuffix(typ, "Tool")
	switch {
	case typ == n8nWebhook, typ == n8nChat, typ == n8nForm, typ == n8nMCPTrigger, n8nScheduled[typ] != "", strings.HasSuffix(typ, "Trigger"):
		return "trigger"
	case typ == n8nAgent, typ == n8nAgentTool:
		return "agent"
	case slices.Contains(n8nMCPClients, base), slices.Contains(n8nMCPClients, typ):
		return "mcp-client"
	case slices.Contains(n8nCalled, base), slices.Contains(n8nCalled, typ):
		return "sub-workflow"
	case slices.Contains(n8nCode, base), slices.Contains(n8nCode, typ):
		return "code"
	case strings.HasPrefix(typ, "@n8n/n8n-nodes-langchain.lmChat"):
		return "model"
	case strings.HasPrefix(typ, "@n8n/n8n-nodes-langchain.memory"):
		return "memory"
	}
	return "other"
}

func calledWorkflow(params []*parse.Node, mark func(string, bool)) string {
	vals := at(params, "workflowId")
	var flat []*parse.Node
	for _, v := range vals {
		if v.Kind == parse.Map {
			flat = append(flat, v.All("value")...)
		} else {
			flat = append(flat, v)
		}
	}
	id, dyn, _ := readText(flat)
	mark("workflowId", dyn)
	return id
}

// authKind turns an authentication setting into none, credential or unknown.
func authKind(v string, unreadable, present bool, absent string) string {
	switch {
	case unreadable:
		return "unknown"
	case !present:
		return absent
	case v == "" || strings.EqualFold(v, "none"):
		return "none"
	}
	return "credential"
}

var headerSecrets = []string{"authorization", "proxy-authorization", "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token", "cookie"}

// httpAuth says how an HTTP request node authenticates: with a credential the
// platform holds, with a header that holds a literal, or not at all.
func httpAuth(v string, unreadable bool, params []*parse.Node, nn *parse.Node) string {
	present := len(at(params, "authentication")) > 0
	if k := authKind(v, unreadable, present, "none"); k != "none" {
		return k
	}
	for _, c := range nn.All("credentials") {
		if c.Kind == parse.Map && len(c.Entries) > 0 {
			return "credential"
		}
	}
	for _, hp := range at(params, "headerParameters", "parameters") {
		if hp.Kind != parse.List {
			continue
		}
		for _, h := range hp.Items {
			hn, hdyn, _ := readText(h.All("name"))
			hv, vdyn, _ := readText(h.All("value"))
			if hdyn || vdyn {
				continue
			}
			if hv != "" && slices.Contains(headerSecrets, strings.ToLower(hn)) {
				return "header-literal"
			}
		}
	}
	return "none"
}

// n8nTrigger reads the parameters of a node that starts a workflow from a request.
func (r *rd) n8nTrigger(i, line int, wfID, nid, typ string, dis Tristate, params []*parse.Node, nn *parse.Node, un *unreadable, mark func(string, bool)) {
	t := Trigger{Where: Where{File: i, Line: line}, Agent: wfID, Node: nid, Enabled: enabled(dis), IPAllowlist: No, PathShape: "unknown"}
	var authVals []*parse.Node
	switch typ {
	case n8nWebhook:
		t.Kind = "webhook"
	case n8nChat:
		t.Kind = "chat"
	case n8nForm:
		t.Kind = "form"
	default:
		t.Kind = "mcp-server"
	}
	authVals = at(params, "authentication")
	_, adyn, aw := readText(authVals)
	mark("authentication", adyn)
	if aw {
		un.add("authentication")
	}
	t.Authentication = n8nAuth(authVals)
	if typ == n8nChat {
		for _, p := range at(params, "public") {
			if p.Kind == parse.Bool && p.Value == "false" && len(at(params, "public")) == 1 {
				t.Authentication = "not-applicable"
			} else if p.Kind != parse.Bool {
				un.add("public")
			}
		}
	}
	if typ == n8nWebhook {
		t.IPAllowlist = ipAllowlist(at(params, "options", "ipWhitelist"), un)
		t.Methods = methodsOf(at(params, "httpMethod"))
	}
	if typ == n8nWebhook || typ == n8nMCPTrigger || typ == n8nChat || typ == n8nForm {
		t.PathShape = pathShape(at(params, "path"), nn)
		if t.PathShape == "dynamic" {
			mark("path", true)
		}
	}
	r.imp.Rows.Triggers = append(r.imp.Rows.Triggers, t)
}

// n8nAuth maps the readings of an authentication parameter to one of ours. An
// expression, a missing value and a value that is not listed are none, and
// the weakest of several repeated readings wins.
func n8nAuth(vals []*parse.Node) string {
	rank := map[string]int{"none": 0, "basic": 1, "header": 2, "bearer": 3, "jwt": 4, "user": 5}
	if len(vals) == 0 {
		return "none"
	}
	best := ""
	for _, v := range vals {
		got := "none"
		if v.Kind == parse.String && !isExpr(v.Value) {
			n := norm(v.Value)
			switch {
			case n == "basicauth":
				got = "basic"
			case n == "headerauth":
				got = "header"
			case n == "bearerauth":
				got = "bearer"
			case n == "jwtauth":
				got = "jwt"
			case strings.HasPrefix(n, "n8nuserauth"), n == "n8noauth2":
				got = "user"
			}
		}
		if best == "" || rank[got] < rank[best] {
			best = got
		}
	}
	return best
}

var allAddresses = []string{"*", "0.0.0.0/0", "::/0", "0.0.0.0", "::", "0::0", "0.0.0.0/0,::/0"}

// ipAllowlist is yes only for an allowlist that is not empty and does not
// admit every address. An expression or another kind reads as no.
func ipAllowlist(vals []*parse.Node, un *unreadable) Tristate {
	if len(vals) == 0 {
		return No
	}
	for _, v := range vals {
		if v.Kind != parse.String {
			if v.Kind != parse.Null {
				un.add("ipWhitelist")
			}
			return No
		}
		if isExpr(v.Value) {
			un.add("ipWhitelist")
			return No
		}
		toks := strings.FieldsFunc(v.Value, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
		if len(toks) == 0 {
			return No
		}
		for _, t := range toks {
			if slices.Contains(allAddresses, t) || strings.HasSuffix(t, "/0") {
				return No
			}
		}
	}
	return Yes
}

func methodsOf(vals []*parse.Node) []string {
	var out []string
	add := func(s string) {
		s = strings.ToUpper(strings.TrimSpace(s))
		if s != "" && len(s) <= 10 && !isExpr(s) && !slices.Contains(out, s) && len(out) < 10 {
			out = append(out, s)
		}
	}
	for _, v := range vals {
		switch v.Kind {
		case parse.String:
			add(v.Value)
		case parse.List:
			for _, it := range v.Items {
				if it.Kind == parse.String {
					add(it.Value)
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

// pathShape stores the shape of a webhook path and not the path: a path that
// is a generated UUID is a secret in itself, any other path can be guessed.
func pathShape(vals []*parse.Node, nn *parse.Node) string {
	if len(vals) == 0 {
		return "unknown"
	}
	order := []string{"custom", "empty", "dynamic", "unknown", "generated"}
	best := "generated"
	for _, v := range vals {
		got := "unknown"
		if v.Kind == parse.String {
			switch p := strings.TrimSpace(v.Value); {
			case isExpr(p):
				got = "dynamic"
			case p == "":
				got = "empty"
			case uuidShape.MatchString(p):
				got = "generated"
			default:
				got = "custom"
			}
		}
		if slices.Index(order, got) < slices.Index(order, best) {
			best = got
		}
	}
	return best
}

func (r *rd) n8nCredentials(i, line int, wfID, nid string, nn *parse.Node, node *Node) {
	for _, c := range nn.All("credentials") {
		switch c.Kind {
		case parse.Map:
			for _, e := range c.Entries {
				ref := Reference{Type: e.Key}
				switch e.Value.Kind {
				case parse.Map:
					ref.Name, _, _ = readText(e.Value.All("name"))
					ref.ID, _, _ = readText(e.Value.All("id"))
				case parse.String:
					ref.Name = strings.TrimSpace(e.Value.Value)
				}
				r.imp.Rows.CredentialRefs = append(r.imp.Rows.CredentialRefs, CredentialRef{Where: Where{File: i, Line: line}, Agent: wfID, Node: nid, Ref: ref})
			}
		case parse.Null:
		default:
			(*unreadable)(&node.Unreadable).add("credentials")
			r.imp.Rows.CredentialRefs = append(r.imp.Rows.CredentialRefs, CredentialRef{Where: Where{File: i, Line: line}, Agent: wfID, Node: nid, Ref: Reference{Type: "(unreadable)"}})
		}
	}
}
