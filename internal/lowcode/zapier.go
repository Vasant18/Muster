package lowcode

import (
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// Zapier member names the reader reads. A name is read only when it was seen
// on a real export or on a Zapier page; everything else present is listed by
// name in the manifest.
var (
	zapRead  = []string{"id", "title", "state", "steps", "zdl"}
	zdlRead  = []string{"steps"}
	stepRead = []string{"id", "app", "type", "action", "params"}
	rowRead  = []string{"id", "name", "state"}
)

// zapItems finds the Zaps in a document: a list, a wrapper around a list, or
// one Zap. Only an object with an id and steps counts as a Zap.
func zapItems(root *parse.Node, depth int) []*parse.Node {
	switch root.Kind {
	case parse.List:
		var out []*parse.Node
		for _, it := range root.Items {
			out = append(out, zapItems(it, depth+1)...)
		}
		return out
	case parse.Map:
		if root.Has("id") && (root.Has("steps") || root.Has("zdl")) {
			return []*parse.Node{root}
		}
		if depth > 3 {
			return nil
		}
		var out []*parse.Node
		for _, e := range root.Entries {
			if e.Value.Kind == parse.List || e.Value.Kind == parse.Map {
				out = append(out, zapItems(e.Value, depth+1)...)
			}
		}
		return out
	}
	return nil
}

func zapState(vals []*parse.Node, un *unreadable) string {
	if len(vals) == 0 {
		return "unknown"
	}
	state := "disabled"
	for _, v := range vals {
		if v.Kind != parse.String {
			un.add("state")
			state = mergeState(state, "unknown")
			continue
		}
		switch norm(v.Value) {
		case "off", "paused", "draft", "disabled", "inactive":
		case "on", "enabled", "active", "published", "live":
			return "enabled"
		default:
			state = mergeState(state, "unknown")
		}
	}
	return state
}

type zapPart struct {
	app, action, typ, id string
}

func (r *rd) zapierZaps(i int, f File, docs []doc) error {
	seen := map[string]int{}
	total := 0
	for _, d := range docs {
		for _, z := range zapItems(d.root, 0) {
			total++
			if total > MaxWorkflows {
				return refuse(f, d.at(z), catTooLarge, "more than %d Zaps; the limit is %d", MaxWorkflows, MaxWorkflows)
			}
			if err := r.zap(i, f, d, z, seen); err != nil {
				return err
			}
			r.files[i].rows++
		}
	}
	if total == 0 {
		return refuse(f, 0, catMissing, "no Zap found (an object with id and steps or zdl is expected); found: %s", r.foundNames(i))
	}
	r.notef("zapier-zaps: no Zap step names its connection in a documented field, so connection owners are not joined to Zaps")
	return nil
}

func (r *rd) zap(i int, f File, d doc, z *parse.Node, seen map[string]int) error {
	line := d.at(z)
	var un unreadable
	for _, e := range z.Entries {
		if !slices.Contains(zapRead, e.Key) {
			r.unknown(i, e.Key)
		}
	}
	rawID, _, wrong := readText(z.All("id"))
	if wrong || rawID == "" {
		un.add("id")
	}
	if rawID == "" {
		rawID = "unid:" + n8nFallbackID(z)
	}
	id := "zap:" + rawID
	title, _, w2 := readText(z.All("title"))
	if w2 {
		un.add("title")
	}
	state := zapState(z.All("state"), &un)
	idx, dup := seen[id]
	if !dup {
		r.imp.Rows.Agents = append(r.imp.Rows.Agents, Agent{Where: Where{File: i, Line: line, Unreadable: un}, ID: id, Kind: KindZap, Name: title, State: state,
			RunAs: &RunAs{Kind: "connection-owner"}})
		idx = len(r.imp.Rows.Agents) - 1
		seen[id] = idx
	}
	ag := &r.imp.Rows.Agents[idx]
	if dup {
		ag.State = mergeState(ag.State, state)
		if title != "" && (ag.Name == "" || title < ag.Name) {
			ag.Name = title
		}
	}
	steps := z.All("steps")
	for _, zd := range z.All("zdl") {
		if zd.Kind != parse.Map {
			(*unreadable)(&ag.Unreadable).add("zdl")
			continue
		}
		for _, e := range zd.Entries {
			if !slices.Contains(zdlRead, e.Key) {
				r.unknown(i, "zdl."+e.Key)
			}
		}
		steps = append(steps, zd.All("steps")...)
	}
	sc := &scanner{eng: r.eng, key: r.opt.Key, rd: r, file: i}
	n := 0
	for _, sl := range steps {
		if sl.Kind != parse.List {
			(*unreadable)(&ag.Unreadable).add("steps")
			r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, Node{Where: Where{File: i, Line: d.at(sl), Unreadable: []string{"steps"}}, Agent: id, ID: "steps", Type: "(unreadable)", Role: "step", Disabled: No, AsTool: No})
			continue
		}
		for _, st := range sl.Items {
			n++
			if n > MaxNodesPerFlow {
				return refuse(f, line, catTooLarge, "a Zap has more than %d steps; the limit is %d", MaxNodesPerFlow, MaxNodesPerFlow)
			}
			r.zapStep(i, d, id, n, st, sc)
		}
	}
	if len(r.imp.Rows.Nodes) > MaxNodeRows {
		return refuse(f, line, catTooLarge, "more than %d steps in the set; the limit is %d", MaxNodeRows, MaxNodeRows)
	}
	return nil
}

func (r *rd) zapStep(i int, d doc, zapID string, idx int, st *parse.Node, sc *scanner) {
	line := d.at(st)
	var un unreadable
	sid := "#" + strconv.Itoa(idx)
	if st.Kind != parse.Map {
		r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, Node{Where: Where{File: i, Line: line, Unreadable: []string{"step"}}, Agent: zapID, ID: sid, Type: "(unreadable)", Role: "step", Disabled: No, AsTool: No})
		return
	}
	for _, e := range st.Entries {
		if !slices.Contains(stepRead, e.Key) {
			r.unknown(i, "step."+e.Key)
		}
	}
	if v, _, w := readText(st.All("id")); v != "" {
		sid = v
		if w {
			un.add("id")
		}
	}
	app, _, w1 := readText(st.All("app"))
	action, adyn, w2 := readText(st.All("action"))
	typ, _, w3 := readText(st.All("type"))
	if w1 || w2 || w3 || app == "" {
		un.add("app")
	}
	if app == "" {
		app = "(unreadable)"
	}
	role := "step"
	if idx == 1 || strings.EqualFold(typ, "trigger") {
		role = "trigger"
	}
	node := Node{Where: Where{File: i, Line: line, Unreadable: un}, Agent: zapID, ID: sid, Type: app, Role: role, Operation: action, Disabled: No, AsTool: No}
	if adyn {
		node.Dynamic = []string{"action"}
	}
	r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, node)
	if role == "trigger" && idx == 1 {
		r.imp.Rows.Triggers = append(r.imp.Rows.Triggers, zapTrigger(i, line, zapID, sid, app, action))
	}
	sc.walk(st, zapID, sid, nil, d.base)
}

var zapSpecials = map[string][2]string{
	"webhooksbyzapier/catchhook":    {"webhook", "url-secret"},
	"webhooksbyzapier/catchrawhook": {"webhook", "url-secret"},
	"webhooksbyzapier/retrievepoll": {"poll", "not-applicable"},
}

func zapTrigger(i, line int, zapID, sid, app, action string) Trigger {
	t := Trigger{Where: Where{File: i, Line: line}, Agent: zapID, Node: sid, Enabled: Yes}
	key := strings.ReplaceAll(norm(app)+"/"+norm(action), ".", "")
	key = strings.NewReplacer("(", "", ")", "").Replace(key)
	switch s, ok := zapSpecials[key]; {
	case ok:
		t.Kind, t.Authentication = s[0], s[1]
	case norm(app) == "schedulebyzapier":
		t.Kind, t.Authentication = "schedule", "not-applicable"
	case norm(app) == "subzapbyzapier":
		t.Kind, t.Authentication = "sub-workflow", "not-applicable"
	case app == "(unreadable)":
		t.Kind, t.Authentication = "other", "unknown"
	case norm(app) == "webhooksbyzapier":
		t.Kind, t.Authentication = "webhook", "url-secret"
	default:
		t.Kind, t.Authentication = "app-event", "not-applicable"
	}
	return t
}

// zapRowsOf finds the objects with an id in a document of agents or MCP
// servers: a list, a wrapper, one object, or objects keyed by an account ID.
func zapRowsOf(n *parse.Node, depth int) []*parse.Node {
	switch n.Kind {
	case parse.List:
		var out []*parse.Node
		for _, it := range n.Items {
			out = append(out, zapRowsOf(it, depth+1)...)
		}
		return out
	case parse.Map:
		if n.Has("id") {
			return []*parse.Node{n}
		}
		if depth > 3 {
			return nil
		}
		var out []*parse.Node
		for _, e := range n.Entries {
			if e.Value.Kind == parse.List || e.Value.Kind == parse.Map {
				out = append(out, zapRowsOf(e.Value, depth+1)...)
			}
		}
		return out
	}
	return nil
}

// zapierRows reads Zapier agents or Zapier MCP servers. Their instructions,
// invocation data and usage are never read, and nothing else is scanned.
func (r *rd) zapierRows(i int, f File, docs []doc, kind, prefix string) error {
	seen := map[string]int{}
	total := 0
	for _, d := range docs {
		for _, row := range zapRowsOf(d.root, 0) {
			total++
			if total > MaxWorkflows {
				return refuse(f, d.at(row), catTooLarge, "more than %d rows; the limit is %d", MaxWorkflows, MaxWorkflows)
			}
			var un unreadable
			for _, e := range row.Entries {
				if !slices.Contains(rowRead, e.Key) {
					r.unknown(i, e.Key)
				}
			}
			raw, _, wrong := readText(row.All("id"))
			if wrong || raw == "" {
				un.add("id")
			}
			if raw == "" {
				raw = "unid:" + n8nFallbackID(row)
			}
			name, _, w2 := readText(row.All("name"))
			if w2 {
				un.add("name")
			}
			id := prefix + raw
			state := zapState(row.All("state"), &un)
			if idx, dup := seen[id]; dup {
				ag := &r.imp.Rows.Agents[idx]
				ag.State = mergeState(ag.State, state)
				if name != "" && (ag.Name == "" || name < ag.Name) {
					ag.Name = name
				}
			} else {
				r.imp.Rows.Agents = append(r.imp.Rows.Agents, Agent{Where: Where{File: i, Line: d.at(row), Unreadable: un}, ID: id, Kind: kind, Name: name,
					State: state, RunAs: &RunAs{Kind: "connection-owner"}})
				seen[id] = len(r.imp.Rows.Agents) - 1
			}
			r.files[i].rows++
		}
	}
	if total == 0 {
		return refuse(f, 0, catMissing, "no object with an id found; found: %s", r.foundNames(i))
	}
	r.notef("%s: nothing in the file marks a missing page", map[string]string{KindZapierAgent: "zapier-agents", KindZapierMCP: "zapier-mcp"}[kind])
	return nil
}
