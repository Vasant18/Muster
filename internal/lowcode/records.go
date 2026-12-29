package lowcode

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Result is what an import gives the census: records, notes about rows that
// could not be read, and plain statements for the operator.
type Result struct {
	Records []model.Record
	Notes   []model.Note
	Info    []string
}

// RulePrefix starts the rule text of every permission this package makes.
const RulePrefix = "lowcode:"

// Rule text of a permission: lowcode:<how>:<type>[:<operation>]. how is tool
// (the model chooses when to run it), step (it runs when the flow reaches it),
// identity (a permission of the user the agent runs as) or action. A colon or
// a percent sign inside the type or the operation is escaped.
func Rule(how, typ, op string) string {
	if how == "identity" {
		return RulePrefix + how + ":" + typ
	}
	r := RulePrefix + how + ":" + escape(typ)
	if op != "" {
		r += ":" + escape(op)
	}
	return r
}

func escape(s string) string {
	return strings.NewReplacer("%", "%25", ":", "%3A").Replace(s)
}

func unescape(s string) string {
	return strings.NewReplacer("%3A", ":", "%25", "%").Replace(s)
}

// ParseRule splits the rule text of a permission. For identity, everything
// after the how is the name, and typ holds it.
func ParseRule(rule string) (how, typ, op string, ok bool) {
	rest, found := strings.CutPrefix(rule, RulePrefix)
	if !found {
		return "", "", "", false
	}
	how, rest, found = strings.Cut(rest, ":")
	if !found || !oneOf(how, "tool", "step", "identity", "action") || rest == "" {
		return "", "", "", false
	}
	if how == "identity" {
		return how, rest, "", true
	}
	typ, op, _ = strings.Cut(rest, ":")
	return how, unescape(typ), unescape(op), true
}

// UnresolvedGroup names the identity permission of a permission set group
// whose own permissions are not in the export.
const UnresolvedGroup = "(unresolved-permission-set-group)"

// Tool is the agent's tool name: the platform.
func Tool(platform string) string { return platform }

// StableID is the part of an agent's ID that the platform gives it. For
// Agentforce the developer name is the same in every copy of an organisation,
// whatever its case.
func StableID(platform, id string) string {
	if platform == Agentforce {
		return strings.ToLower(id)
	}
	return id
}

// AgentKey is the stable part of an agent's ID: the account and the platform's
// ID of the item.
func AgentKey(account, stable string) string { return account + ":" + stable }

// Scope is the scope name an import is filed under in the census.
func Scope(platform, account string) string { return platform + ":" + account }

// exposure ranks from loosest to tightest.
var exposureRank = map[string]int{"anonymous": 0, "url-secret": 1, "authenticated": 2, "internal": 3}

// agent is one workflow, Zap, agent or MCP server after its rows are joined.
type agent struct {
	Agent
	nodes  []Node
	trigs  []Trigger
	creds  []CredentialRef
	lits   []Literal
	links  []OwnerLink
	judged bool
	conf   model.Confidence
	why    string
	reach  Reach
}

type mapper struct {
	imp    *Import
	cat    *catalog.Catalog
	tenant string

	srcIDs  []model.ID
	srcPath []string
	byID    map[string]*agent
	ids     []string
	dir     directory
	grants  map[string][]Grant
	recs    []model.Record
	notes   []model.Note
	info    []string
	owners  map[model.ID]*model.Owner
	servers map[model.ID]*model.McpServer
}

// Records turns an import into records. The result does not depend on the
// order of files or of rows.
func Records(imp *Import, cat *catalog.Catalog) Result {
	m := &mapper{imp: imp, cat: cat, tenant: imp.Tenant, byID: map[string]*agent{}, owners: map[model.ID]*model.Owner{},
		servers: map[model.ID]*model.McpServer{}, grants: map[string][]Grant{}}
	m.sources()
	m.join()
	m.users()
	m.judge()
	m.emit()
	return Result{Records: m.recs, Notes: m.notes, Info: m.info}
}

func (m *mapper) sources() {
	kinds := map[Kind]int{}
	for _, in := range m.imp.Files {
		kinds[in.Kind]++
	}
	seen := map[Kind]int{}
	for i, in := range m.imp.Files {
		path := Scope(m.imp.Platform, m.imp.Account) + "/" + string(in.Kind)
		if kinds[in.Kind] > 1 {
			seen[in.Kind]++
			path += "#" + strconv.Itoa(seen[in.Kind])
		}
		sum := m.rowsDigest(i)
		id := model.SourceID(m.tenant, sum)
		m.srcIDs = append(m.srcIDs, id)
		m.srcPath = append(m.srcPath, path)
		parse := model.ParseOK
		if m.unreadableIn(i) {
			parse = model.ParseNotes
		}
		s := &model.Source{Path: model.T(path), SHA256: sum, Size: int64(in.Size), Collector: "import-lowcode", CollectorVersion: "1",
			Format: "lowcode-export", Parse: parse}
		s.Common = model.Common{ID: id, Kind: model.KindSource, Tenant: m.tenant, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}
		m.recs = append(m.recs, s)
	}
}

// rowsDigest names a file by the normalised rows read from it, so the same
// rows give the same source whatever the file looked like.
func (m *mapper) rowsDigest(file int) string {
	var parts []string
	add := func(w Where, v any) {
		if w.File == file {
			b, _ := json.Marshal(v)
			parts = append(parts, lineMember.ReplaceAllString(string(b), ""))
		}
	}
	r := &m.imp.Rows
	for _, x := range r.Agents {
		add(x.Where, x)
	}
	for _, x := range r.Nodes {
		add(x.Where, x)
	}
	for _, x := range r.Triggers {
		add(x.Where, x)
	}
	for _, x := range r.CredentialRefs {
		add(x.Where, x)
	}
	for _, x := range r.Literals {
		add(x.Where, x)
	}
	for _, x := range r.OwnerLinks {
		add(x.Where, x)
	}
	for _, x := range r.Users {
		add(x.Where, x)
	}
	for _, x := range r.Connections {
		add(x.Where, x)
	}
	for _, x := range r.Grants {
		add(x.Where, x)
	}
	slices.Sort(parts)
	return digest([]byte(string(m.imp.Files[file].Kind) + "\x00" + strings.Join(parts, "\n")))
}

func (m *mapper) unreadableIn(file int) bool {
	r := &m.imp.Rows
	for _, x := range r.Agents {
		if x.File == file && len(x.Unreadable) > 0 {
			return true
		}
	}
	for _, x := range r.Nodes {
		if x.File == file && len(x.Unreadable) > 0 {
			return true
		}
	}
	for _, x := range r.Triggers {
		if x.File == file && len(x.Unreadable) > 0 {
			return true
		}
	}
	for _, x := range r.Users {
		if x.File == file && len(x.Unreadable) > 0 {
			return true
		}
	}
	return false
}

func (m *mapper) note(w Where, what string) {
	for _, field := range w.Unreadable {
		m.notes = append(m.notes, model.Note{Rule: "MS-901", Reason: "shape", Source: m.srcIDs[w.File], Path: model.T(m.srcPath[w.File]),
			Line: w.Line, Pointer: model.T(field), Message: model.T("expected a readable " + what + " value")})
	}
}

func (m *mapper) evidence(file, line int) []model.Evidence {
	return []model.Evidence{{Source: m.srcIDs[file], Path: model.T(m.srcPath[file]), Line: line}}
}

// join groups the rows by agent. An agent that two files give is joined: its
// state is enabled when either says so.
func (m *mapper) join() {
	r := &m.imp.Rows
	dups := 0
	for _, a := range r.Agents {
		cur, ok := m.byID[a.ID]
		if !ok {
			m.byID[a.ID] = &agent{Agent: a}
			m.ids = append(m.ids, a.ID)
			continue
		}
		dups++
		if a.Kind == KindAgentforce && (cur.State == "unknown" || a.State == "unknown") {
			// the agents query says nothing of state, so it never overrides the metadata
			if cur.State == "unknown" {
				cur.State = a.State
			}
		} else {
			cur.State = mergeState(cur.State, a.State)
		}
		if cur.AgentType == "" {
			cur.AgentType = a.AgentType
		}
		if cur.Audience == "" || cur.Audience == "unknown" {
			cur.Audience = a.Audience
		}
		if a.RunAs != nil && (cur.RunAs == nil || (cur.RunAs.User == "" && a.RunAs.User != "") || (cur.RunAs.Kind == "unknown" && a.RunAs.Kind != "unknown")) {
			cur.RunAs = a.RunAs
		}
		if a.Name != "" && (cur.Name == "" || a.Name < cur.Name) {
			cur.Name = a.Name
		}
		for _, u := range a.Unreadable {
			(*unreadable)(&cur.Unreadable).add(u)
		}
		if cur.Container == "" {
			cur.Container = a.Container
		}
	}
	slices.Sort(m.ids)
	if dups > 0 {
		m.info = append(m.info, fmt.Sprintf("%d items appear in more than one file; their rows are joined", dups))
	}
	for _, n := range r.Nodes {
		if a := m.byID[n.Agent]; a != nil {
			a.nodes = append(a.nodes, n)
		}
	}
	for _, t := range r.Triggers {
		if a := m.byID[t.Agent]; a != nil {
			a.trigs = append(a.trigs, t)
		}
	}
	for _, c := range r.CredentialRefs {
		if a := m.byID[c.Agent]; a != nil {
			a.creds = append(a.creds, c)
		}
	}
	for _, l := range r.Literals {
		if a := m.byID[l.Agent]; a != nil {
			a.lits = append(a.lits, l)
		}
	}
	for _, o := range r.OwnerLinks {
		if a := m.byID[o.Agent]; a != nil {
			a.links = append(a.links, o)
		}
	}
	for _, g := range r.Grants {
		k := strings.ToLower(g.Identity)
		m.grants[k] = append(m.grants[k], g)
	}
}

// judge decides which items are agents and why. A workflow that only another
// agent calls is not one: its nodes count for the caller.
func (m *mapper) judge() {
	g := newCallGraph(&m.imp.Rows)
	counted, inactiveCred, withLits := 0, 0, 0
	for _, id := range m.ids {
		a := m.byID[id]
		if len(g.calls[id]) > 0 {
			a.reach = g.reach(id)
		}
		switch a.Kind {
		case KindZapierAgent, KindZapierMCP, KindAgentforce:
			a.judged, a.conf, a.why = true, model.Observed, "vendor"
		default:
			a.judged, a.conf, a.why = m.evidenceOf(a)
		}
		if !a.judged {
			counted++
			if a.State == "disabled" && len(a.creds) > 0 {
				inactiveCred++
			}
			if len(a.lits) > 0 {
				withLits++
			}
		}
	}
	if counted > 0 {
		what := "workflows"
		reason := "no agent node, no tool of an agent, no MCP node and no model host"
		if m.imp.Platform == Zapier {
			what, reason = "Zaps", "no AI step"
		}
		m.info = append(m.info, fmt.Sprintf("%d %s are automation, not agents: %s", counted, what, reason))
	}
	if inactiveCred > 0 {
		m.info = append(m.info, fmt.Sprintf("%d inactive items that are not agents hold a credential reference; whoever can edit one can switch it on", inactiveCred))
	}
	if withLits > 0 {
		m.info = append(m.info, fmt.Sprintf("%d items that are not agents hold values that look like secrets", withLits))
	}
}

// evidenceOf finds why a workflow or Zap is an agent, from its enabled nodes.
func (m *mapper) evidenceOf(a *agent) (bool, model.Confidence, string) {
	var why []string
	conf := model.Observed
	for _, n := range a.nodes {
		if n.Disabled == Yes {
			continue
		}
		if m.imp.Platform == Zapier {
			if m.cat.LowCodeAIStep(n.Type) {
				why = append(why, "ai-step:"+n.Type)
			}
			continue
		}
		grant := m.cat.LowCodeLookup(m.imp.Platform, n.Type, n.Operation)
		switch {
		case n.Role == "agent" || n.Role == "mcp-client" || grant.Role == "agent" || grant.Role == "mcp-client" || grant.Role == "mcp-server":
			why = append(why, "node:"+n.Type)
		case n.AsTool == Yes:
			why = append(why, "tool:"+n.Type)
		}
	}
	for _, t := range a.trigs {
		if t.Kind == "mcp-server" && t.Enabled != No {
			why = append(why, "node:mcp-server")
		}
	}
	if len(why) == 0 {
		for _, n := range a.nodes {
			if n.Disabled == Yes || n.Endpoint == "" {
				continue
			}
			if u, err := url.Parse(n.Endpoint); err == nil && m.cat.LowCodeAIHost(u.Hostname()) {
				why, conf = append(why, "host:"+strings.ToLower(u.Hostname())), model.Inferred
			}
		}
	}
	if len(why) == 0 {
		return false, "", ""
	}
	slices.Sort(why)
	return true, conf, why[0]
}
