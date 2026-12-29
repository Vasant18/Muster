package lowcode

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// directory is the users the import knows and whether it is complete.
type directory struct {
	given    bool
	complete bool
	byKey    map[string]User
}

func (d directory) lookup(key string) (User, bool) {
	u, ok := d.byKey[strings.ToLower(key)]
	return u, ok
}

var userKinds = []Kind{N8nUsers, ZapierMembers, SalesforceUsers}

func (m *mapper) users() {
	m.dir = directory{byKey: map[string]User{}}
	for _, in := range m.imp.Files {
		if slices.Contains(userKinds, in.Kind) {
			m.dir.given = true
		}
	}
	m.dir.complete = m.dir.given
	for _, in := range m.imp.Files {
		if slices.Contains(userKinds, in.Kind) && in.Partial {
			m.dir.complete = false
		}
	}
	for _, u := range m.imp.Rows.Users {
		for _, key := range []string{u.ID, u.Login, u.Mail} {
			if key == "" {
				continue
			}
			k := strings.ToLower(key)
			if old, ok := m.dir.byKey[k]; ok {
				u = mergeUser(old, u)
			}
			m.dir.byKey[k] = u
		}
	}
}

// mergeUser keeps the riskier reading of two rows for one user: a person is
// active when either row says so.
func mergeUser(a, b User) User {
	rank := map[string]int{"active": 3, "unknown": 2, "pending": 1, "disabled": 0}
	if rank[b.State] > rank[a.State] {
		a.State = b.State
	}
	if a.Login == "" {
		a.Login = b.Login
	}
	if a.Mail == "" {
		a.Mail = b.Mail
	}
	return a
}

func sharedAccount(login string) bool {
	local, _, _ := strings.Cut(strings.ToLower(login), "@")
	switch local {
	case "admin", "administrator", "root", "noreply", "no-reply", "donotreply", "do-not-reply":
		return true
	}
	return strings.HasPrefix(local, "svc")
}

// spec is one permission before it is made a record.
type spec struct {
	how, typ, op, name string
	ask                bool
	file, line         int
	node               string
}

// scope lists the nodes an agent can reach: its own, and those of the
// workflows it calls.
func (m *mapper) scope(a *agent) []Node {
	nodes := slices.Clone(a.nodes)
	for _, id := range a.reach.Callees {
		if c := m.byID[id]; c != nil {
			nodes = append(nodes, c.nodes...)
		}
	}
	return nodes
}

func (m *mapper) specs(a *agent, nodes []Node) []spec {
	var out []spec
	for _, n := range nodes {
		if n.Disabled == Yes {
			continue
		}
		s := spec{how: "step", typ: n.Type, op: n.Operation, name: n.Name, file: n.File, line: n.Line, node: n.ID}
		switch {
		case m.imp.Platform == Agentforce:
			s.how, s.op, s.ask = "action", n.RunMode, n.Approval == "ask"
		case n.AsTool == Yes:
			s.how = "tool"
		}
		out = append(out, s)
	}
	if a.reach.Unresolved > 0 {
		out = append(out, spec{how: "step", typ: "(unresolved-workflow)", name: "(unresolved-workflow)", file: a.File, line: a.Line})
	}
	return out
}

// identitySpecs lists what the user an agent runs as can do, in the
// permissions of the identity: for Agentforce the system permissions of its
// agent user, for the other platforms a node that holds a credential and that
// the catalogue marks as administering.
func (m *mapper) identitySpecs(a *agent, nodes []Node) []spec {
	var out []spec
	switch m.imp.Platform {
	case Agentforce:
		if a.RunAs == nil || a.RunAs.Kind != "agent-user" || a.RunAs.User == "" {
			return nil
		}
		key := strings.ToLower(a.RunAs.User)
		for _, g := range m.grants[key] {
			if g.Resolved == No {
				out = append(out, spec{how: "identity", typ: UnresolvedGroup, name: UnresolvedGroup, file: g.File, line: g.Line})
			}
			for _, p := range g.SystemPerms {
				if _, ok := m.cat.LowCodeSystemPermission(p); ok {
					out = append(out, spec{how: "identity", typ: p, name: p, file: g.File, line: g.Line})
				}
			}
		}
		if u, ok := m.dir.lookup(a.RunAs.User); ok && u.Profile != "" {
			name := "Profile:" + u.Profile
			if _, ok := m.cat.LowCodeSystemPermission(name); ok {
				out = append(out, spec{how: "identity", typ: name, name: name, file: u.File, line: u.Line})
			}
		}
	default:
		held := map[string]bool{}
		for _, c := range a.creds {
			held[c.Node] = true
		}
		for _, id := range a.reach.Callees {
			if c := m.byID[id]; c != nil {
				for _, cr := range c.creds {
					held[cr.Node] = true
				}
			}
		}
		for _, n := range nodes {
			if n.Disabled != Yes && held[n.ID] && m.cat.LowCodeLookup(m.imp.Platform, n.Type, n.Operation).Admin {
				out = append(out, spec{how: "identity", typ: n.Type, name: n.Name, file: n.File, line: n.Line})
			}
		}
	}
	return out
}

// triggers reads how a workflow can be started.
type startInfo struct {
	exposure string
	trigger  string
	starts   string
}

var unattendedKinds = []string{"webhook", "schedule", "app-event", "poll", "email", "mcp-server", "sub-workflow", "other"}

// exposureOf gives the loosest way an enabled trigger can be reached. A
// trigger that anyone can call and that has no authentication is anonymous
// when its address can be guessed and url-secret when it is generated; an
// allowlist of addresses, or a trigger no one outside can call, is internal.
func exposureOf(trigs []Trigger) startInfo {
	info := startInfo{exposure: "internal", starts: "unknown"}
	best := 9
	var rep string
	person, unattended := false, false
	for _, t := range trigs {
		if t.Enabled == No {
			continue
		}
		if slices.Contains(unattendedKinds, t.Kind) {
			unattended = true
		} else {
			person = true
		}
		exp := "internal"
		switch t.Kind {
		case "webhook", "chat", "form", "mcp-server":
			switch {
			case t.IPAllowlist == Yes || t.Authentication == "not-applicable":
				exp = "internal"
			case t.Authentication == "none" || t.Authentication == "unknown":
				exp = "anonymous"
				if t.PathShape == "generated" {
					exp = "url-secret"
				}
			case t.Authentication == "url-secret":
				exp = "url-secret"
			default:
				exp = "authenticated"
			}
		}
		label := t.Kind + ":" + t.Authentication
		if r := exposureRank[exp]; r < best || (r == best && label < rep) {
			best, rep, info.exposure = r, label, exp
		}
	}
	info.trigger = rep
	switch {
	case unattended:
		info.starts = "unattended"
	case person:
		info.starts = "person"
	}
	return info
}

func (m *mapper) emit() {
	tool := Tool(m.imp.Platform)
	unmappedAll := map[string]bool{}
	for _, id := range m.ids {
		a := m.byID[id]
		if !a.judged {
			continue
		}
		stable := StableID(m.imp.Platform, a.ID)
		aid := model.AgentID(m.tenant, "", tool, "", AgentKey(m.imp.Account, stable))
		cid := model.ContextID(m.tenant, aid, "")
		name := a.Name
		if name == "" {
			name = "(unnamed " + a.ID + ")"
		}
		ev := m.evidence(a.File, a.Line)
		m.note(a.Where, "item")
		ag := &model.Agent{Name: model.T(name), AgentKind: model.WorkflowAgent, Tool: tool, Contexts: []model.ID{cid}, Modes: map[string]model.Text{}}
		ag.Common = model.Common{ID: aid, Kind: model.KindAgent, Tenant: m.tenant, Confidence: a.conf, Evidence: ev}
		nodes := m.scope(a)
		for _, n := range nodes {
			m.note(n.Where, "node")
		}
		for _, t := range a.trigs {
			m.note(t.Where, "trigger")
		}

		set := func(k, v string) {
			if v != "" {
				ag.Modes[k] = model.T(v)
			}
		}
		set(model.ModeLowcodeID, stable)
		set(model.ModeLowcodeAccount, m.imp.Account)
		set(model.ModeLowcodeState, a.State)
		set(model.ModeLowcodeWhy, a.why)
		if m.imp.Platform != Agentforce {
			si := exposureOf(a.trigs)
			set(model.ModeLowcodeTrigger, si.trigger)
			set(model.ModeLowcodeExposure, si.exposure)
			set(model.ModeLowcodeStarts, si.starts)
		}
		if a.RunAs != nil {
			set(model.ModeLowcodeRunAs, a.RunAs.Kind)
			set(model.ModeLowcodeRunAsUser, a.RunAs.User)
		}
		set(model.ModeLowcodeAudience, a.Audience)
		if m.imp.Platform == Agentforce {
			set(model.ModeLowcodeSandbox, a.Container)
			if a.Topics > 0 {
				set(model.ModeLowcodeTopics, strconv.Itoa(a.Topics))
			}
		}
		calls := slices.Clone(a.reach.Callees)
		if a.reach.Unresolved > 0 {
			calls = append(calls, fmt.Sprintf("(%d unresolved)", a.reach.Unresolved))
		}
		set(model.ModeLowcodeCalls, strings.Join(calls, "\n"))
		unmapped, dynamic := map[string]bool{}, map[string]bool{}
		for _, n := range nodes {
			if n.Disabled == Yes {
				continue
			}
			if !m.cat.LowCodeLookup(m.imp.Platform, n.Type, n.Operation).Known {
				unmapped[n.Type] = true
				unmappedAll[n.Type] = true
			}
			for _, d := range n.Dynamic {
				dynamic[d] = true
			}
		}
		set(model.ModeLowcodeUnmapped, joinSet(unmapped, 20))
		set(model.ModeLowcodeDynamic, joinSet(dynamic, 40))

		var perms []*model.Permission
		have := map[model.ID]bool{}
		all := append(m.specs(a, nodes), m.identitySpecs(a, nodes)...)
		slices.SortFunc(all, func(x, y spec) int {
			return cmp.Or(cmp.Compare(x.how, y.how), cmp.Compare(x.typ, y.typ), cmp.Compare(x.op, y.op), cmp.Compare(x.name, y.name),
				cmp.Compare(x.file, y.file), cmp.Compare(x.line, y.line))
		})
		for _, s := range all {
			rule := Rule(s.how, s.typ, s.op)
			dec := model.DecisionAllow
			if s.ask {
				dec = model.DecisionAsk
			}
			pr := &model.Permission{Context: cid, Scope: model.ScopeManaged, Decision: dec, Rule: model.T(rule), ToolPattern: model.T(s.name)}
			pr.Common = model.Common{ID: model.PermissionID(m.tenant, cid, string(model.ScopeManaged), dec, rule), Kind: model.KindPermission,
				Tenant: m.tenant, Confidence: model.Declared, Evidence: m.evidence(s.file, s.line)}
			if have[pr.ID] {
				continue
			}
			have[pr.ID] = true
			perms = append(perms, pr)
		}

		ctx := &model.Context{Agent: aid}
		ctx.Common = model.Common{ID: cid, Kind: model.KindContext, Tenant: m.tenant, Confidence: model.Declared, Evidence: ev}
		ctx.Servers = m.serversOf(a, aid, nodes)
		creds := m.credentials(a, aid)

		m.owner(ag, a)
		m.recs = append(m.recs, ag, ctx)
		for _, p := range perms {
			m.recs = append(m.recs, p)
		}
		for _, c := range creds {
			m.recs = append(m.recs, c)
		}
	}
	if len(unmappedAll) > 0 {
		m.info = append(m.info, fmt.Sprintf("%d node types or actions are not in the catalogue and count as unknown-tools", len(unmappedAll)))
	}
	for _, id := range sortedIDs(m.servers) {
		m.recs = append(m.recs, m.servers[id])
	}
	for _, id := range sortedOwnerIDs(m.owners) {
		m.recs = append(m.recs, m.owners[id])
	}
}

func joinSet(s map[string]bool, max int) string {
	var out []string
	for k := range s {
		out = append(out, k)
	}
	slices.Sort(out)
	if len(out) > max {
		extra := len(out) - max
		out = append(out[:max], fmt.Sprintf("(%d more)", extra))
	}
	return strings.Join(out, "\n")
}

func sortedIDs(o map[model.ID]*model.McpServer) []model.ID {
	var ids []model.ID
	for id := range o {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func sortedOwnerIDs(o map[model.ID]*model.Owner) []model.ID {
	var ids []model.ID
	for id := range o {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

// credentials makes a record for each credential the agent can use: a
// reference the platform holds, and each secret-looking value kept as a
// fingerprint.
func (m *mapper) credentials(a *agent, aid model.ID) []*model.Credential {
	var out []*model.Credential
	have := map[model.ID]bool{}
	refs := slices.Clone(a.creds)
	lits := slices.Clone(a.lits)
	for _, id := range a.reach.Callees {
		if c := m.byID[id]; c != nil {
			refs = append(refs, c.creds...)
			lits = append(lits, c.lits...)
		}
	}
	for _, r := range refs {
		key := r.Ref.Type + " / " + cmp.Or(r.Ref.Name, r.Ref.ID)
		c := &model.Credential{Agent: aid, Place: model.PlaceReference, KeyName: model.T(key)}
		c.Common = model.Common{ID: model.CredentialID(m.tenant, aid, model.PlaceReference, "", key), Kind: model.KindCredential, Tenant: m.tenant,
			Confidence: model.Declared, Evidence: m.evidence(r.File, r.Line)}
		if !have[c.ID] {
			have[c.ID] = true
			out = append(out, c)
		}
	}
	for _, l := range lits {
		key := strings.Join(l.Location, "/")
		c := &model.Credential{Agent: aid, Place: model.PlaceConfigLiteral, KeyName: model.T(key), KindGuess: l.KindGuess,
			Fingerprint: l.Fingerprint, LengthClass: lengthClass(l.LengthClass)}
		c.Common = model.Common{ID: model.CredentialID(m.tenant, aid, model.PlaceConfigLiteral, l.Node+"#"+l.Fingerprint, key), Kind: model.KindCredential,
			Tenant: m.tenant, Confidence: model.Observed, Evidence: m.evidence(l.File, l.Line)}
		if !have[c.ID] {
			have[c.ID] = true
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(x, y *model.Credential) int { return cmp.Compare(x.ID, y.ID) })
	return out
}

func lengthClass(s string) model.LengthClass {
	switch c := model.LengthClass(s); c {
	case model.L8, model.L16, model.L32, model.L64, model.L128, model.LX:
		return c
	}
	return model.LX
}

// serversOf makes the MCP server records of the agent's MCP client nodes and
// returns their IDs. The address is the redacted one the reader kept.
func (m *mapper) serversOf(a *agent, aid model.ID, nodes []Node) []model.ID {
	var ids []model.ID
	for _, n := range nodes {
		if n.Role != "mcp-client" || n.Disabled == Yes {
			continue
		}
		s := &model.McpServer{Name: model.T(cmp.Or(n.Name, n.Type)), Transport: model.TransportUnknown, Pin: model.PinNotApplicable, Auth: authOf(n.EndpointAuth),
			UsedBy: []model.ID{aid}}
		var id model.ID
		if u, err := url.Parse(n.Endpoint); err == nil && u.Host != "" {
			s.Transport = model.TransportHTTP
			if strings.EqualFold(n.Resource, "sse") {
				s.Transport = model.TransportSSE
			}
			s.Scheme = strings.ToLower(u.Scheme)
			s.RemoteHost = model.T(strings.ToLower(u.Hostname()))
			id = model.McpRemoteID(m.tenant, s.Transport, u.Scheme, u.Hostname(), u.Port(), u.Path)
		} else {
			id = model.NewID(m.tenant, model.KindMcpServer, "lowcode", m.imp.Platform, m.imp.Account, a.ID, n.ID)
		}
		s.Common = model.Common{ID: id, Kind: model.KindMcpServer, Tenant: m.tenant, Confidence: model.Declared, Evidence: m.evidence(n.File, n.Line)}
		if old, ok := m.servers[id]; ok {
			if !slices.Contains(old.UsedBy, aid) {
				old.UsedBy = append(old.UsedBy, aid)
			}
			if old.Auth != model.AuthNone && s.Auth == model.AuthNone || s.Auth == model.AuthUnknown && old.Auth != model.AuthNone {
				old.Auth = s.Auth
			}
		} else {
			m.servers[id] = s
		}
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

func authOf(a string) model.Auth {
	switch a {
	case "none":
		return model.AuthNone
	case "credential", "header-literal":
		return model.AuthHeader
	}
	return model.AuthUnknown
}

// owner decides the agent's owner and records how. The first source that
// answers wins: the platform's own owner field or an owner tag, then the
// creator. A name that is not an address or a user name never counts.
func (m *mapper) owner(ag *model.Agent, a *agent) {
	type cand struct{ principal, state string }
	var declared, creators []OwnerLink
	for _, l := range a.links {
		if l.Role == "creator" {
			creators = append(creators, l)
		} else {
			declared = append(declared, l)
		}
	}
	links, source := declared, model.OwnerLowcodeDeclared
	if len(links) == 0 {
		links, source = creators, model.OwnerLowcodeCreator
	}
	classify := func(l OwnerLink) cand {
		p := strings.ToLower(strings.TrimSpace(l.Principal))
		if l.Via == "name" {
			return cand{p, "disabled"}
		}
		if sharedAccount(p) {
			return cand{p, "disabled"}
		}
		if u, ok := m.dir.lookup(p); ok {
			if sharedAccount(u.Login) || sharedAccount(u.Mail) {
				return cand{p, "disabled"}
			}
			if u.State == "disabled" || u.State == "pending" {
				return cand{p, "disabled"}
			}
			return cand{p, "active"}
		}
		if m.dir.complete {
			return cand{p, "departed"}
		}
		return cand{p, "unchecked"}
	}
	var cands []cand
	for _, l := range links {
		c := classify(l)
		if !slices.Contains(cands, c) {
			cands = append(cands, c)
		}
	}
	slices.SortFunc(cands, func(x, y cand) int { return cmp.Compare(x.principal, y.principal) })
	state, detail := "none", ""
	var chosen *cand
	for _, want := range []string{"active", "unchecked"} {
		for i := range cands {
			if cands[i].state == want && chosen == nil {
				chosen, state = &cands[i], want
			}
		}
	}
	if chosen == nil && len(cands) > 0 {
		state = "departed"
		for _, c := range cands {
			if c.state == "disabled" {
				state = "disabled"
			}
		}
		detail = fmt.Sprintf("%d declared owners, none accountable", len(cands))
	}
	ag.Modes[model.ModeLowcodeOwnerState] = model.T(state)
	if detail != "" {
		ag.Modes[model.ModeLowcodeOwnerDetail] = model.T(detail)
	}
	if chosen == nil {
		return
	}
	o := &model.Owner{Principal: model.T(chosen.principal)}
	o.Common = model.Common{ID: model.OwnerID(m.tenant, chosen.principal), Kind: model.KindOwner, Tenant: m.tenant, Confidence: model.Observed,
		Evidence: ag.Evidence}
	if _, ok := m.owners[o.ID]; !ok {
		m.owners[o.ID] = o
	}
	ag.Owner, ag.OwnerSource = o.ID, source
}
