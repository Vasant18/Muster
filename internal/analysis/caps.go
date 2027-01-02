package analysis

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// ctxAnalysis is what the analysis learned about one context.
type ctxAnalysis struct {
	c        *model.Context
	a        *model.Agent // nil when the context's agent is missing
	product  string
	servers  []serverUse
	perms    []*model.Permission
	pm       modeEntry // the permission mode that applies
	pmode    string    // permission-mode family after precedence
	pmodeRaw string    // the mode's value as written, lower case
	// The editors' approve-everything switches: Windsurf's local tools bypass
	// and Zed's tool permission default.
	localBypass bool
	toolDefault string // allow, confirm or deny; "" when not set
	switchKey   string // the key of the switch that set localBypass or toolDefault allow
	approval    string // codex approval policy, lower case
	caps        []capInfo
	sandbox     claudeSandbox
	ciSemi      bool // a CI trigger whose authors are semi-trusted (same-repo pull requests)
	skillsU     []*model.Skill
	legs        [3]legResult
	verdict     model.Verdict
	xSupport    []capInfo // the capabilities that made the X leg yes
	unknownA    bool      // an X capability had unknown autonomy
}

// serverUse is one server in a context and whether it is active.
type serverUse struct {
	s         *model.McpServer
	ifEnabled bool // active state unknown: counted, and the explanation says "if enabled"
}

func (ca *ctxAnalysis) hasServer(id model.ID) bool {
	return slices.ContainsFunc(ca.servers, func(u serverUse) bool { return u.s.ID == id })
}

// capInfo is one capability with the facts the legs and explanations need.
type capInfo struct {
	model.Capability
	tool      string // the tool or server that set the autonomy
	shared    bool   // write-data to a place others read
	ifEnabled bool
	remote    bool
	public    bool // narrowed to the project checkout, which holds no secret-like files
}

// cand is one tool's contribution to a class before capabilities are merged.
type cand struct {
	class    model.Class
	aut      model.Autonomy
	reach    model.Reach
	from     model.ID
	tool     string
	narrowed string
	ifEn     bool
	remote   bool
	evidence []model.Evidence
}

// toolRef is one tool as permission rules see it.
type toolRef struct {
	names    []string
	readOnly bool
	write    bool
	trust    bool
	spelt    []string // other spellings a rule may use, for allow rules only
}

func (w *world) analyseContexts() {
	listed := map[model.ID]bool{}
	for _, c := range w.caps {
		listed[c.ID] = true
	}
	for _, c := range w.contexts {
		ca := &ctxAnalysis{c: c, a: w.agentOf(c)}
		if ca.a != nil {
			ca.product = ca.a.Tool
		}
		w.ctxa[c.ID] = ca
		w.contextParts(ca)
		w.capabilities(ca)
		w.trifecta(ca)
		c.Legs = model.Legs{P: ca.legs[0].leg(), U: ca.legs[1].leg(), X: ca.legs[2].leg()}
		c.Verdict = ca.verdict
		for _, ci := range ca.caps {
			if !listed[ci.ID] {
				listed[ci.ID] = true
				w.caps = append(w.caps, ci.Capability)
			}
		}
	}
}

func isUserContext(c *model.Context) bool { return c.Project.IsZero() }

// contextParts collects the servers, permission rules and modes of a context.
// User-scope settings apply to every context of the agent.
func (w *world) contextParts(ca *ctxAnalysis) {
	c := ca.c
	scopes := []*model.Context{c}
	if !isUserContext(c) {
		for _, o := range w.ctxOf[c.Agent] {
			if o.ID != c.ID && isUserContext(o) {
				scopes = append(scopes, o)
			}
		}
	}
	for _, sc := range scopes {
		state, _ := mode(ca.a, sc, model.ModeMcpState)
		known := norm(state.val) == "known"
		declared := slices.Clone(sc.Servers)
		declared = append(declared, sc.ActiveServers...)
		for _, s := range w.servers {
			if slices.Contains(s.UsedBy, sc.ID) || (sc == c && slices.Contains(s.UsedBy, c.Agent)) {
				declared = append(declared, s.ID)
			}
		}
		slices.Sort(declared)
		for _, id := range slices.Compact(declared) {
			active := slices.Contains(sc.ActiveServers, id)
			if known && !active {
				continue
			}
			for _, s := range w.srvBy[id] {
				if !slices.ContainsFunc(ca.servers, func(u serverUse) bool { return u.s == s }) {
					ca.servers = append(ca.servers, serverUse{s: s, ifEnabled: !active})
				}
			}
		}
	}
	managedOnly := false
	for _, e := range modes(ca.a, c, model.ModeManagedRulesOnly) {
		if e.scope == model.ScopeManaged && truthy(e.val) {
			managedOnly = true
		}
	}
	for _, p := range w.perms {
		pc, ok := w.ctxBy[p.Context]
		applies := p.Context == c.ID ||
			(ok && pc.Agent == c.Agent && (p.Scope == model.ScopeManaged || p.Scope == model.ScopeFlag || p.Scope == model.ScopeUser || isUserContext(pc))) ||
			(p.Context == c.Agent)
		if !applies || (managedOnly && p.Scope != model.ScopeManaged) {
			continue
		}
		ca.perms = append(ca.perms, p)
		if !notToolRule(ruleText(p)) && !parseRule(ruleText(p)).ok {
			w.unparsed = append(w.unparsed, p.ID)
		}
	}
	pm, pmOK, _ := permissionMode(ca.a, c)
	if ca.product == "goose" && (!pmOK || !gooseMode(pm.val)) {
		// Goose starts in auto mode unless a file says otherwise.
		pm = modeEntry{name: model.ModePermission, val: "auto"}
	}
	ca.pm = pm
	ca.pmode = permissive(pm.val)
	ca.pmodeRaw = norm(pm.val)
	ca.editorSwitches()
	if ca.a != nil && ca.product == "claude-code" {
		ca.sandbox = sandboxOf(ca.a, c, ca.perms)
		if ca.sandbox.state != "" {
			c.Sandbox = ca.sandbox.state
		}
	}
	if ap, ok := mode(ca.a, c, model.ModeApproval); ok {
		ca.approval = norm(ap.val)
	}
	for _, s := range w.skills {
		if s.Agent == c.Agent && !w.skillAllowed(s) && !w.skillOff(c, s) {
			ca.skillsU = append(ca.skillsU, s)
		}
	}
}

// gooseMode reports a value Goose reads. A restricting value must be spelled
// exactly: Goose falls back to auto for one it does not know.
func gooseMode(v string) bool {
	switch strings.TrimSpace(v) {
	case "auto", "approve", "smart_approve", "chat":
		return true
	}
	return false
}

// editorSwitches reads Windsurf's local_tools_bypass (user, managed and flag
// layers only: a project file cannot set it) and Zed's tool permission
// default (every layer; a project value is applied).
func (ca *ctxAnalysis) editorSwitches() {
	var user []modeEntry
	for _, e := range modes(ca.a, ca.c, model.ModeLocalToolsBypass) {
		if e.scope != model.ScopeProject && e.scope != model.ScopeLocal {
			user = append(user, e)
		}
	}
	if e, ok := pick(user); ok && truthy(e.val) {
		ca.localBypass, ca.switchKey = true, e.key
	}
	if e, ok := mode(ca.a, ca.c, model.ModeToolPermissionDefault); ok {
		switch v := norm(e.val); v {
		case "deny", "confirm":
			ca.toolDefault = v
		default:
			// A value the product does not know is read as the loosest.
			ca.toolDefault, ca.switchKey = "allow", e.key
		}
	}
}

func ruleText(p *model.Permission) string {
	if !p.Rule.IsZero() {
		return p.Rule.Raw()
	}
	return p.ToolPattern.Raw()
}

func (w *world) skillAllowed(s *model.Skill) bool {
	src := strings.TrimSpace(s.Source.Raw())
	if src == "" {
		return false
	}
	if w.cat.SkillSourceAllowed(src) {
		return true
	}
	extra := catalog.Catalog{SkillSourcesAllowed: w.in.SkillSourcesAllowed}
	return extra.SkillSourceAllowed(src)
}

// autonomy decides whether a tool runs without a human, following the
// precedence: deny, then never-ask modes, then ask, then allow, then modes,
// then the product default.
func (ca *ctxAnalysis) autonomy(t toolRef) model.Autonomy {
	top := ca.topLayer(t)
	for _, p := range ca.perms {
		r := parseRule(ruleText(p))
		if p.Decision == model.DecisionDeny && p.Rank <= 0 && r.whole() && r.matches(t.names, false) {
			return model.Deny
		}
	}
	if top == model.DecisionDeny {
		return model.Deny
	}
	if ca.pmode == "bypass" || ca.pmode == "yolo" || ca.localBypass || t.trust || (ca.product == "codex" && ca.approval == "never") {
		return model.Autonomous
	}
	// Sandbox auto-allow skips a bare ask rule, and dontAsk does not refuse it.
	if ca.sandbox.autoAllow && ca.pmode != "plan" && len(t.names) == 1 && t.names[0] == "Bash" {
		return model.Autonomous
	}
	for _, p := range ca.perms {
		r := parseRule(ruleText(p))
		if p.Decision == model.DecisionAsk && p.Rank <= 0 && r.whole() && r.matches(t.names, false) {
			return model.Ask
		}
	}
	if top == model.DecisionAsk {
		return model.Ask
	}
	for _, p := range ca.perms {
		if p.Decision == model.DecisionAllow && parseRule(ruleText(p)).allows(t) {
			return model.Autonomous
		}
	}
	switch {
	case (ca.pmode == "acceptEdits" || ca.pmode == "auto_edit") && t.write:
		return model.Autonomous
	case ca.pmode == "dontAsk":
		return model.Deny
	case ca.pmode == "plan" && !t.readOnly:
		return model.Deny
	case ca.pmode == "auto":
		return model.Autonomous
	case ca.toolDefault == "allow":
		return model.Autonomous
	case ca.toolDefault == "deny":
		return model.Deny
	case ca.toolDefault == "confirm" && !t.readOnly:
		return model.Ask
	}
	return ca.productDefault(t)
}

// topLayer is the decision of the highest-ranked layer that has a rule for
// the tool, for products whose layers have an order (Permission.Rank): inside
// a layer deny beats ask beats allow. Rules without a rank (or with one that
// is not positive) are not in the order; the caller reads them flat, and a
// deny among them still wins.
func (ca *ctxAnalysis) topLayer(t toolRef) model.Decision {
	best, got := 0, model.Decision("")
	for _, p := range ca.perms {
		if p.Rank <= 0 || p.Rank < best {
			continue
		}
		r := parseRule(ruleText(p))
		switch p.Decision {
		case model.DecisionDeny, model.DecisionAsk:
			if !r.whole() || !r.matches(t.names, false) {
				continue
			}
		case model.DecisionAllow:
			if !r.allows(t) {
				continue
			}
		default:
			continue
		}
		if p.Rank > best {
			best, got = p.Rank, ""
		}
		if decisionOrder(p.Decision) > decisionOrder(got) {
			got = p.Decision
		}
	}
	return got
}

func decisionOrder(d model.Decision) int {
	switch d {
	case model.DecisionDeny:
		return 3
	case model.DecisionAsk:
		return 2
	case model.DecisionAllow:
		return 1
	}
	return 0
}

func (ca *ctxAnalysis) productDefault(t toolRef) model.Autonomy {
	if ca.a != nil && ca.a.Kind == model.KindAgent && ca.a.AgentKind == model.CIAgent {
		return model.Autonomous
	}
	switch ca.product {
	case "claude-code", "gemini":
		if t.readOnly {
			return model.Autonomous
		}
		return model.Ask
	case "codex":
		if ca.approval == "untrusted" && !t.readOnly {
			return model.Ask
		}
		return model.Autonomous // on-request and on-failure run inside the sandbox without asking
	case "claude-desktop", "vscode", "copilot":
		return model.Ask
	case "windsurf":
		if t.readOnly {
			return model.Autonomous
		}
		return model.Ask
	case "zed":
		// Zed's own tools edit inside the project without asking.
		if t.readOnly || t.write && !(len(t.names) > 0 && strings.HasPrefix(t.names[0], "mcp__")) {
			return model.Autonomous
		}
		return model.Ask
	case "goose":
		// Auto mode was decided before this point.
		if ca.pmodeRaw == "smart_approve" && t.readOnly {
			return model.Autonomous
		}
		return model.Ask
	case "openclaw":
		return model.Autonomous
	}
	return model.AutonomyUnknown
}

func defaultReach(c model.Class) model.Reach {
	switch c {
	case model.ReadPrivateData:
		return model.ReachProject
	case model.IngestUntrusted, model.CommunicateOut:
		return model.ReachInternet
	case model.UnknownTools:
		return model.ReachUnknown
	}
	return model.ReachLocal
}

// capabilities maps the context's tools to capability classes.
func (w *world) capabilities(ca *ctxAnalysis) {
	var cs []cand
	a := ca.a
	if isSaaS(a) {
		cs = append(cs, w.saasCaps(ca)...)
	} else if isLowCode(a) {
		cs = append(cs, w.lowcodeCaps(ca)...)
	} else if a != nil && a.AgentKind == model.CIAgent {
		cs = append(cs, w.ciCaps(ca)...)
	} else if a != nil && !(isCloud(a) && (a.AgentKind == model.CloudAgent || cloudDisabled(a))) {
		web, _ := mode(a, ca.c, model.ModeWebSearch)
		narrowed := w.readNarrowing(ca)
		tools := w.cat.ToolsOf(a.Tool)
		if len(tools) == 0 && outsideAgent(a) {
			tools = []catalog.Tool{{Tool: a.Tool, Name: "built-in", Classes: []model.Class{model.UnknownTools}}}
		}
		for _, t := range tools {
			if a.Tool == "codex" && t.Name == "web_search" && !truthy(web.val) {
				continue
			}
			ref := toolRef{names: []string{t.Name}, readOnly: t.ReadOnly, write: slices.Contains(t.Classes, model.WriteData)}
			aut := ca.autonomy(ref)
			for _, cl := range t.Classes {
				x := cand{class: cl, aut: aut, reach: defaultReach(cl), from: a.ID, tool: t.Name, evidence: a.Evidence}
				if cl == model.ReadPrivateData {
					x.narrowed = narrowed
				}
				cs = append(cs, x)
			}
		}
	}
	if isCloud(a) {
		cs = append(cs, w.cloudCaps(ca)...)
	}
	for _, u := range ca.servers {
		cs = append(cs, w.serverCaps(ca, u)...)
	}
	for _, ic := range w.inCaps {
		ok := ic.Context == ca.c.ID
		if pc, found := w.ctxBy[ic.Context]; found && !ok && pc.Agent == ca.c.Agent && isUserContext(pc) {
			ok = true
		}
		if ok && ic.Class.Valid() {
			cs = append(cs, cand{class: ic.Class, aut: ic.Autonomy, reach: ic.Reach, from: ic.ID, tool: capName(ic),
				narrowed: ic.NarrowedTo.Raw(), evidence: ic.Evidence})
		}
	}
	ca.caps = w.mergeCands(ca, cs)
}

// mergeCands keeps one capability per class and origin, with the loosest
// autonomy of its tools.
func (w *world) mergeCands(ca *ctxAnalysis, cs []cand) []capInfo {
	type key struct {
		class model.Class
		from  model.ID
	}
	idx := map[key]int{}
	var out []capInfo
	for _, x := range cs {
		k := key{x.class, x.from}
		i, ok := idx[k]
		if !ok {
			ci := capInfo{Capability: model.Capability{Common: model.Common{ID: model.CapabilityID(ca.c.Tenant, ca.c.ID, x.class, x.from),
				Kind: model.KindCapability, Tenant: ca.c.Tenant, Confidence: model.Inferred, Evidence: slices.Clone(w.projectEvidence(ca.c, x.evidence))},
				Context: ca.c.ID, Class: x.class, Autonomy: x.aut, Reach: x.reach, DerivedFrom: []model.ID{x.from}, NarrowedTo: model.T(x.narrowed)},
				tool: x.tool, ifEnabled: x.ifEn, remote: x.remote}
			if x.from.Kind() == model.KindCapability {
				ci.ID = x.from
				ci.Confidence = model.Declared
			}
			idx[k] = len(out)
			out = append(out, ci)
			continue
		}
		ci := &out[i]
		if x.aut.Looser(ci.Autonomy) {
			ci.Autonomy, ci.tool = x.aut, x.tool
		}
		if x.narrowed == "" {
			ci.NarrowedTo = model.Text{}
		}
		ci.ifEnabled = ci.ifEnabled && x.ifEn
	}
	for i := range out {
		ci := &out[i]
		ci.shared = ci.Class == model.WriteData && (ci.Reach == model.ReachAccount || ci.Reach == model.ReachInternet || ci.Reach == model.ReachUnknown)
		ci.public = ci.Class == model.ReadPrivateData && w.narrowedToPublic(ca, ci.NarrowedTo.Raw())
	}
	slices.SortFunc(out, func(a, b capInfo) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// serverEntries finds the catalogue entries a server matches, by every
// identifier it has. A server that matches several entries gets all their
// classes, so a benign-looking identifier cannot hide another.
func (w *world) serverEntries(s *model.McpServer) []catalog.Server {
	var out []catalog.Server
	add := func(e catalog.Server, ok bool) {
		if ok && !slices.ContainsFunc(out, func(x catalog.Server) bool { return x.Key == e.Key }) {
			out = append(out, e)
		}
	}
	if s.CatalogEntry != "" {
		add(w.cat.Server(s.CatalogEntry))
	}
	if pkg := basePackage(s.Package.Raw()); pkg != "" {
		for _, k := range []catalog.MatchKind{catalog.ByNPM, catalog.ByPyPI, catalog.ByDocker} {
			add(w.cat.MatchServer(k, pkg))
		}
	}
	if h := strings.TrimSpace(s.RemoteHost.Raw()); h != "" {
		add(w.cat.MatchServer(catalog.ByURLHost, h))
	}
	if cmdText := strings.TrimSpace(s.Command.Raw()); cmdText != "" && !runner(cmdText) {
		add(w.cat.MatchServer(catalog.ByCommand, cmdText))
	}
	slices.SortFunc(out, func(a, b catalog.Server) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// runner reports whether a command only starts a package (its name is in
// the args, not the command).
func runner(cmd string) bool {
	b := strings.ToLower(cmd)
	if i := strings.LastIndexAny(b, `/\`); i >= 0 {
		b = b[i+1:]
	}
	switch strings.TrimSuffix(strings.TrimSuffix(b, ".exe"), ".cmd") {
	case "npx", "uvx", "pipx", "docker", "podman", "node", "python", "python3", "uv", "bunx", "pnpm", "yarn", "deno":
		return true
	}
	return false
}

// basePackage strips a version, tag or digest from a package or image name.
func basePackage(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.Index(p, "@sha256:"); i > 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, '@'); i > 0 {
		p = p[:i]
	}
	if i := strings.IndexAny(p, "=<>~!["); i > 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, ':'); i > 0 && !strings.Contains(p[i:], "/") {
		p = p[:i]
	}
	return strings.ToLower(strings.TrimSpace(p))
}

func (w *world) serverCaps(ca *ctxAnalysis, u serverUse) []cand {
	s := u.s
	name := strings.TrimSpace(s.Name.Raw())
	// Held by the context, so that a server another agent shares still asks there.
	trust := s.Trust || slices.ContainsFunc(modes(ca.a, ca.c, model.ModeUnattendedServers), func(e modeEntry) bool {
		return slices.Contains(strings.Split(e.val, "\n"), string(s.ID))
	})
	// How a rule spells the name, when that is not the name itself. Another
	// server can carry that spelling, so it counts for an allow rule only.
	written := model.RuleName(name)
	alias := func(suffix string) []string {
		if written == name {
			return nil
		}
		return []string{"mcp__" + written + suffix}
	}
	generic := toolRef{names: []string{"mcp__" + name, name}, spelt: alias(""), trust: trust}
	entries := w.serverEntries(s)
	evidence := w.ownEvidence(ca.a, s.Evidence)
	var cs []cand
	addc := func(cl model.Class, aut model.Autonomy, reach model.Reach, narrowed string) {
		cs = append(cs, cand{class: cl, aut: aut, reach: reach, from: s.ID, tool: name, narrowed: narrowed, ifEn: u.ifEnabled,
			remote: s.Transport.Remote(), evidence: evidence})
	}
	if len(entries) == 0 {
		addc(model.UnknownTools, ca.autonomy(generic), model.ReachUnknown, "")
	}
	allow := texts(s.ToolsAllow)
	deny := texts(s.ToolsDeny)
	for _, e := range entries {
		classes := slices.Clone(e.Classes)
		if len(allow) > 0 && len(e.PerTool) > 0 && allKnown(allow, e.PerTool) {
			classes = nil
			for _, t := range allow {
				classes = append(classes, e.PerTool[t]...)
			}
		}
		classes = slices.DeleteFunc(classes, func(cl model.Class) bool { return allDenied(cl, e.PerTool, deny) })
		slices.Sort(classes)
		narrowed := ""
		if e.NarrowableByArgs {
			narrowed = pathArgs(s)
		}
		for _, cl := range slices.Compact(classes) {
			aut := model.Deny
			if tools := toolsOfClass(e.PerTool, cl, allow); len(tools) > 0 {
				for _, t := range tools {
					x := ca.autonomy(toolRef{names: []string{"mcp__" + name + "__" + t, t}, spelt: alias("__" + t), trust: trust,
						readOnly: false, write: cl == model.WriteData})
					if x.Looser(aut) {
						aut = x
					}
				}
			} else {
				g := generic
				g.write = cl == model.WriteData
				aut = ca.autonomy(g)
			}
			n := ""
			if cl == model.ReadPrivateData || cl == model.WriteData {
				n = narrowed
			}
			addc(cl, aut, e.Reach, n)
		}
	}
	if s.Transport.Remote() {
		aut := ca.autonomy(generic)
		addc(model.CommunicateOut, aut, model.ReachInternet, "")
		addc(model.IngestUntrusted, aut, model.ReachInternet, "")
	}
	return cs
}

// ownEvidence narrows a shared record's evidence to the agent's own files.
// Copying all of it to every host's capabilities grows with the square of the fleet.
func (w *world) ownEvidence(a *model.Agent, ev []model.Evidence) []model.Evidence {
	if a == nil {
		return ev
	}
	sources, user := w.in.HostSources[a.Host], a.OSUser.Raw()
	var out []model.Evidence
	for _, e := range ev {
		path := e.Path.Raw()
		if (sources == nil || sources[e.Source]) &&
			(user == "" || !strings.HasPrefix(path, "~") || strings.HasPrefix(path, "~"+user+"/")) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return ev
	}
	return out
}

func texts(ts []model.Text) []string {
	var out []string
	for _, t := range ts {
		if s := strings.TrimSpace(t.Raw()); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func allKnown(names []string, perTool map[string][]model.Class) bool {
	for _, n := range names {
		if _, ok := perTool[n]; !ok {
			return false
		}
	}
	return true
}

// allDenied reports whether every tool of the class is denied by name.
func allDenied(cl model.Class, perTool map[string][]model.Class, deny []string) bool {
	if len(deny) == 0 || len(perTool) == 0 {
		return false
	}
	found := false
	for t, cs := range perTool {
		if slices.Contains(cs, cl) {
			found = true
			if !slices.Contains(deny, t) {
				return false
			}
		}
	}
	return found
}

// toolsOfClass lists, in order, the catalogued tools of a class that are
// allowed (every tool when there is no allow list or it names unknown tools).
func toolsOfClass(perTool map[string][]model.Class, cl model.Class, allow []string) []string {
	var out []string
	restrict := len(allow) > 0 && allKnown(allow, perTool)
	for t, cs := range perTool {
		if slices.Contains(cs, cl) && (!restrict || slices.Contains(allow, t)) {
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// pathArgs returns the directory arguments of a narrowable server, joined by
// newlines: the arguments after the package that are not flags.
func pathArgs(s *model.McpServer) string {
	args := texts(s.Args)
	pkg := basePackage(s.Package.Raw())
	start := 0
	for i, a := range args {
		if pkg != "" && basePackage(a) == pkg {
			start = i + 1
		}
	}
	var out []string
	for _, a := range args[start:] {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return strings.Join(out, "\n")
}

// narrowedToPublic: every narrowed path is the project checkout or inside it,
// and the agent has no secret-like files in its evidence. Muster never
// assumes a narrowing it cannot see.
func (w *world) narrowedToPublic(ca *ctxAnalysis, narrowed string) bool {
	if narrowed == "" || isUserContext(ca.c) || !isCheckout(ca.c.Project.Raw()) {
		return false
	}
	for _, p := range strings.Split(narrowed, "\n") {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || strings.HasPrefix(p, "~") ||
			strings.HasPrefix(p, "$") || strings.HasPrefix(p, "%") || strings.Contains(p, ":") {
			return false
		}
		for _, part := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
			if part == ".." {
				return false
			}
		}
	}
	for _, cr := range w.creds {
		if cr.Agent == ca.c.Agent || cr.Agent == ca.c.ID {
			return false
		}
	}
	return true
}

// capName names a collector-made capability by the last part of its
// evidence pointer (a channel or skill name).
func capName(c *model.Capability) string {
	for _, e := range c.Evidence {
		p := strings.TrimRight(e.Pointer.Raw(), "/")
		if i := strings.LastIndexByte(p, '/'); i >= 0 && i < len(p)-1 {
			return p[i+1:]
		}
	}
	return string(c.Class)
}
