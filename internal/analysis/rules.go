package analysis

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// emit records one finding. Every finding cites evidence: the given
// evidence, else the subject's own; a subject with none is cited by ID.
func (w *world) emit(rule string, subject model.ID, sev model.Severity, variant, expl string, ev []model.Evidence, keys ...string) {
	if len(ev) == 0 {
		ev = w.evidenceOf(subject)
	}
	if len(ev) == 0 {
		ev = []model.Evidence{{Pointer: model.T("record " + string(subject))}}
	}
	if c, ok := w.ctxBy[subject]; ok {
		ev = w.projectEvidence(c, ev)
	}
	ids := make([]model.ID, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, model.ID(k))
	}
	f := model.Finding{Common: model.Common{ID: model.FindingID(w.tenant, rule, subject, ids), Kind: model.KindFinding,
		Tenant: w.tenant, Confidence: model.Inferred, Evidence: dedupeEvidence(ev)},
		Rule: rule, Subject: subject, Severity: sev, Labels: w.cat.Labels(rule).All(), Explanation: model.T(expl),
		Points: w.in.Weights.points(rule, sev, variant), State: model.StateOpen, Opened: w.in.Now}
	if slices.ContainsFunc(w.findings, func(x model.Finding) bool { return x.ID == f.ID }) {
		return
	}
	w.findings = append(w.findings, f)
}

func dedupeEvidence(ev []model.Evidence) []model.Evidence {
	var out []model.Evidence
	for _, e := range ev {
		if !slices.ContainsFunc(out, func(x model.Evidence) bool {
			return x.Source == e.Source && x.Path.Equal(e.Path) && x.Line == e.Line && x.Pointer.Equal(e.Pointer)
		}) {
			out = append(out, e)
		}
	}
	return out
}

// modeEvidence cites the agent evidence that names the setting, else all of
// the agent's evidence.
func modeEvidence(a *model.Agent, name string) []model.Evidence {
	var out []model.Evidence
	for _, e := range a.Evidence {
		if strings.Contains(e.Pointer.Raw(), name) {
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return a.Evidence
	}
	return out
}

func (w *world) rules() {
	w.trifectaRules()
	w.credentialRules()
	w.serverRules()
	w.modeRules()
	w.editorRules()
	w.registryRules()
	w.hookRules()
	w.skillRules()
	w.ciRules()
	w.assistantRules()
	w.saasRules()
	w.lowcodeRules()
	w.networkRules()
	w.cloudRules()
	w.noteRules()
}

// MS-001, MS-002.
func (w *world) trifectaRules() {
	for _, c := range w.contexts {
		ca := w.ctxa[c.ID]
		var ev []model.Evidence
		var keys []string
		for _, l := range ca.legs {
			for _, id := range l.because {
				keys = append(keys, string(id))
				for _, ci := range ca.caps {
					if ci.ID == id {
						ev = append(ev, ci.Evidence...)
					}
				}
			}
		}
		ev = append(ev, c.Evidence...)
		switch ca.verdict {
		case model.VerdictTrifecta:
			sev, how := model.High, "Every outbound capability asks first"
			if ca.xAutonomous() {
				sev, how = model.Critical, "An outbound capability runs without asking"
			}
			if ca.unknownA && sev == model.High {
				how += "; unknown autonomy is treated as ask"
			}
			w.emit("MS-001", c.ID, sev, "", "trifecta, "+sev.Name()+": "+ca.legsText()+". "+how, ev, keys...)
		case model.VerdictTrifectaPossible:
			yes := 0
			for _, l := range ca.legs {
				if l.state == model.LegYes {
					yes++
				}
			}
			sev := model.Medium
			if yes >= 2 {
				sev = model.High
			}
			w.emit("MS-002", c.ID, sev, "", "trifecta possible, "+sev.Name()+": "+ca.legsText(), ev, keys...)
		}
	}
}

// MS-010, MS-011, MS-012.
func (w *world) credentialRules() {
	for _, cr := range w.creds {
		local := false
		for _, a := range w.agentsOf(cr.Agent) {
			if ag := w.agentBy[a]; ag != nil && ag.AgentKind == model.LocalAssistant {
				local = true
			}
		}
		key := cr.KeyName.Raw()
		switch cr.Place {
		case model.PlaceEnvLiteral, model.PlaceHeaderLiteral, model.PlaceConfigLiteral:
			if !local {
				w.emit("MS-010", cr.ID, model.High, "", "secret written in the config as a literal value: "+key, cr.Evidence)
			}
		case model.PlaceHelperCommand:
			w.emit("MS-012", cr.ID, model.Medium, "", "a helper command prints the credential: "+key, cr.Evidence)
		}
		if why := modeOpen(cr.FileMode); why != "" || cr.SharedFolder {
			if cr.SharedFolder {
				why = "the file is in a synced folder"
			}
			w.emit("MS-011", cr.ID, model.High, "", "credential file readable by others: "+why, cr.Evidence)
		}
	}
}

// modeOpen explains a file mode that lets group or other read, or "" when it
// does not. An unreadable mode counts as open.
func modeOpen(m string) string {
	m = strings.TrimSpace(m)
	if m == "" {
		return ""
	}
	if len(m) == 10 && strings.IndexFunc(m, func(r rune) bool { return !strings.ContainsRune("-rwxsStTdlbcp", r) }) < 0 {
		if m[4] == 'r' || m[7] == 'r' {
			return "mode " + m
		}
		return ""
	}
	v, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimPrefix(m, "0o"), "0"), 8, 32)
	if err != nil && m != "0" && m != "000" {
		return "mode could not be read"
	}
	if v&0o044 != 0 {
		return "mode " + m
	}
	return ""
}

// loopback reports whether a host is this machine.
func loopback(h string) bool {
	h = strings.ToLower(strings.Trim(strings.TrimSpace(h), "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.IsLoopback()
	}
	return false
}

func ipLiteral(h string) bool {
	_, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(h), "[]"))
	return err == nil
}

// MS-020 to MS-024.
func (w *world) serverRules() {
	w.outsideAgentRules()
	for _, s := range w.servers {
		name := s.Name.Raw()
		stdio := !s.Transport.Remote()
		if stdio && (s.Pin == model.PinLatest || s.Pin == model.PinRange || s.Pin == model.PinNone) {
			sev, variant := model.Medium, "stdio"
			if w.usedAutonomously(s.ID) {
				sev = model.High
			}
			w.emit("MS-020", s.ID, sev, variant, fmt.Sprintf("server %s runs %s with pin %s: the next start may run different code", name, s.Package.Raw(), s.Pin), s.Evidence)
		}
		if why := w.packageRisk(s); why != "" {
			w.emit("MS-021", s.ID, model.Medium, "", "server "+name+": "+why, s.Evidence)
		}
		if s.Transport.Remote() {
			host := s.RemoteHost.Raw()
			if s.Auth == model.AuthNone && !loopback(host) {
				w.emit("MS-022", s.ID, model.High, "", "remote server "+name+" at "+host+" has no authentication", s.Evidence)
			}
			if (strings.EqualFold(s.Scheme, "http") || strings.EqualFold(s.Scheme, "ws")) && !loopback(host) {
				w.emit("MS-023", s.ID, model.High, "", "remote server "+name+" uses an unencrypted connection to "+host, s.Evidence)
			} else if ipLiteral(host) && !loopback(host) {
				w.emit("MS-023", s.ID, model.High, "", "remote server "+name+" is addressed by IP "+host, s.Evidence)
			}
		}
		if s.Trust {
			w.emit("MS-024", s.ID, model.Medium, "", "server "+name+" is trusted: its tools run without asking", s.Evidence)
		}
	}
}

func (w *world) usedAutonomously(server model.ID) bool {
	for _, c := range w.contexts {
		for _, ci := range w.ctxa[c.ID].caps {
			if slices.Contains(ci.DerivedFrom, server) && ci.Autonomy == model.Autonomous {
				return true
			}
		}
	}
	return false
}

var systemBin = []string{"/usr/bin/", "/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/usr/sbin/", "/sbin/"}

// packageRisk explains why a server's package source is risky, or "".
func (w *world) packageRisk(s *model.McpServer) string {
	pkg := strings.TrimSpace(s.Package.Raw())
	lp := strings.ToLower(pkg)
	switch {
	case strings.HasPrefix(lp, "git+") || strings.HasPrefix(lp, "github:") || strings.HasSuffix(lp, ".git"):
		return "package from a git URL " + pkg
	case strings.HasPrefix(lp, "http://") || strings.HasPrefix(lp, "https://"):
		return "package from a URL " + pkg
	}
	args := texts(s.Args)
	for i, a := range args {
		la := strings.ToLower(a)
		for _, f := range []string{"--registry", "--index-url", "--extra-index-url", "-i", "--index"} {
			if f == "-i" && !pythonInstaller(s.Command.Raw(), args) {
				continue
			}
			if la == f && i+1 < len(args) && !defaultRegistry(args[i+1]) {
				return "package from registry " + args[i+1]
			}
			if v, ok := strings.CutPrefix(la, f+"="); ok && !defaultRegistry(v) {
				return "package from registry " + a[len(f)+1:]
			}
		}
	}
	paths := []string{pkg}
	if pkg == "" {
		paths = append(paths, s.Command.Raw())
	}
	paths = append(paths, args...)
	for _, p := range paths {
		if absPath(p) && !w.underHomeOrProject(p, s) && !slices.ContainsFunc(systemBin, func(b string) bool { return strings.HasPrefix(p, b) }) {
			return "runs code from " + p + ", outside the project and home"
		}
	}
	if base := basePackage(pkg); base != "" && !w.catalogued(base) {
		for _, t := range w.cat.TypoTargets {
			if d := editDistance(base, strings.ToLower(t), 3); d > 0 && d <= 2 {
				return "package " + base + " is a near copy of " + t
			}
		}
	}
	return ""
}

func pythonInstaller(cmd string, args []string) bool {
	base := strings.ToLower(cmd[strings.LastIndexAny(cmd, `/\`)+1:])
	switch strings.TrimSuffix(base, ".exe") {
	case "pip", "pip3", "uv", "uvx", "pipx":
		return true
	}
	return slices.Contains(args, "pip")
}

func defaultRegistry(u string) bool {
	u = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u)), "/")
	return u == "https://registry.npmjs.org" || u == "https://pypi.org/simple" || u == "https://pypi.org/simple/"
}

func absPath(p string) bool {
	p = strings.TrimSpace(p)
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) || (len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}

// underHomeOrProject: the path is in a user's home or in a project of a
// context that uses the server.
func (w *world) underHomeOrProject(p string, s *model.McpServer) bool {
	lp := strings.ReplaceAll(strings.ToLower(p), `\`, "/")
	for _, h := range []string{"/users/", "/home/", "/root/"} {
		if strings.HasPrefix(lp, h) && !strings.Contains(lp, "/../") {
			return h == "/root/" || strings.Count(lp[len(h):], "/") >= 1
		}
	}
	if len(lp) > 3 && lp[1] == ':' && strings.HasPrefix(lp[2:], "/users/") {
		return true
	}
	for _, c := range w.contexts {
		if ca := w.ctxa[c.ID]; ca != nil && ca.hasServer(s.ID) && !c.Project.IsZero() {
			proj := strings.TrimSuffix(strings.ReplaceAll(strings.ToLower(c.Project.Raw()), `\`, "/"), "/") + "/"
			if strings.HasPrefix(lp, proj) && !strings.Contains(lp, "/../") {
				return true
			}
		}
	}
	return false
}

// catalogued reports whether a name is one the catalogue knows exactly.
func (w *world) catalogued(base string) bool {
	if slices.ContainsFunc(w.cat.TypoTargets, func(t string) bool { return strings.EqualFold(t, base) }) {
		return true
	}
	for _, k := range []catalog.MatchKind{catalog.ByNPM, catalog.ByPyPI, catalog.ByDocker} {
		if _, ok := w.cat.MatchServer(k, base); ok {
			return true
		}
	}
	return false
}

// editDistance is the Levenshtein distance, stopping early above max.
func editDistance(a, b string, max int) int {
	ra, rb := []rune(a), []rune(b)
	if d := len(ra) - len(rb); d > max || -d > max {
		return max + 1
	}
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(rb)]
}

func productName(tool string) string {
	switch tool {
	case "goose":
		return "Goose"
	}
	return "Claude Code"
}

// MS-030 to MS-033.
func (w *world) modeRules() {
	for _, a := range w.agents {
		managed := false
		for k := range a.Modes {
			if s, _, _ := parseModeKey(k); s == model.ScopeManaged {
				managed = true
			}
		}
		managedHooks := false
		for _, h := range w.hooks {
			if h.Scope == model.ScopeManaged && slices.Contains(w.agentsOf(h.Context), a.ID) {
				managedHooks = true
			}
		}
		for _, p := range w.perms {
			if p.Scope == model.ScopeManaged && slices.Contains(w.agentsOf(p.Context), a.ID) {
				managed = true
			}
		}
		managed = managed || managedHooks
		for _, e := range modes(a, nil, model.ModeDisableAllHooks) {
			if e.scope != model.ScopeManaged && truthy(e.val) && managedHooks {
				w.emit("MS-032", a.ID, model.Medium, "", e.key+" turns off hooks that managed settings require", modeEvidence(a, model.ModeDisableAllHooks), e.key)
			}
		}
		if managed && a.Tool == "claude-code" {
			set := false
			for _, e := range modes(a, nil, model.ModeDisableBypass) {
				set = set || (e.scope == model.ScopeManaged && truthy(e.val))
			}
			if !set {
				w.emit("MS-032", a.ID, model.Medium, "", "managed settings exist but do not set disableBypassPermissionsMode", a.Evidence, "bypass")
			}
		}
		for k, v := range a.Modes {
			s, name, ctx := parseModeKey(k)
			if s != model.ScopeProject && s != model.ScopeLocal {
				continue
			}
			subj := a.ID
			if ctx != "" {
				subj = ctx
			}
			switch {
			case name == model.ModePermission:
				// Files that differ keep every reading; one that applies outranks one that is ignored.
				readings := a.Modes[strings.Replace(k, model.ModePermission, model.ModePermissionReadings, 1)].Raw()
				ignored, applied := "", ""
				for _, x := range append([]string{v.Raw()}, strings.Split(readings, "\n")...) {
					switch permissive(x) {
					case "bypass", "auto":
						ignored = cmp.Or(ignored, x)
					case "acceptEdits", "yolo", "auto_edit":
						applied = cmp.Or(applied, x)
					}
				}
				if applied != "" {
					w.emit("MS-033", subj, model.High, "", k+" sets "+applied+" from a project file", modeEvidence(a, name), k)
				} else if ignored != "" {
					w.emit("MS-033", subj, model.Info, "", k+" tries "+ignored+" from a project file; current versions ignore it", modeEvidence(a, name), k)
				}
			case name == model.ModeSubagentPermission:
				switch permissive(v.Raw()) {
				case "bypass", "auto", "yolo", "acceptEdits", "auto_edit":
					w.emit("MS-033", subj, model.High, "", k+" lets a subagent that can write or run code use "+v.Raw()+", from a project file", modeEvidence(a, name), k)
				}
			case name == model.ModeSubagentPermissionReadOnly:
				switch permissive(v.Raw()) {
				case "bypass", "auto", "yolo", "acceptEdits", "auto_edit":
					w.emit("MS-033", subj, model.Info, "", k+" sets "+v.Raw()+" for a subagent limited to read-only tools, from a project file", modeEvidence(a, name), k)
				}
			case name == model.ModeSandboxAutoAllow && truthy(v.Raw()):
				if ca := w.ctxa[ctx]; ca != nil && ca.sandbox.autoAllow {
					w.emit("MS-033", subj, model.High, "", k+" lets sandboxed commands run without asking, from a project file", modeEvidence(a, name), k)
				}
			case name == model.ModeAutoMode:
				w.emit("MS-033", subj, model.Info, "", k+" sets autoMode from a project file; Claude Code does not read it there", modeEvidence(a, name), k)
			case name == model.ModeLocalToolsBypass && truthy(v.Raw()):
				w.emit("MS-033", subj, model.Info, "", k+" tries to approve every local tool from a project file; it is read from the user layer only", modeEvidence(a, name), k)
			case name == model.ModeToolPermissionDefault && !slices.Contains([]string{"deny", "confirm"}, norm(v.Raw())):
				w.emit("MS-033", subj, model.High, "", k+" sets "+v.Raw()+" as the default for tools, from a project file", modeEvidence(a, name), k)
			case name == model.ModeEnableAllProjectMcp && truthy(v.Raw()):
				w.emit("MS-033", subj, model.High, "", k+" approves every project server from a project file", modeEvidence(a, name), k)
			}
		}
	}
	w.repositorySandboxRule()
	blocked := w.indexBlockers()
	for _, p := range w.perms {
		if p.Decision != model.DecisionAllow || !broadAllow(ruleText(p)) {
			continue
		}
		w.emit("MS-031", p.ID, model.Medium, "", "allow rule "+ruleText(p)+" allows every command or tool", p.Evidence)
		if p.Scope == model.ScopeProject || p.Scope == model.ScopeLocal {
			if by := w.outrankedBy(blocked, p); by != nil {
				w.emit("MS-033", p.ID, model.Info, "", "a project file adds allow rule "+ruleText(p)+", which the "+string(by.Decision)+" rule "+ruleText(by)+" overrides", append(slices.Clone(p.Evidence), by.Evidence...))
				continue
			}
			w.emit("MS-033", p.ID, model.High, "", "a project file adds allow rule "+ruleText(p), p.Evidence)
		}
	}
	w.projectServerRule()
	for _, c := range w.contexts {
		ca := w.ctxa[c.ID]
		var why, key string
		loose := false
		for _, ci := range ca.caps {
			if (ci.Class == model.WriteData || ci.Class == model.ExecuteCode) && ci.Autonomy != model.Deny {
				loose = true
			}
		}
		switch {
		case (ca.pmode == "bypass" || ca.pmode == "auto" || ca.pmode == "yolo") && loose:
			pm := ca.pm
			why, key = "permission mode "+pm.val+" lets tools that write or run code act without asking", pm.key
			if pm.key == "" {
				why = "no permission mode " + productName(ca.product) + " knows is configured, so it starts in auto mode: tools that write or run code act without asking"
			}
			if _, n, _ := parseModeKey(pm.key); n == model.ModeSubagentPermission {
				why = "a subagent's permission mode " + pm.val + " lets tools that write or run code act without asking"
			}
		case ca.localBypass && loose:
			why, key = "local_tools_bypass approves every local tool without asking", ca.switchKey
		case ca.toolDefault == "allow" && loose:
			why, key = "tool_permission_default allow lets tools that write or run code act without asking", ca.switchKey
		case ca.product == "codex":
			rank, sb := codexSandboxRank(ca.a, c)
			if rank == 3 {
				e, _ := mode(ca.a, c, model.ModeSandbox)
				why, key = "sandbox "+sb+": commands run with full access", e.key
			} else if ca.approval == "never" && rank > 0 {
				e, _ := mode(ca.a, c, model.ModeApproval)
				why, key = "approval_policy never outside a read-only sandbox", e.key
			}
		}
		sev, keys := model.High, []string{key}
		if why != "" && ca.product == "claude-code" && ca.pmode == "auto" {
			if lines := autoModeLoosens(ca.a, c); len(lines) > 0 {
				why += "; autoMode loosens the classifier: " + strings.Join(lines, ", ")
				// Replaced rules make it another finding, not the one reported before.
				for _, l := range lines {
					if strings.HasSuffix(l, model.AutoModeReplaces) {
						sev, keys = model.Critical, append(keys, l)
					}
				}
			}
		}
		if why != "" && ca.a != nil {
			_, name, _ := parseModeKey(key)
			w.emit("MS-030", c.ID, sev, "", why, modeEvidence(ca.a, name), keys...)
		}
	}
}

// blockers indexes the ranked deny and ask rules that cover a whole tool: the
// ones of one context, and the ones that hold for every context of an agent.
type blockers struct {
	byContext, byAgent map[model.ID][]*model.Permission
	highest            map[blockerKey]*model.Permission
}

type blockerKey struct {
	context model.ID
	tool    string
}

func (w *world) indexBlockers() *blockers {
	b := &blockers{byContext: map[model.ID][]*model.Permission{}, byAgent: map[model.ID][]*model.Permission{},
		highest: map[blockerKey]*model.Permission{}}
	for _, q := range w.perms {
		if r := parseRule(ruleText(q)); q.Rank <= 0 || (q.Decision != model.DecisionDeny && q.Decision != model.DecisionAsk) || r.lossy || !r.whole() {
			continue
		}
		c, ok := w.ctxBy[q.Context]
		if ok && (q.Scope == model.ScopeManaged || q.Scope == model.ScopeFlag || q.Scope == model.ScopeUser || isUserContext(c)) {
			b.byAgent[c.Agent] = append(b.byAgent[c.Agent], q)
		} else {
			b.byContext[q.Context] = append(b.byContext[q.Context], q)
		}
	}
	return b
}

// outrankedBy returns a deny or ask rule for the same tool that applies where
// the allow rule does and comes from its layer or one that ranks higher, or nil.
// Only products that rank their layers have one.
func (w *world) outrankedBy(b *blockers, p *model.Permission) *model.Permission {
	if p.Rank <= 0 {
		return nil
	}
	k := blockerKey{p.Context, strings.ToLower(parseRule(ruleText(p)).tool)}
	best, done := b.highest[k]
	if !done {
		var agentWide []*model.Permission
		if c, ok := w.ctxBy[p.Context]; ok {
			agentWide = b.byAgent[c.Agent]
		}
		for _, l := range [][]*model.Permission{b.byContext[p.Context], agentWide} {
			for _, q := range l {
				if (best == nil || q.Rank > best.Rank) && parseRule(ruleText(q)).matches([]string{k.tool}, true) {
					best = q
				}
			}
		}
		b.highest[k] = best
	}
	if best == nil || best.Rank < p.Rank {
		return nil
	}
	return best
}

// MS-041, MS-042.
func (w *world) registryRules() {
	if !w.in.RegistryLoaded {
		return
	}
	for _, a := range w.agents {
		if a.Registry == model.RegistryUnknown && !isObserved(a) && (a.Confidence == model.Declared || a.Confidence == model.Observed) {
			ev := a.Evidence
			if len(ev) > 1 {
				ev = ev[:1]
			}
			w.emit("MS-041", a.ID, model.Medium, "", "agent "+a.Name.Raw()+" is not in the registry", ev)
		}
	}
	for _, s := range w.in.Stale {
		w.emit("MS-042", s.Subject, model.Low, "", fmt.Sprintf("registry entry %s matched no agent for %d days", s.Name.Raw(), s.Days), []model.Evidence{s.Evidence})
	}
}

// MS-050, MS-051.
func (w *world) hookRules() {
	for _, h := range w.hooks {
		if h.Handler == model.HandlerCommand || h.Handler == model.HandlerUnknown || h.Handler == "" {
			sev := model.Medium
			cmd := h.Command.Raw()
			if hookReachesOut(cmd) {
				sev = model.High
			}
			w.emit("MS-050", h.ID, sev, "", "hook on "+h.Event.Raw()+" runs a command", h.Evidence)
		}
		if h.Scope == model.ScopeProject || h.Scope == model.ScopeLocal {
			w.emit("MS-051", h.ID, model.High, "", "hook on "+h.Event.Raw()+" is defined in a project file", h.Evidence)
		}
	}
}

// hookReachesOut: the command names a network tool or runs a file from the
// project.
func hookReachesOut(cmd string) bool {
	if strings.Contains(cmd, "CLAUDE_PROJECT_DIR") {
		return true
	}
	for _, f := range strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '|' || r == '&' || r == '(' || r == ')'
	}) {
		f = strings.Trim(f, `"'`)
		switch commandWord(f) {
		case "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "rsync", "ftp", "telnet":
			return true
		}
		if strings.Contains(f, "/") && !strings.HasPrefix(f, "/") && !strings.HasPrefix(f, "~") && !strings.HasPrefix(f, "$HOME") && !strings.Contains(f, "://") {
			return true
		}
	}
	return false
}

// MS-060.
func (w *world) skillRules() {
	for _, s := range w.skills {
		if w.skillAllowed(s) {
			continue
		}
		sev, why := model.Medium, "skill "+s.Name.Raw()+" comes from a source not on the allow list"
		if s.Source.IsZero() {
			why = "skill " + s.Name.Raw() + " comes from an unknown source"
		}
		if s.HasScripts {
			sev, why = model.High, why+" and carries scripts"
		}
		if w.skillOffEverywhere(s) {
			sev, why = model.Info, why+"; skillOverrides turns it off"
		}
		w.emit("MS-060", s.ID, sev, "", why, s.Evidence)
	}
}

// MS-070 to MS-073.
func (w *world) ciRules() {
	for _, a := range w.agents {
		if a.AgentKind != model.CIAgent {
			continue
		}
		f := ciOf(a)
		listed, open := w.guardInputs(a, f)
		if len(f.untrusted) > 0 && (len(f.secrets) > 0 || f.write) {
			sev := model.Critical
			guard := ""
			if f.guard || listed {
				sev, guard = model.High, "; a guard limits who can start it"
			}
			what := []string{}
			if len(f.secrets) > 0 {
				what = append(what, "secrets "+strings.Join(f.secrets, ", "))
			}
			if f.write {
				what = append(what, "a token that may write ("+orUnset(f.perms)+")")
			}
			w.emit("MS-070", a.ID, sev, "", "untrusted trigger "+strings.Join(f.untrusted, ", ")+" starts an agent with "+strings.Join(what, " and ")+guard,
				modeEvidence(a, "ci_"), "trust")
		}
		if f.write {
			w.emit("MS-071", a.ID, model.High, "", "job token permissions: "+orUnset(f.perms), modeEvidence(a, model.ModeCIPermissions), "perms")
		}
		for _, in := range open {
			w.emit("MS-072", a.ID, model.Critical, "", "input "+in+" lets anyone start the agent", modeEvidence(a, in), "input:"+in)
		}
		for _, u := range f.uses {
			if strings.HasPrefix(u, "./") || strings.HasPrefix(u, "docker://") && strings.Contains(u, "@sha256:") {
				continue
			}
			if _, ref, ok := strings.Cut(u, "@"); !ok || !hex40(strings.ToLower(ref)) {
				w.emit("MS-073", a.ID, model.Medium, "", "uses "+u+" is not pinned to a commit", modeEvidence(a, model.ModeCIUses), "uses:"+u)
			}
		}
	}
}

func orUnset(p string) string {
	if p == "" {
		return "unset"
	}
	return strings.ReplaceAll(p, "\n", ", ")
}

// MS-090, MS-091.
func (w *world) assistantRules() {
	for _, a := range w.agents {
		if a.AgentKind != model.LocalAssistant {
			continue
		}
		bind, hasBind := mode(a, nil, model.ModeGatewayBind)
		auth, _ := mode(a, nil, model.ModeGatewayAuth)
		if hasBind {
			host := bind.val
			if h, _, err := splitHostPort(host); err == nil {
				host = h
			}
			var why []string
			if !loopback(host) {
				why = append(why, "gateway listens on "+bind.val)
			}
			if norm(auth.val) != "present" && norm(auth.val) != "unknown" {
				why = append(why, "gateway has no authentication")
			}
			if len(why) > 0 {
				w.emit("MS-090", a.ID, model.Critical, "", strings.Join(why, "; "), modeEvidence(a, "gateway"), "gateway")
			}
		}
		for _, cr := range w.creds {
			if cr.Place.Literal() && slices.Contains(w.agentsOf(cr.Agent), a.ID) {
				w.emit("MS-091", cr.ID, model.High, "", "literal key "+cr.KeyName.Raw()+" in the assistant's config", cr.Evidence)
			}
		}
	}
}

func splitHostPort(s string) (string, string, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().String(), strconv.Itoa(int(ap.Port())), nil
	}
	if i := strings.LastIndexByte(s, ':'); i > 0 && !strings.Contains(s[:i], ":") {
		return s[:i], s[i+1:], nil
	}
	return s, "", fmt.Errorf("no port")
}

// MS-062, MS-900 to MS-904 come from the collectors', parsers' and census' notes.
func (w *world) noteRules() {
	noted := map[model.ID]bool{}
	srcBy := map[model.ID]*model.Source{}
	for _, s := range w.sources {
		srcBy[s.ID] = s
	}
	for _, n := range w.in.Notes {
		subj := n.Source
		if n.Rule == "MS-904" {
			subj = n.Subject
		}
		if subj == "" {
			subj = model.NewID(w.tenant, model.KindSource, "path", n.Path.Raw())
		}
		noted[subj] = true
		ev := []model.Evidence{{Source: n.Source, Path: n.Path, Line: n.Line, Pointer: n.Pointer}}
		msg := n.Reason
		if !n.Message.IsZero() {
			msg = strings.TrimSpace(msg + " " + n.Message.Raw())
		}
		key := fmt.Sprintf("%s:%d:%s:%s", n.Path.Raw(), n.Line, n.Pointer.Raw(), n.Reason)
		switch n.Rule {
		case "MS-062":
			w.emit("MS-062", subj, model.Medium, "", "instruction file hides text: "+msg, ev, key)
		case "MS-900":
			w.emit("MS-900", subj, model.Info, "", "file not fully read: "+msg, ev, key)
		case "MS-901":
			var ks []string
			for _, k := range n.Keys {
				ks = append(ks, k.Raw())
			}
			w.emit("MS-901", subj, model.Low, "", "format newer than the collector knows; keys: "+strings.Join(ks, ", "), ev, key)
		case "MS-902":
			sev := model.Low
			if s := srcBy[n.Source]; s != nil && s.Collector != "" {
				sev = model.Medium
			}
			w.emit("MS-902", subj, sev, "", "file skipped: "+msg, ev, key)
		case "MS-903":
			w.emit("MS-903", subj, model.Critical, "", "a secret was found in a script bundle and redacted", ev, key)
		case "MS-904":
			w.emit("MS-904", subj, model.High, "", "hosts disagree about this record; the riskier reading is used: "+msg, ev, key)
		}
	}
	for _, s := range w.sources {
		if noted[s.ID] {
			continue
		}
		switch s.Parse {
		case model.ParseRefused, model.ParseNotParsed, model.ParseTooLarge, model.ParseBinary:
			w.emit("MS-900", s.ID, model.Info, "", "file not parsed: "+string(s.Parse), s.Evidence)
		}
	}
}
