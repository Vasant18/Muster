package analysis

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// editorTools are the editors whose layers and approval lists the rules below
// read (docs/architecture/editors.md).
var editorTools = map[string]bool{"windsurf": true, "cline": true, "roo": true, "continue": true, "goose": true, "zed": true, "jetbrains-ai": true}

// preApprovedLimit is the number of tools a collector reads from one list.
const preApprovedLimit = 1000

func (w *world) editorRules() {
	w.serverWideRules()
	w.preApprovedRules()
	w.galleryRules()
}

// clip shortens a name taken from a file for an explanation, and says so.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + " (cut)"
}

// serverWideRules is MS-024 for an allow rule that covers a whole server or
// every server: mcp__<server>__*, mcp__<server>, mcp__*, or Zed's colon forms.
func (w *world) serverWideRules() {
	for _, p := range w.perms {
		if p.Decision != model.DecisionAllow {
			continue
		}
		r := parseRule(ruleText(p))
		rest, ok := strings.CutPrefix(r.tool, "mcp__")
		if !ok || !r.whole() {
			continue
		}
		server, tool, hasTool := strings.Cut(rest, "__")
		wide := rest == "*" || !hasTool && server != "" && !strings.Contains(server, "*") ||
			hasTool && tool == "*" && server != "" && !strings.Contains(server, "*")
		if !wide || !slices.ContainsFunc(w.agentsOf(p.Context), func(id model.ID) bool { return w.agentBy[id] != nil && editorTools[w.agentBy[id].Tool] }) {
			continue
		}
		what := "every tool of server " + server
		if rest == "*" {
			what = "every tool of every server"
		}
		w.emit("MS-024", p.ID, model.Medium, "", "allow rule "+ruleText(p)+" lets "+what+" run without asking", p.Evidence)
	}
}

type approvalKey struct {
	agent  model.ID
	server string
	scope  model.Scope
	ctx    model.ID
}

type approval struct {
	perm *model.Permission
	tool string
}

// maxServerName bounds the search for a declared server name inside a rule.
const maxServerName = 1024

// agentServers indexes an agent's declared servers by lower case name.
type agentServers struct {
	byName  map[string][]*model.McpServer
	live    map[string]bool // some context that declares it leaves it on or does not say
	longest int
}

// serversOfAgent reads the agent's contexts once: hostile files hold many
// servers and many rules, so no rule may rescan them.
func (w *world) serversOfAgent(a *model.Agent) *agentServers {
	out := &agentServers{byName: map[string][]*model.McpServer{}, live: map[string]bool{}}
	seen := map[*model.McpServer]bool{}
	spelt := map[string][]*model.McpServer{}
	on := map[string]bool{}
	for _, c := range w.ctxOf[a.ID] {
		state, _ := mode(a, c, model.ModeMcpState)
		known := norm(state.val) == "known"
		active := idSet(c.ActiveServers)
		for _, id := range slices.Concat(c.Servers, c.ActiveServers) {
			for _, s := range w.srvBy[id] {
				name := strings.ToLower(s.Name.Raw())
				if !seen[s] {
					seen[s] = true
					out.byName[name] = append(out.byName[name], s)
					// A rule may spell the name without what it cannot hold.
					if alias := model.RuleName(name); alias != name {
						spelt[alias] = append(spelt[alias], s)
					}
					out.longest = max(out.longest, min(len(s.Name.Raw()), maxServerName))
				}
				if !known || active[id] {
					out.live[name] = true
				}
				if alias := model.RuleName(name); alias != name && out.live[name] {
					on[alias] = true
				}
			}
		}
	}
	for alias, servers := range spelt {
		if out.byName[alias] == nil {
			out.byName[alias], out.live[alias] = servers, on[alias]
		}
	}
	return out
}

func idSet(ids []model.ID) map[model.ID]bool {
	out := make(map[model.ID]bool, len(ids))
	for _, id := range ids {
		out[id] = true
	}
	return out
}

// serverTool splits an mcp__<server>__<tool> rule into the server name and the
// tool. The server is a name some context of the agent declares when one
// fits, else what lies before the first "__".
func serverTool(rest string, declared *agentServers) (server, tool string, ok bool) {
	for i := 1; i <= declared.longest && i+2 < len(rest); i++ {
		if rest[i] == '_' && rest[i+1] == '_' && declared.byName[strings.ToLower(rest[:i])] != nil {
			return rest[:i], rest[i+2:], true
		}
	}
	server, tool, ok = strings.Cut(rest, "__")
	return server, tool, ok && server != "" && tool != ""
}

// MS-025: the tools of an MCP server that an editor runs without asking.
func (w *world) preApprovedRules() {
	groups := map[approvalKey][]approval{}
	servers := map[model.ID]*agentServers{}
	for _, p := range w.perms {
		if p.Decision != model.DecisionAllow {
			continue
		}
		rest, ok := strings.CutPrefix(parseRule(ruleText(p)).tool, "mcp__")
		if !ok {
			continue
		}
		for _, id := range w.agentsOf(p.Context) {
			a := w.agentBy[id]
			if a == nil || !editorTools[a.Tool] {
				continue
			}
			if servers[id] == nil {
				servers[id] = w.serversOfAgent(a)
			}
			server, tool, ok := serverTool(rest, servers[id])
			if !ok {
				continue
			}
			k := approvalKey{id, strings.ToLower(server), p.Scope, p.Context}
			groups[k] = append(groups[k], approval{p, tool})
		}
	}
	keys := make([]approvalKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(x, y approvalKey) int {
		return cmp.Or(cmp.Compare(x.agent, y.agent), cmp.Compare(x.server, y.server), cmp.Compare(x.scope, y.scope), cmp.Compare(x.ctx, y.ctx))
	})
	for _, k := range keys {
		w.preApproved(k, servers[k.agent], groups[k])
	}
}

func readOnlyClasses(cs []model.Class) bool {
	return !slices.ContainsFunc(cs, func(c model.Class) bool { return c != model.ReadPrivateData })
}

func (w *world) preApproved(k approvalKey, declared *agentServers, ps []approval) {
	a := w.agentBy[k.agent]
	servers := declared.byName[k.server]
	if len(servers) > 0 && !declared.live[k.server] {
		return
	}
	var classes []model.Class
	perTool := map[string][]model.Class{}
	// every: no server of this name is outside the catalogue, so a known one
	// does not vouch for an unknown one.
	known, every, remote := false, true, false
	for _, s := range servers {
		remote = remote || s.Transport.Remote()
		entries := w.serverEntries(s)
		every = every && len(entries) > 0
		for _, e := range entries {
			known = true
			classes = append(classes, e.Classes...)
			for t, cs := range e.PerTool {
				perTool[t] = append(perTool[t], cs...)
			}
		}
	}
	if known && every && readOnlyClasses(classes) {
		return
	}
	slices.SortFunc(ps, func(x, y approval) int { return cmp.Compare(x.perm.ID, y.perm.ID) })
	var tools []string
	seen := map[string]bool{}
	wildcard, allRead := false, true
	for _, p := range ps {
		if strings.HasSuffix(p.tool, "*") {
			wildcard = true
		}
		if cs, ok := perTool[p.tool]; !ok || !readOnlyClasses(cs) {
			allRead = false
		}
		if !seen[p.tool] {
			seen[p.tool] = true
			tools = append(tools, p.tool)
		}
	}
	if allRead && every {
		return
	}
	slices.Sort(tools)
	over := len(tools) > preApprovedLimit
	sev := model.Medium
	if remote {
		classes = append(classes, model.CommunicateOut)
	}
	if (wildcard || over) && slices.ContainsFunc(classes, func(c model.Class) bool {
		return c == model.ExecuteCode || c == model.WriteData || c == model.CommunicateOut
	}) {
		sev = model.High
	}
	shown := slices.Clone(tools)
	if len(shown) > 5 {
		shown = shown[:5]
	}
	for i := range shown {
		shown[i] = clip(shown[i], 80)
	}
	what := fmt.Sprintf("%d tools", len(tools))
	if len(tools) == 1 {
		what = "1 tool"
	}
	expl := fmt.Sprintf("the %s layer of %s lets %s of server %s run without asking: %s", k.scope, a.Tool, what, clip(k.server, 80), strings.Join(shown, ", "))
	if len(tools) > len(shown) {
		expl += fmt.Sprintf(" and %d more", len(tools)-len(shown))
	}
	if wildcard {
		expl += "; a pattern covers every tool the server adds"
	}
	var ev []model.Evidence
	for i, p := range ps {
		if i < 5 {
			ev = append(ev, p.perm.Evidence...)
		}
	}
	for i, s := range servers {
		if i < 5 {
			ev = append(ev, w.ownEvidence(a, s.Evidence)...)
		}
	}
	w.emit("MS-025", ps[0].perm.ID, sev, "", expl, ev, k.server)
}

// galleryHost is the host part of an allow-list entry or a URL.
func galleryHost(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexAny(v, "/?#"); i >= 0 {
		v = v[:i]
	}
	if i := strings.LastIndexByte(v, '@'); i >= 0 {
		v = v[i+1:]
	}
	if i := strings.LastIndexByte(v, ':'); i > 0 && strings.Trim(v[i+1:], "0123456789") == "" {
		v = v[:i]
	}
	return strings.TrimSuffix(v, ".")
}

// MS-064: an extension gallery that is not the product's own and not on the
// policy's allow list. A managed value is the organization's choice.
func (w *world) galleryRules() {
	allowed := map[string]bool{}
	for _, l := range [][]string{w.cat.SkillSourcesAllowed, w.in.SkillSourcesAllowed} {
		for _, e := range l {
			allowed[galleryHost(e)] = true
		}
	}
	for _, a := range w.agents {
		if !slices.ContainsFunc(w.cat.GalleryHosts, func(g catalog.GalleryHosts) bool { return g.Tool == a.Tool }) {
			continue
		}
		for _, e := range modes(a, nil, model.ModeExtensionGallery) {
			if e.scope != model.ScopeUser && e.scope != model.ScopeProject && e.scope != model.ScopeLocal {
				continue
			}
			var bad []string
			for _, line := range strings.Split(e.val, "\n") {
				f := strings.Fields(line)
				if len(f) == 0 {
					continue
				}
				host := ""
				if len(f) > 1 && f[1] != "?" {
					host = f[1]
				}
				if host != "" && (w.cat.GalleryHost(a.Tool, host) || allowed[galleryHost(host)]) {
					continue
				}
				if host == "" {
					host = "a host that could not be read"
				}
				bad = append(bad, clip(f[0], 80)+" ("+clip(host, 120)+")")
			}
			if len(bad) == 0 {
				continue
			}
			more := ""
			if len(bad) > 5 {
				more, bad = fmt.Sprintf(" and %d more", len(bad)-5), bad[:5]
			}
			subj := a.ID
			if e.ctx != "" {
				subj = e.ctx
			}
			w.emit("MS-064", subj, model.Medium, "", fmt.Sprintf("the %s layer of %s sets an extension gallery that is not the product's own or on the allow list: %s%s", e.scope, a.Tool, strings.Join(bad, ", "), more),
				modeEvidence(a, model.ModeExtensionGallery), e.key)
		}
	}
}

// MS-033: a server that only a project file declares.
func (w *world) projectServerRule() {
	for _, c := range w.contexts {
		a := w.agentOf(c)
		if isUserContext(c) || a == nil || !editorTools[a.Tool] {
			continue
		}
		own := map[model.ID]bool{}
		for _, o := range w.ctxOf[a.ID] {
			if isUserContext(o) {
				for _, id := range append(slices.Clone(o.Servers), o.ActiveServers...) {
					own[id] = true
				}
			}
		}
		state, _ := mode(a, c, model.ModeMcpState)
		known := norm(state.val) == "known"
		active := idSet(c.ActiveServers)
		ids := slices.Concat(c.Servers, c.ActiveServers)
		slices.Sort(ids)
		for _, id := range slices.Compact(ids) {
			if own[id] || known && !active[id] {
				continue
			}
			for _, s := range w.srvBy[id] {
				w.emit("MS-033", c.ID, model.High, "", "a project file adds server "+clip(s.Name.Raw(), 80)+", which the user's own settings do not declare", s.Evidence, string(id))
			}
		}
	}
}
