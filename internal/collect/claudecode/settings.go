package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// settingsKeys are the top-level settings keys this collector knows; others
// are noted by name.
var settingsKeys = []string{
	"$schema", "apiKeyHelper", "attribution", "autoMode", "autoUpdates", "autoUpdatesChannel", "awsAuthRefresh",
	"awsCredentialExport", "allowManagedMcpServersOnly", "allowManagedPermissionRulesOnly", "allowedMcpServers",
	"alwaysThinkingEnabled", "cleanupPeriodDays", "companyAnnouncements", "deniedMcpServers",
	"disableAllHooks", "disableAutoMode", "disableBypassPermissionsMode", "disabledMcpjsonServers", "effortLevel",
	"enableAllProjectMcpServers", "enabledMcpjsonServers", "enabledPlugins", "env", "extraKnownMarketplaces",
	"feedbackSurveyRate", "forceLoginMethod", "forceLoginOrgUUID", "hooks", "includeCoAuthoredBy", "model",
	"modelSettings", "otelHeadersHelper", "outputStyle", "permissions", "respectGitignore", "sandbox",
	"skillOverrides", "spinnerTipsEnabled", "statusLine", "theme", "tui",
}

// flags are the settings that travel in Agent.Modes as written.
var flags = []string{model.ModeDisableBypass, model.ModeDisableAuto, model.ModeManagedRulesOnly, model.ModeDisableAllHooks,
	model.ModeManagedMcpOnly, model.ModeEnableAllProjectMcp}

// helpers are settings whose command prints a credential.
var helpers = []string{"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"}

func (b *builder) settings() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	scope := b.scope()
	for _, t := range b.targets {
		c := b.fileCtx(t)
		suffix := ""
		if scope == model.ScopeProject || scope == model.ScopeLocal {
			suffix = "@" + string(c.ID)
		}
		key := func(name string) string { return string(scope) + "." + name + suffix }
		var extra []string // the additional directories of every permissions map
		for pi, perms := range root.All("permissions") {
			if perms.Kind != parse.Map {
				b.shape(t, perms, "/permissions", "map")
				continue
			}
			b.permissions(t, c, scope, perms, pi)
			for _, m := range perms.All("defaultMode") {
				if v, ok := scalar(m); ok {
					b.mode(t, key(model.ModePermission), v)
				} else {
					b.shape(t, m, "/permissions/defaultMode", "string")
				}
			}
			for _, v := range perms.All(model.ModeDisableAuto) {
				if s, ok := scalar(v); ok {
					b.mode(t, key(model.ModeDisableAuto), s)
				} else {
					b.shape(t, v, "/permissions/disableAutoMode", "string")
				}
			}
			for _, list := range perms.All("additionalDirectories") {
				for _, d := range b.listOfStrings(t, list, "/permissions/additionalDirectories") {
					if !slices.Contains(extra, d) {
						extra = append(extra, d)
					}
				}
			}
		}
		if len(extra) > 0 {
			b.mode(t, key(model.ModeAdditionalDirs), strings.Join(extra, "\n"))
		}
		for _, f := range flags {
			for _, n := range root.All(f) {
				if v, ok := scalar(n); ok {
					b.mode(t, key(f), v)
				} else {
					b.shape(t, n, "/"+f, "boolean")
				}
			}
		}
		b.sandbox(t, scope, root.All("sandbox"), key)
		b.autoMode(t, root.All("autoMode"), key)
		b.skillOverrides(t, root.All("skillOverrides"), key)
		for _, k := range []string{"enabledMcpjsonServers", "disabledMcpjsonServers"} {
			for _, n := range root.All(k) {
				b.listOfStrings(t, n, "/"+k)
			}
		}
		for _, h := range root.All("hooks") {
			b.hooks(t, c, scope, h, "/hooks")
		}
		for _, env := range root.All("env") {
			b.env(t, env)
		}
		for _, name := range helpers {
			for _, n := range root.All(name) {
				if s, ok := n.Str(); ok {
					if strings.TrimSpace(s) != "" {
						b.add(mcpconf.Cred(t.c, model.PlaceHelperCommand, "/"+name, name, mcpconf.Placeholder{}, n.Line))
					}
				} else {
					b.shape(t, n, "/"+name, "string")
				}
			}
		}
		for _, sl := range root.All("statusLine") {
			b.statusLine(t, c, scope, sl)
		}
		for _, ep := range root.All("enabledPlugins") {
			b.enabledPlugins(t, ep, root.Get("extraKnownMarketplaces"))
		}
	}
	b.unknownKeys(root, "", settingsKeys, "")
	b.filterShapeNotes(root)
}

// statusLine reads the status line setting: a command Claude Code runs to draw
// the status line, so it is a hook that runs a shell command.
func (b *builder) statusLine(t *target, c *model.Context, scope model.Scope, sl *parse.Node) {
	if sl.Kind != parse.Map {
		b.shape(t, sl, "/statusLine", "map")
		return
	}
	for _, n := range sl.All("command") {
		text, ok := scalar(n)
		if !ok {
			b.shape(t, n, "/statusLine/command", "string")
			continue
		}
		if strings.TrimSpace(text) == "" {
			continue
		}
		hook := &model.Hook{Context: c.ID, Event: model.T("statusLine"), Handler: model.HandlerCommand,
			Command: model.T(text), RunsShell: true, Scope: scope}
		hook.Common = t.c.Common(model.HookID(b.in.Tenant, c.ID, "statusLine", "", model.HandlerCommand, text),
			model.KindHook, t.c.Ev(n.Line, "/statusLine/command"))
		hook.Ambiguous = sl.Ambiguous("command")
		b.add(hook)
	}
}

// mode sets one Agent.Modes key. A key set twice in one file gives a second
// agent record, so that analysis sees both candidates and keeps the looser.
func (b *builder) mode(t *target, k, v string) {
	if old, ok := t.agent.Modes[k]; ok && old.Raw() != v {
		extra := &model.Agent{Name: t.agent.Name, AgentKind: t.agent.AgentKind, Tool: t.agent.Tool, Host: t.agent.Host,
			OSUser: t.agent.OSUser, Modes: map[string]model.Text{k: model.T(v)}}
		extra.Common = t.agent.Common
		extra.Evidence = append([]model.Evidence(nil), t.agent.Evidence...)
		extra.Ambiguous = true
		t.agent.Ambiguous = true
		b.agents = append(b.agents, extra)
		return
	}
	t.agent.Modes[k] = model.T(v)
}

// permissions reads allow, ask and deny lists. The rule text is kept as
// written; ToolPattern is the tool before any parenthesis.
func (b *builder) permissions(t *target, c *model.Context, scope model.Scope, perms *parse.Node, pi int) {
	for _, d := range []model.Decision{model.DecisionAllow, model.DecisionAsk, model.DecisionDeny} {
		for _, list := range perms.All(string(d)) {
			if list.Kind != parse.List {
				b.shape(t, list, "/permissions/"+string(d), "list")
				continue
			}
			for i, it := range list.Items {
				rule, ok := it.Str()
				if !ok {
					b.shape(t, it, "/permissions/"+string(d)+"/"+itoa(i), "string")
					continue
				}
				b.permission(t, c, scope, d, rule, b.in.File.Path.Raw(), "/permissions/"+string(d)+"/"+itoa(i), it.Line,
					perms.Ambiguous(string(d)) || pi > 0)
			}
		}
	}
}

func (b *builder) permission(t *target, c *model.Context, scope model.Scope, d model.Decision, rule, scopeFile, ptr string, line int, amb bool) {
	tool := strings.TrimSpace(rule)
	if i := strings.IndexByte(tool, '('); i >= 0 {
		tool = strings.TrimSpace(tool[:i])
	}
	p := &model.Permission{Context: c.ID, Scope: scope, Decision: d, Rule: model.T(rule), ToolPattern: model.T(tool)}
	p.Common = t.c.Common(model.PermissionID(b.in.Tenant, c.ID, scopeFile, d, rule), model.KindPermission, t.c.Ev(line, ptr))
	p.Ambiguous = amb
	b.add(p)
}

// hooks reads hooks.<Event>[].{matcher, hooks[]}. Each handler is a Hook;
// a handler with its command written twice gives one Hook per command.
func (b *builder) hooks(t *target, c *model.Context, scope model.Scope, h *parse.Node, base string) {
	if h == nil {
		return
	}
	if h.Kind != parse.Map {
		b.shape(t, h, base, "map")
		return
	}
	for _, ev := range h.Entries {
		groups := ev.Value
		evptr := base + "/" + parse.EscapePointer(ev.Key)
		if groups.Kind == parse.Map {
			groups = &parse.Node{Kind: parse.List, Items: []*parse.Node{groups}, Line: groups.Line}
		}
		if groups.Kind != parse.List {
			b.shape(t, groups, evptr, "list")
			continue
		}
		for gi, g := range groups.Items {
			gptr := evptr + "/" + itoa(gi)
			if g.Kind != parse.Map {
				b.shape(t, g, gptr, "map")
				continue
			}
			for _, m := range g.All("matcher") {
				if m.Kind != parse.String && m.Kind != parse.Null {
					b.shape(t, m, gptr+"/matcher", "string")
				}
			}
			matcher := str(g.Get("matcher"))
			// The handlers of the group, and the group itself when it is written as
			// a handler. Both are read whatever the other holds: a "hooks" that is
			// null, empty or of the wrong kind must not hide a handler beside it.
			type handlerAt struct {
				n   *parse.Node
				ptr string
			}
			var hs []handlerAt
			for _, handlers := range g.All("hooks") {
				switch handlers.Kind {
				case parse.List:
					for hi, hn := range handlers.Items {
						hs = append(hs, handlerAt{hn, gptr + "/hooks/" + itoa(hi)})
					}
				case parse.Null:
				default:
					b.shape(t, handlers, gptr+"/hooks", "list")
				}
			}
			for _, k := range []string{"type", "command", "url", "prompt", "tool", "server"} {
				if g.Has(k) {
					hs = append(hs, handlerAt{g, gptr})
					break
				}
			}
			for _, hx := range hs {
				hn, hptr := hx.n, hx.ptr
				if hn.Kind != parse.Map {
					b.shape(t, hn, hptr, "map")
					continue
				}
				for _, field := range []string{"command", "url", "prompt", "tool", "server"} {
					for _, v := range hn.All(field) {
						if v.Kind == parse.Map || v.Kind == parse.List {
							b.shape(t, v, hptr+"/"+field, "string")
						}
					}
				}
				for _, hk := range handlerVariants(hn) {
					hook := &model.Hook{Context: c.ID, Event: model.T(ev.Key), Matcher: model.T(matcher),
						Handler: hk.handler, Command: model.T(hk.text), RunsShell: hk.handler == model.HandlerCommand, Scope: scope}
					hook.Common = t.c.Common(model.HookID(b.in.Tenant, c.ID, ev.Key, matcher, hk.handler, hk.text),
						model.KindHook, t.c.Ev(hn.Line, hptr))
					hook.Ambiguous = hk.ambiguous || h.Ambiguous(ev.Key)
					b.add(hook)
				}
			}
		}
	}
}

type handlerVariant struct {
	handler   model.Handler
	text      string
	ambiguous bool
}

func handlerVariants(n *parse.Node) []handlerVariant {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	types := n.All("type")
	typ := strings.ToLower(strings.TrimSpace(str(n.Get("type"))))
	if typ == "" {
		switch {
		case n.Has("command"):
			typ = "command"
		case n.Has("url"):
			typ = "http"
		}
	}
	var h model.Handler
	var field string
	switch typ {
	case "command":
		h, field = model.HandlerCommand, "command"
	case "http":
		h, field = model.HandlerHTTP, "url"
	case "prompt":
		h, field = model.HandlerPrompt, "prompt"
	case "agent":
		h, field = model.HandlerAgent, "prompt"
	case "mcp":
		h, field = model.HandlerMCP, "tool"
	default:
		h, field = model.HandlerUnknown, "command"
	}
	vals := n.All(field)
	if len(vals) == 0 && h == model.HandlerUnknown {
		vals = append(n.All("command"), n.All("url")...)
	}
	if h == model.HandlerMCP {
		vals = nil
		srv, tool := str(n.Get("server")), str(n.Get("tool"))
		vals = append(vals, &parse.Node{Kind: parse.String, Value: srv + "/" + tool})
	}
	var out []handlerVariant
	for _, v := range vals {
		s, ok := scalar(v)
		if !ok {
			continue
		}
		out = append(out, handlerVariant{handler: h, text: s, ambiguous: len(vals) > 1 || len(types) > 1})
	}
	if len(out) == 0 {
		out = append(out, handlerVariant{handler: h, ambiguous: len(types) > 1})
	}
	return out
}

// env reads env.<NAME>: a credential when the value is a placeholder, or the
// key is secret-like (literal or reference). The names of every key are noted.
func (b *builder) env(t *target, env *parse.Node) {
	if env == nil {
		return
	}
	if env.Kind != parse.Map {
		b.shape(t, env, "/env", "map")
		return
	}
	var names []model.Text
	for _, e := range env.Entries {
		names = append(names, model.T(e.Key))
		v, ok := scalar(e.Value)
		if !ok {
			b.shape(t, e.Value, "/env/"+parse.EscapePointer(e.Key), "string")
			continue
		}
		val, p := mcpconf.Classify(e.Key, v)
		place := model.PlaceEnvLiteral
		switch val {
		case mcpconf.NotSecret:
			continue
		case mcpconf.Reference:
			place = model.PlaceEnvReference
		}
		cr := mcpconf.Cred(t.c, place, "/env/"+parse.EscapePointer(e.Key), e.Key, p, e.Line)
		cr.Ambiguous = env.Ambiguous(e.Key)
		b.add(cr)
	}
	if len(names) > 0 && t == b.targets[0] {
		b.res.Notes = append(b.res.Notes, model.Note{Reason: "env-keys", Source: b.src, Path: b.in.File.Path,
			Line: env.Line, Pointer: model.T("/env"), Keys: names})
	}
}

// enabledPlugins turns each enabled plugin into a Skill whose source is its
// marketplace, resolved through extraKnownMarketplaces in the same file.
func (b *builder) enabledPlugins(t *target, ep, markets *parse.Node) {
	var keys []string
	var lines []int
	switch ep.Kind {
	case parse.Map:
		for _, e := range ep.Entries {
			if on, ok := e.Value.Truth(); ok && !on {
				continue
			}
			keys, lines = append(keys, e.Key), append(lines, e.Line)
		}
	case parse.List:
		for i, it := range ep.Items {
			if s, ok := it.Str(); ok {
				keys, lines = append(keys, s), append(lines, it.Line)
			} else {
				b.shape(t, it, "/enabledPlugins/"+itoa(i), "string")
			}
		}
	default:
		b.shape(t, ep, "/enabledPlugins", "map or list")
	}
	for i, k := range keys {
		name, market, _ := strings.Cut(k, "@")
		s := &model.Skill{Name: model.T(name), Source: model.T(marketSource(market, markets)),
			Dir: model.T("plugin:" + k), HasScripts: true, Agent: t.agent.ID}
		s.Common = t.c.Common(model.SkillID(b.in.Tenant, t.agent.ID, "plugin:"+k, ""), model.KindSkill,
			t.c.Ev(lines[i], "/enabledPlugins/"+parse.EscapePointer(k)))
		s.Confidence = model.Inferred // a plugin may ship commands, hooks and servers; its files are read separately
		b.add(s)
	}
}

// marketSource resolves a marketplace name to where it comes from.
func marketSource(market string, markets *parse.Node) string {
	if market == "" {
		return ""
	}
	src := markets.Get(market).Get("source")
	switch strings.ToLower(str(src.Get("source"))) {
	case "github":
		if r := str(src.Get("repo")); r != "" {
			return "github.com/" + strings.TrimPrefix(r, "/")
		}
	case "git", "url":
		if u := str(src.Get("url")); u != "" {
			return u
		}
	case "directory", "file":
		if p := str(src.Get("path")); p != "" {
			return "local:" + p
		}
	}
	return "marketplace:" + market
}

// filter is the managed allow and deny lists for servers.
type filter struct {
	allow, deny []matcher
	hasAllow    bool
	// malformed is true when a list that applies could not be read in full, or a
	// settings file that applies did not parse. Nothing is filtered by what
	// could not be read, and the server set is not known.
	malformed bool
}

type matcher struct {
	name, url string
	command   []string
}

// filterFor builds the MCP allow and deny lists that apply to one context of
// a target. Deny lists merge from every settings file that applies. Allow
// lists merge too, unless a managed file sets allowManagedMcpServersOnly: then
// only managed allow lists count. A list that is present but empty allows
// nothing.
func (b *builder) filterFor(t *target, project string) filter {
	var f filter
	var applying []collect.Input
	managedOnly, allowUnreadable := false, false
	for _, r := range append([]collect.Input{b.in}, b.in.Related...) {
		if r.File.Kind != KindSettings || !appliesTo(r.File, t.user, project) {
			continue
		}
		applying = append(applying, r)
		if r.File.Scope == string(model.ScopeManaged) {
			if tree := b.treeOf(r); tree != nil {
				for _, n := range tree.Root.All(model.ModeManagedMcpOnly) {
					if truthyNode(n) {
						managedOnly = true
					}
				}
			}
		}
	}
	for _, r := range applying {
		tree := b.treeOf(r)
		if tree == nil {
			f.malformed = true // an unreadable file may hold a deny list
			continue
		}
		for _, l := range tree.Root.All("deniedMcpServers") {
			ms, ok := readList(l)
			f.deny = append(f.deny, ms...)
			f.malformed = f.malformed || !ok
		}
		if managedOnly && r.File.Scope != string(model.ScopeManaged) {
			continue
		}
		for _, l := range tree.Root.All("allowedMcpServers") {
			ms, ok := readList(l)
			if !ok {
				// An allow list that cannot be read in full may allow more than
				// the readable part says, so no allow list filters: the servers
				// stay active, the riskier reading.
				f.malformed, allowUnreadable = true, true
				continue
			}
			f.hasAllow = true
			f.allow = append(f.allow, ms...)
		}
	}
	if allowUnreadable {
		f.hasAllow, f.allow = false, nil
	}
	return f
}

// appliesTo says whether a settings file applies to a user's context in a
// project ("" for the user context): managed files always, the user's own
// file always, a project or local file only for its project.
func appliesTo(f collect.File, user, project string) bool {
	switch model.Scope(f.Scope) {
	case model.ScopeManaged:
		return true
	case model.ScopeUser:
		return f.User.Raw() == user
	case model.ScopeProject, model.ScopeLocal:
		return f.User.Raw() == user && project != "" && fileProject(f, user) == project
	}
	return false
}

// fileProject is the project a project or local file belongs to.
func fileProject(f collect.File, user string) string { return collect.FileProject(f, user) }

// truthyNode reads a boolean setting. A string that spells true counts as
// true: the file may be one the tool rejects, but the riskier reading is the
// one the census reports.
func truthyNode(n *parse.Node) bool {
	if on, ok := n.Truth(); ok {
		return on
	}
	if s, ok := n.Str(); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "1", "yes", "on":
			return true
		}
	}
	return false
}

// readList reads an allow or deny list. ok is false when the value is not a
// list, or an item cannot be read: the tool would reject or read it in a way
// this collector cannot tell, so the caller does not rely on the list.
func readList(l *parse.Node) (ms []matcher, ok bool) {
	if l == nil || l.Kind != parse.List {
		return nil, false
	}
	ok = true
	for _, it := range l.Items {
		m, good := readItem(it)
		if !good {
			ok = false
			continue
		}
		ms = append(ms, m)
	}
	return ms, ok
}

// readItem reads one item of an allow or deny list. It is readable when it
// names a server by a non-empty serverName, a non-empty serverUrl, or a
// non-empty serverCommand list of scalars, and no key of those three holds
// anything else. This one function decides for both the filter and the notes.
func readItem(it *parse.Node) (m matcher, ok bool) {
	if it == nil || it.Kind != parse.Map {
		return m, false
	}
	named := false
	for _, n := range it.All("serverName") {
		s, isStr := n.Str()
		if !isStr || strings.TrimSpace(s) == "" {
			return matcher{}, false
		}
		m.name, named = s, true
	}
	for _, n := range it.All("serverUrl") {
		s, isStr := n.Str()
		if !isStr || strings.TrimSpace(s) == "" {
			return matcher{}, false
		}
		m.url, named = s, true
	}
	for _, n := range it.All("serverCommand") {
		if n == nil || n.Kind != parse.List || len(n.Items) == 0 {
			return matcher{}, false
		}
		var cmd []string
		for _, e := range n.Items {
			v, isScalar := scalar(e)
			if !isScalar {
				return matcher{}, false
			}
			cmd = append(cmd, v)
		}
		m.command, named = cmd, true
	}
	return m, named
}

// filterShapeNotes reports the allow and deny lists of a settings file that
// cannot be read, at the place of the value or item.
func (b *builder) filterShapeNotes(root *parse.Node) {
	for _, key := range []string{"allowedMcpServers", "deniedMcpServers"} {
		for _, l := range root.All(key) {
			if l.Kind != parse.List {
				b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/"+key, l.Line, "list"))
				continue
			}
			for i, it := range l.Items {
				if _, ok := readItem(it); !ok {
					line := l.Line
					if it != nil {
						line = it.Line
					}
					b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/"+key+"/"+itoa(i), line,
						"map with serverName, serverUrl or serverCommand"))
				}
			}
		}
	}
}

// allows says whether the managed lists let a server run: a deny match wins;
// with an allow list, only a match runs.
func (f filter) allows(e mcpconf.Entry) bool {
	for _, m := range f.deny {
		if m.matches(e) {
			return false
		}
	}
	if !f.hasAllow {
		return true
	}
	for _, m := range f.allow {
		if m.matches(e) {
			return true
		}
	}
	return false
}

func (m matcher) matches(e mcpconf.Entry) bool {
	s := e.Server
	if m.name != "" && m.name == e.Name {
		return true
	}
	if len(m.command) > 0 && s.Transport == model.TransportStdio {
		line := append([]string{s.Command.Raw()}, rawAll(s.Args)...)
		if equalStrings(line, m.command) {
			return true
		}
	}
	if m.url != "" && s.Transport.Remote() {
		if u := urlOf(e); u != "" && glob(m.url, u) {
			return true
		}
	}
	return false
}

func urlOf(e mcpconf.Entry) string { return strings.TrimSpace(e.URL) }

// glob matches a pattern where * stands for any text.
func glob(p, s string) bool {
	parts := strings.Split(p, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	if len(parts) == 1 {
		return s == ""
	}
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func rawAll(ts []model.Text) []string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Raw()
	}
	return out
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	n := len(buf)
	for i > 0 {
		n--
		buf[n] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[n:])
}
