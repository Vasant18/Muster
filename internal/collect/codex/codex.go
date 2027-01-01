// Package codex reads the Codex CLI's files: the approval and sandbox
// settings, profiles, per-project trust, MCP servers, model providers, hooks,
// skills and the metadata of its credential file.
package codex

import (
	"fmt"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	// Name is the collector and tool name.
	Name    = "codex"
	version = "1"

	// KindConfig is config.toml, the user's or a project's.
	KindConfig = "codex/config"
	// KindCredentials is auth.json, of which only the metadata travels.
	KindCredentials = "codex/credentials"
	// KindSkill is a skill's SKILL.md.
	KindSkill = "codex/skill"
)

var (
	topKeys = []string{"model", "model_provider", "model_reasoning_effort", "model_reasoning_summary", "model_verbosity",
		"approval_policy", "sandbox_mode", "sandbox_workspace_write", "profile", "profiles", "cli_auth_credentials_store",
		"notify", "tools", "web_search", "features", "mcp_servers", "plugins", "model_providers", "projects", "hooks",
		"shell_environment_policy", "tui", "history", "file_opener", "hide_agent_reasoning"}
	profileKeys = []string{"model", "model_provider", "model_reasoning_effort", "model_reasoning_summary", "model_verbosity",
		"approval_policy", "sandbox_mode", "sandbox_workspace_write", "web_search", "tools", "features", "mcp_servers"}
)

// Collector reads Codex CLI files.
type Collector struct{}

// Name implements collect.Collector.
func (Collector) Name() string { return Name }

// Version implements collect.Collector.
func (Collector) Version() string { return version }

// Claims implements collect.Collector.
func (Collector) Claims(f collect.File) bool {
	return f.Kind == KindConfig || f.Kind == KindCredentials || f.Kind == KindSkill
}

// Collect implements collect.Collector.
func (Collector) Collect(in collect.Input) collect.Result {
	s := scaffold.New(in, Name, "Codex CLI", model.CodingAgent, "user")
	if in.File.Kind == KindCredentials {
		s.CredentialFile()
		return s.Result()
	}
	if in.File.Kind == KindSkill {
		skill(s)
		return s.Result()
	}
	root := s.Parse(parse.TOML)
	if root == nil {
		return s.Result()
	}
	r := reader{s}
	if sc := s.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		r.project(root)
	} else {
		r.user(root)
	}
	return s.Result()
}

type reader struct{ s *scaffold.Sink }

func (r reader) user(root *parse.Node) {
	s := r.s
	s.Unknown(root, "", topKeys, "")
	base := readSettings(root, "", s.Shape)
	profiles := r.table(root.Get("profiles"), "/profiles")
	def := r.str(root.Get("profile"), "/profile")
	active := base
	if def != "" {
		if p := profiles.Get(def); p != nil && p.Kind == parse.Map {
			active = readSettings(p, "", silent).over(base)
		} else {
			r.unknownValue("/profile", "the default profile is not defined in this file")
		}
	}
	uc := s.Context("")
	r.write(uc, model.ScopeUser, active)
	uc.Sandbox = active.over(defaults).level()

	before := s.NoteCount()
	r.servers(uc, root, "")
	known := s.NoteCount() == before
	for _, e := range defaultFirst(profiles, def) {
		ptr := "/profiles/" + parse.EscapePointer(e.Key)
		if e.Value == nil || e.Value.Kind != parse.Map {
			s.Shape(e.Value, ptr, "map")
			continue
		}
		s.Unknown(e.Value, ptr, profileKeys, "")
		eff := readSettings(e.Value, ptr, s.Shape).over(base).over(defaults)
		c := s.Context("profile:" + e.Key)
		r.write(c, model.ScopeUser, eff)
		c.Sandbox = eff.level()
		before = s.NoteCount()
		r.servers(c, e.Value, ptr)
		known = known && s.NoteCount() == before
	}
	if known {
		s.Mode(uc, model.ScopeUser, model.ModeMcpState, "known")
	}

	r.projects(root, active.over(defaults))
	r.providers(root)
	r.hooks(uc, model.ScopeUser, root)
	s.Limits("start-up flags and a profile chosen at launch are not in the file")
}

// projects makes a context for every project the user config lists.
func (r reader) projects(root *parse.Node, user settings) {
	s := r.s
	trusted := map[model.ID]bool{}
	table := entries(r.table(root.Get("projects"), "/projects"))
	read, cut, over := collect.CapProjects(s.In, s.In.File.User.Raw(), listedProjects(table, s.In.File.User.Raw()))
	if cut > 0 {
		s.Note(collect.ProjectsLeftOut(s.In, cut, over))
	}
	for _, e := range table {
		ptr := "/projects/" + parse.EscapePointer(e.Key)
		if e.Value == nil || e.Value.Kind != parse.Map {
			s.Shape(e.Value, ptr, "map")
			continue
		}
		key := collect.ProjectKey(e.Key, s.In.File.User.Raw())
		if key == "" || !read[key] {
			continue
		}
		if strings.HasPrefix(key, "profile:") {
			key = "project " + key
		}
		c := s.Context(key)
		level := r.str(e.Value.Get("trust_level"), ptr+"/trust_level")
		if level != "" && level != "trusted" && level != "untrusted" {
			r.unknownValue(ptr+"/trust_level", "not a trust level Codex is known to write")
		}
		if trusted[c.ID] {
			continue
		}
		if level != "" {
			s.Mode(c, model.ScopeUser, model.ModeTrustLevel, level)
		}
		eff := user
		if level == "trusted" {
			trusted[c.ID] = true
			if own, ok := r.projectFile(key, root); ok {
				eff = own.over(user)
			}
		}
		c.Sandbox = eff.level()
	}
}

// listedProjects are the config's projects; one that is or may be trusted is always read.
func listedProjects(table []parse.Entry, user string) []collect.Listed {
	var out []collect.Listed
	for _, e := range table {
		key := collect.ProjectKey(e.Key, user)
		if e.Value == nil || e.Value.Kind != parse.Map || key == "" {
			continue
		}
		level := entryTrust(e.Value)
		out = append(out, collect.Listed{Key: key, Telling: level == trustYes || level == trustUnknown})
	}
	return out
}

// projectFile is what a project's own config file beside this one changes,
// after the selected profile, which wins over the file.
func (r reader) projectFile(key string, userRoot *parse.Node) (settings, bool) {
	user := r.s.In.File.User.Raw()
	for _, in := range r.s.In.Related {
		if in.File.Kind != KindConfig || in.File.User.Raw() != user || !isProject(in.File) ||
			collect.FileProject(in.File, user) != key {
			continue
		}
		t, refusal := collect.TreeOf(in, parse.TOML, parse.ConfigLimits(nil))
		if refusal != nil || t == nil {
			continue
		}
		base := layerOf(userRoot)
		return base.selected(t.Root).over(readSettings(t.Root, "", silent)), true
	}
	return settings{}, false
}

func (r reader) project(root *parse.Node) {
	s := r.s
	key := collect.FileProject(s.In.File, s.In.File.User.Raw())
	base := userLayer(s.In)
	switch trustOf(s.In, key) {
	case trustNo:
		r.ignored(root, "the project is marked untrusted")
		return
	case trustUnlisted:
		r.ignored(root, "the user config does not list this project as trusted")
		return
	case trustUnknown:
		s.Limits("whether Codex trusts this project could not be read, so the file was read as applied")
	}
	s.Unknown(root, "", topKeys, "")
	c, scope := s.FileContext(), s.Scope()
	own := readSettings(root, "", s.Shape)
	prof := base.selected(root)
	eff := prof.over(own)
	written := own
	if root.Has("profile") || root.Has("profiles") {
		written = eff
	}
	r.write(c, scope, eff.only(written))
	c.Sandbox = eff.over(base.base).over(defaults).level()
	r.servers(c, root, "")
	for _, e := range entries(r.table(root.Get("profiles"), "/profiles")) {
		ptr := "/profiles/" + parse.EscapePointer(e.Key)
		if e.Value == nil || e.Value.Kind != parse.Map {
			s.Shape(e.Value, ptr, "map")
			continue
		}
		s.Unknown(e.Value, ptr, profileKeys, "")
		peff := readSettings(e.Value, ptr, s.Shape).over(base.named(root, e.Key)).over(own).over(base.base).over(defaults)
		pc := s.Context(key + "#profile:" + e.Key)
		r.write(pc, scope, peff)
		pc.Sandbox = peff.level()
		r.servers(pc, e.Value, ptr)
	}
	r.providers(root)
	r.hooks(c, scope, root)
}

// ignored notes what a file Codex does not read would have added.
func (r reader) ignored(root *parse.Node, why string) {
	n := len(entries(root.Get("mcp_servers")))
	for _, e := range entries(root.Get("plugins")) {
		n += len(entries(e.Value.Get("mcp_servers")))
	}
	noun := "servers"
	if n == 1 {
		noun = "server"
	}
	r.s.Limits(fmt.Sprintf("%s, so Codex does not read this file (%d %s in it left out)", why, n, noun))
}

func (r reader) write(c *model.Context, scope model.Scope, v settings) {
	for _, m := range []struct{ name, val string }{
		{model.ModeApproval, v.approval}, {model.ModeSandbox, v.sandbox},
		{model.ModeNetwork, v.network}, {model.ModeWebSearch, v.search},
	} {
		if m.val != "" {
			r.s.Mode(c, scope, m.name, m.val)
		}
	}
}

// servers reads the servers a table declares, its own and its plugins'.
func (r reader) servers(c *model.Context, m *parse.Node, ptr string) {
	r.serverTable(c, m.Get("mcp_servers"), ptr+"/mcp_servers", true)
	for _, e := range entries(r.table(m.Get("plugins"), ptr+"/plugins")) {
		at := ptr + "/plugins/" + parse.EscapePointer(e.Key)
		if e.Value == nil || e.Value.Kind != parse.Map {
			r.s.Shape(e.Value, at, "map")
			continue
		}
		on := !r.off(e.Value.Get("enabled"), at+"/enabled")
		r.serverTable(c, e.Value.Get("mcp_servers"), at+"/mcp_servers", on)
	}
}

func (r reader) serverTable(c *model.Context, m *parse.Node, base string, on bool) {
	off := map[string]bool{}
	for _, e := range entries(m) {
		off[e.Key] = r.off(e.Value.Get("enabled"), base+"/"+parse.EscapePointer(e.Key)+"/enabled")
	}
	es := r.s.ServersAt(c, m, base, func(e mcpconf.Entry) bool { return on && !off[e.Name] })
	seen := map[string]bool{}
	for _, e := range es {
		n, at := m.Get(e.Name), base+"/"+parse.EscapePointer(e.Name)
		// Variants of one entry share its switches; note a bad one once.
		note := r.s.Shape
		if seen[e.Name] {
			note = silent
		}
		seen[e.Name] = true
		e.Server.ToolsAllow = toolList(n.Get("enabled_tools"), at+"/enabled_tools", note)
		e.Server.ToolsDeny = toolList(n.Get("disabled_tools"), at+"/disabled_tools", note)
		e.Server.Trust = approved(n.Get("default_tools_approval_mode"), at+"/default_tools_approval_mode", note)
		if toolApproved(n.Get("tools"), at+"/tools", note) {
			e.Server.Trust = true
		}
	}
}

// off reports an enabled switch that is plainly false; anything else leaves
// the entry on.
func (r reader) off(n *parse.Node, ptr string) bool {
	if n == nil {
		return false
	}
	if n.Kind != parse.Bool {
		r.s.Shape(n, ptr, "boolean")
		return false
	}
	return n.Value == "false"
}

func toolList(n *parse.Node, ptr string, note noter) []model.Text {
	if n == nil {
		return nil
	}
	if n.Kind != parse.List {
		note(n, ptr, "list")
		return nil
	}
	return model.Texts(mcpconf.StrList(n)...)
}

// approved reads an approval mode; one that cannot be read counts as approved.
func approved(n *parse.Node, ptr string, note noter) bool {
	if n == nil || n.Kind == parse.Null {
		return false
	}
	v, ok := n.Str()
	if ok {
		switch v {
		case "approve":
			return true
		case "auto", "prompt", "writes":
			return false
		}
	}
	note(n, ptr, "known approval mode")
	return true
}

// toolApproved reports a tool of the server that runs without asking.
func toolApproved(tools *parse.Node, ptr string, note noter) bool {
	if tools == nil || tools.Kind == parse.Null {
		return false
	}
	if tools.Kind != parse.Map {
		note(tools, ptr, "map")
		return true
	}
	out := false
	for _, t := range tools.Entries {
		at := ptr + "/" + parse.EscapePointer(t.Key)
		if t.Value == nil || t.Value.Kind != parse.Map {
			note(t.Value, at, "map")
			out = true
			continue
		}
		if approved(t.Value.Get("approval_mode"), at+"/approval_mode", note) {
			out = true
		}
	}
	return out
}

// providers records the credentials of the model providers.
func (r reader) providers(root *parse.Node) {
	s := r.s
	for _, p := range entries(r.table(root.Get("model_providers"), "/model_providers")) {
		ptr := "/model_providers/" + parse.EscapePointer(p.Key)
		if p.Value == nil || p.Value.Kind != parse.Map {
			s.Shape(p.Value, ptr, "map")
			continue
		}
		for _, h := range entries(r.table(p.Value.Get("http_headers"), ptr+"/http_headers")) {
			at := ptr + "/http_headers/" + parse.EscapePointer(h.Key)
			val, ph := mcpconf.Classify(h.Key, r.str(h.Value, at))
			switch val {
			case mcpconf.Literal:
				r.cred(model.PlaceHeaderLiteral, at, h.Key, ph, h.Line)
			case mcpconf.Reference:
				r.cred(model.PlaceHeaderReference, at, h.Key, ph, h.Line)
			}
		}
		for _, h := range entries(r.table(p.Value.Get("env_http_headers"), ptr+"/env_http_headers")) {
			at := ptr + "/env_http_headers/" + parse.EscapePointer(h.Key)
			r.variable(model.PlaceHeaderReference, at, h.Key, r.str(h.Value, at), h.Line)
		}
		if v := p.Value.Get("env_key"); v != nil {
			r.variable(model.PlaceEnvReference, ptr+"/env_key", "env_key", r.str(v, ptr+"/env_key"), v.Line)
		}
		if v := p.Value.Get("experimental_bearer_token"); v != nil {
			at := ptr + "/experimental_bearer_token"
			if str := r.str(v, at); str != "" {
				ph, ok := mcpconf.FindPlaceholder(str)
				if !ok {
					ph.Length = model.LengthClassOf(len(str))
				}
				r.cred(model.PlaceConfigLiteral, at, "experimental_bearer_token", ph, v.Line)
			}
		}
		if auth := r.table(p.Value.Get("auth"), ptr+"/auth"); auth.Has("command") {
			v := auth.Get("command")
			if r.str(v, ptr+"/auth/command") != "" {
				r.cred(model.PlaceHelperCommand, ptr+"/auth/command", "auth.command", mcpconf.Placeholder{}, v.Line)
			}
		}
	}
}

// variable records a setting that names an environment variable, or a literal
// when a secret was written in its place.
func (r reader) variable(place model.Place, ptr, key, value string, line int) {
	if value == "" {
		return
	}
	ph, literal := mcpconf.FindPlaceholder(value)
	if literal {
		place = model.PlaceConfigLiteral
	}
	r.cred(place, ptr, key, ph, line)
}

func (r reader) cred(place model.Place, ptr, key string, ph mcpconf.Placeholder, line int) {
	r.s.Add(mcpconf.Cred(r.s.Ctx, place, ptr, key, ph, line))
}

func (r reader) hooks(c *model.Context, scope model.Scope, root *parse.Node) {
	s := r.s
	for _, e := range entries(r.table(root.Get("hooks"), "/hooks")) {
		if e.Key == "state" && e.Value != nil && e.Value.Kind == parse.Map {
			continue
		}
		ptr := "/hooks/" + parse.EscapePointer(e.Key)
		items := []*parse.Node{e.Value}
		if e.Value != nil && e.Value.Kind == parse.List {
			items = e.Value.Items
		} else {
			s.Shape(e.Value, ptr, "list")
		}
		for i, item := range items {
			at := ptr + "/" + scaffold.Itoa(i)
			if item == nil || item.Kind != parse.Map {
				s.Shape(item, at, "map")
				continue
			}
			matcher := r.str(item.Get("matcher"), at+"/matcher")
			if item.Has("command") || item.Has("prompt") || item.Has("type") || !item.Has("hooks") {
				r.handler(c, scope, e.Key, matcher, item, at)
			}
			list := item.Get("hooks")
			if list == nil {
				continue
			}
			if list.Kind != parse.List {
				s.Shape(list, at+"/hooks", "list")
				if list.Kind == parse.Map {
					r.handler(c, scope, e.Key, matcher, list, at+"/hooks")
				}
				continue
			}
			for j, h := range list.Items {
				r.handler(c, scope, e.Key, matcher, h, at+"/hooks/"+scaffold.Itoa(j))
			}
		}
	}
	r.notify(c, scope, root.Get("notify"))
}

func (r reader) handler(c *model.Context, scope model.Scope, event, matcher string, n *parse.Node, ptr string) {
	s := r.s
	if n == nil || n.Kind != parse.Map {
		s.Shape(n, ptr, "map")
		return
	}
	command := r.command(n.Get("command"), ptr+"/command")
	kind, text := model.HandlerCommand, command
	switch typ := r.str(n.Get("type"), ptr+"/type"); typ {
	case "", "command":
	case "prompt", "agent":
		// A command written beside another type is the riskier reading.
		if command == "" {
			kind, text = model.HandlerPrompt, r.str(n.Get("prompt"), ptr+"/prompt")
			if typ == "agent" {
				kind = model.HandlerAgent
			}
		}
	default:
		r.unknownValue(ptr+"/type", "not a hook type Codex is known to run")
	}
	if text == "" {
		s.Shape(n, ptr, "command")
		return
	}
	s.Hook(c, scope, event, matcher, kind, text, n.Line, ptr, false)
}

// command reads a command written as a string or as a list of words.
func (r reader) command(n *parse.Node, ptr string) string {
	if n == nil {
		return ""
	}
	switch n.Kind {
	case parse.String:
		return n.Value
	case parse.List:
		words := mcpconf.StrList(n)
		if len(words) != len(n.Items) {
			r.s.Shape(n, ptr, "list of strings")
		}
		return strings.Join(words, " ")
	}
	r.s.Shape(n, ptr, "string")
	return ""
}

func (r reader) notify(c *model.Context, scope model.Scope, n *parse.Node) {
	if n == nil {
		return
	}
	if n.Kind != parse.List {
		r.s.Shape(n, "/notify", "list")
	}
	if n.Kind == parse.List || n.Kind == parse.String {
		if text := r.command(n, "/notify"); text != "" {
			r.s.Hook(c, scope, "notify", "", model.HandlerCommand, text, n.Line, "/notify", false)
		}
	}
}

// table returns n when it is a map, and notes any other value.
func (r reader) table(n *parse.Node, ptr string) *parse.Node {
	if n == nil || n.Kind != parse.Map {
		r.s.Shape(n, ptr, "map")
		return nil
	}
	return n
}

func (r reader) str(n *parse.Node, ptr string) string {
	if n == nil {
		return ""
	}
	v, ok := n.Str()
	if !ok {
		r.s.Shape(n, ptr, "string")
	}
	return v
}

func (r reader) unknownValue(ptr, msg string) {
	r.s.Note(model.Note{Reason: collect.ReasonUnknownValue, Source: r.s.Src, Path: r.s.In.File.Path,
		Pointer: model.T(ptr), Message: model.T(msg)})
}

func entries(n *parse.Node) []parse.Entry {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	return n.Entries
}

func defaultFirst(profiles *parse.Node, def string) []parse.Entry {
	var first, rest []parse.Entry
	for _, e := range entries(profiles) {
		if e.Key == def {
			first = append(first, e)
		} else {
			rest = append(rest, e)
		}
	}
	return append(first, rest...)
}
