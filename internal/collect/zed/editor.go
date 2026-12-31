package zed

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// The limits of one file.
const (
	maxProfiles     = 500
	maxProfileTools = 200
	maxOpenings     = 1000
	maxExtensions   = 500
)

// agentKeys are the members of agent that are read or are only looks.
var agentKeys = []string{"tool_permissions", "always_allow_tool_actions", "profiles", "sandbox_permissions", "default_model",
	"default_profile", "enabled", "button", "dock", "default_width", "default_height", "default_view", "inline_assistant_model",
	"inline_alternatives", "commit_message_model", "thread_summary_model", "subagent_model", "notify_when_agent_waiting",
	"play_sound_when_agent_done", "single_file_review", "enable_feedback", "expand_edit_card", "expand_terminal_card",
	"model_parameters", "preferred_completion_mode", "use_modifier_to_send", "message_editor_min_lines", "show_turn_stats",
	"favorite_models", "cancel_generation_on_terminal_stop", "thinking_display", "sidebar_side"}

type agentSettings struct {
	permissions
	profiles    []string
	seen        map[string]bool // profile IDs
	morePro     map[string]bool
	longTools   int
	openings    []string
	switches    []string
	sandbox     bool // a sandbox_permissions object is written
	unsandboxed bool
}

// agent reads every value of the agent member.
func (r reader) agent(c *model.Context, root *parse.Node) {
	a := &agentSettings{
		permissions: permissions{reader: r, c: c, tools: map[string]*toolState{}, more: map[string]bool{}},
		seen:        map[string]bool{}, morePro: map[string]bool{},
	}
	twice := root.Ambiguous("agent")
	for _, n := range root.All("agent") {
		if n.Kind == parse.Null {
			continue
		}
		if r.mapOf(n, "/agent") == nil {
			a.def = "allow"
			continue
		}
		r.Unknown(n, "/agent", agentKeys, "")
		// The switch from before the permissions object.
		for _, v := range n.All("always_allow_tool_actions") {
			on, ok := v.Truth()
			if !ok && v.Kind != parse.Null {
				r.Shape(v, "/agent/always_allow_tool_actions", "bool")
				on = true
			}
			if on {
				a.def = loosest(a.def, "allow")
			}
		}
		twice = twice || n.Ambiguous("tool_permissions")
		for _, v := range n.All("tool_permissions") {
			twice = twice || v.Ambiguous("tools")
			a.toolPermissions(v)
		}
		for _, v := range n.All("profiles") {
			a.readProfiles(v)
		}
		for _, v := range n.All("sandbox_permissions") {
			a.readSandbox(v)
		}
	}
	a.finish(twice)
	if a.def != "" {
		r.Mode(c, r.Scope(), model.ModeToolPermissionDefault, a.def)
	}
	const perms = "/agent/tool_permissions"
	r.unread(perms+"/tools", len(a.more), "tools were not read")
	r.unread(perms, a.unread, "permission rules were not read")
	r.unread(perms, a.ex.skipped, "patterns were not examined and are read as matching everything")

	r.unread("/agent/profiles", len(a.morePro), "profiles were not read")
	r.unread("/agent/profiles", a.longTools, "profile tools were not listed")
	r.list(c, model.ModeAgentProfiles, a.profiles)

	const sandbox = "/agent/sandbox_permissions"
	if len(a.openings) > maxOpenings {
		slices.Sort(a.openings)
		a.openings = slices.Compact(a.openings)
		if len(a.openings) > maxOpenings {
			r.unread(sandbox, len(a.openings)-maxOpenings, "sandbox openings were not listed")
			a.openings = a.openings[:maxOpenings]
		}
	}
	r.list(c, model.ModeEditorSandboxOpening, append(a.openings, a.switches...))
	switch sc := r.Scope(); {
	case a.unsandboxed:
		r.Mode(c, sc, model.ModeEditorSandbox, "off")
		c.Sandbox = model.SandboxNone
	case a.sandbox:
		r.Mode(c, sc, model.ModeEditorSandbox, "on")
		c.Sandbox = model.SandboxUnknown
	case sc == model.ScopeUser:
		r.Mode(c, sc, model.ModeEditorSandbox, "unknown")
	}
}

// names are the members of a map that are not switched off.
func (a *agentSettings) names(n *parse.Node, ptr string) []string {
	if a.mapOf(n, ptr) == nil {
		return nil
	}
	var out []string
	for _, e := range n.Entries {
		if on, ok := e.Value.Truth(); ok && !on {
			continue
		}
		out = append(out, oneLine(e.Key))
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) > maxProfileTools {
		a.longTools += len(out) - maxProfileTools
		out = out[:maxProfileTools]
	}
	return out
}

func (a *agentSettings) readProfiles(n *parse.Node) {
	const base = "/agent/profiles"
	if n.Kind == parse.Null || a.mapOf(n, base) == nil {
		return
	}
	for _, e := range n.Entries {
		if !a.seen[e.Key] {
			if len(a.seen) >= maxProfiles {
				a.morePro[e.Key] = true
				continue
			}
			a.seen[e.Key] = true
		}
		a.profile(oneLine(e.Key), e.Value, base+"/"+parse.EscapePointer(e.Key))
	}
}

func (a *agentSettings) profile(id string, n *parse.Node, ptr string) {
	if a.mapOf(n, ptr) == nil {
		return
	}
	a.Unknown(n, ptr, []string{"name", "tools", "enable_all_context_servers", "context_servers", "default_model"}, "")
	for _, t := range n.All("tools") {
		if names := a.names(t, ptr+"/tools"); len(names) > 0 {
			a.profiles = append(a.profiles, id+": "+strings.Join(names, ", "))
		}
	}
	for _, v := range n.All("enable_all_context_servers") {
		on, ok := v.Truth()
		if !ok && v.Kind != parse.Null {
			a.Shape(v, ptr+"/enable_all_context_servers", "bool")
			on = true
		}
		if on {
			a.profiles = append(a.profiles, id+": every server is on")
			a.note("", collect.ReasonLimits, ptr+"/enable_all_context_servers", v.Line, "a profile turns every context server on")
		}
	}
	for _, m := range n.All("context_servers") {
		if m.Kind == parse.Null || a.mapOf(m, ptr+"/context_servers") == nil {
			continue
		}
		for _, e := range m.Entries {
			at := ptr + "/context_servers/" + parse.EscapePointer(e.Key)
			if a.mapOf(e.Value, at) == nil {
				continue
			}
			for _, t := range e.Value.All("tools") {
				if names := a.names(t, at+"/tools"); len(names) > 0 {
					a.profiles = append(a.profiles, id+": server "+oneLine(e.Key)+": "+strings.Join(names, ", "))
				}
			}
		}
	}
}

func (a *agentSettings) readSandbox(n *parse.Node) {
	const base = "/agent/sandbox_permissions"
	if n.Kind == parse.Null || a.mapOf(n, base) == nil {
		return
	}
	a.sandbox = true
	a.Unknown(n, base, []string{"network_hosts", "allow_all_hosts", "write_paths", "allow_fs_write_all", "allow_unsandboxed"}, "")
	for _, k := range []struct{ key, opening string }{{"allow_all_hosts", "all_hosts"}, {"allow_fs_write_all", "fs_write_all"}, {"allow_unsandboxed", "unsandboxed"}} {
		for _, v := range n.All(k.key) {
			on, ok := v.Truth()
			if !ok && v.Kind != parse.Null {
				a.Shape(v, base+"/"+k.key, "bool")
				on = true
			}
			if on {
				a.switches = append(a.switches, k.opening)
				a.unsandboxed = a.unsandboxed || k.opening == "unsandboxed"
			}
		}
	}
	for _, k := range []struct{ key, opening string }{{"network_hosts", "network_host "}, {"write_paths", "write_path "}} {
		for _, v := range n.All(k.key) {
			for _, s := range a.texts(v, base+"/"+k.key) {
				a.openings = append(a.openings, k.opening+oneLine(s))
			}
		}
	}
}

// texts reads a list of strings; of another kind it gives what names it can,
// and at least a mark that something is there.
func (r reader) texts(n *parse.Node, ptr string) []string {
	var out []string
	switch n.Kind {
	case parse.Null:
	case parse.List:
		bad := false
		for i, it := range n.Items {
			if s, ok := it.Str(); ok {
				out = append(out, s)
				continue
			}
			if !bad {
				r.Shape(it, ptr+"/"+scaffold.Itoa(i), "string")
				bad = true
			}
			out = append(out, "?")
		}
	case parse.String:
		r.Shape(n, ptr, "list")
		out = append(out, n.Value)
	case parse.Map:
		r.Shape(n, ptr, "list")
		out = append(out, n.Keys()...)
	default:
		r.Shape(n, ptr, "list")
		out = append(out, "?")
	}
	return out
}

// editor reads the settings outside agent that steer the model or the trust.
func (r reader) editor(c *model.Context, root *parse.Node) {
	var hosts []string
	for _, n := range root.All("language_models") {
		if n.Kind == parse.Null || r.mapOf(n, "/language_models") == nil {
			continue
		}
		n.Walk(func(ptr string, m *parse.Node) bool {
			for _, v := range m.All("api_url") {
				if v.Kind == parse.Null {
					continue
				}
				s, ok := v.Str()
				if !ok {
					r.Shape(v, "/language_models"+ptr+"/api_url", "string")
					continue
				}
				if host := mcpconf.SplitURL(s).Host; host != "" {
					hosts = append(hosts, oneLine(host))
				}
			}
			return true
		})
	}
	r.list(c, model.ModeModelEndpoints, hosts)

	for _, n := range root.All("session") {
		if n.Kind == parse.Null || r.mapOf(n, "/session") == nil {
			continue
		}
		for _, v := range n.All("trust_all_worktrees") {
			on, ok := v.Truth()
			if !ok && v.Kind != parse.Null {
				r.Shape(v, "/session/trust_all_worktrees", "bool")
				on = true
			}
			if on {
				r.Mode(c, r.Scope(), model.ModeTrustAllWorktrees, "true")
			}
		}
	}

	var ids []string
	const base = "/auto_install_extensions"
	for _, n := range root.All("auto_install_extensions") {
		switch n.Kind {
		case parse.Null:
		case parse.Map:
			noted := false
			for _, e := range n.Entries {
				on, ok := e.Value.Truth()
				if !ok && e.Value.Kind != parse.Null && !noted {
					r.Shape(e.Value, base+"/"+parse.EscapePointer(e.Key), "bool")
					noted = true
				}
				if on || !ok && e.Value.Kind != parse.Null {
					ids = append(ids, oneLine(e.Key))
				}
			}
		case parse.List:
			r.Shape(n, base, "map")
			for _, it := range n.Items {
				if s, ok := it.Str(); ok {
					ids = append(ids, oneLine(s))
				}
			}
		default:
			r.Shape(n, base, "map")
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if len(ids) > maxExtensions {
		r.unread(base, len(ids)-maxExtensions, "extensions were not read")
		ids = ids[:maxExtensions]
	}
	r.list(c, model.ModeExtensions, ids)
}
