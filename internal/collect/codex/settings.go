package codex

import (
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// settings are what one layer of the config sets; "" means it does not say.
type settings struct{ approval, sandbox, network, search string }

// defaults is what Codex does when no layer says.
var defaults = settings{approval: "on-request", sandbox: "workspace-write", network: "false", search: "false"}

func (v settings) over(under settings) settings {
	pick := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	return settings{pick(v.approval, under.approval), pick(v.sandbox, under.sandbox),
		pick(v.network, under.network), pick(v.search, under.search)}
}

// only keeps the settings that which sets.
func (v settings) only(which settings) settings {
	keep := func(val, set string) string {
		if set == "" {
			return ""
		}
		return val
	}
	return settings{keep(v.approval, which.approval), keep(v.sandbox, which.sandbox),
		keep(v.network, which.network), keep(v.search, which.search)}
}

// level is the sandbox of settings that have their defaults filled in.
func (v settings) level() model.Sandbox {
	switch v.sandbox {
	case "read-only":
		return model.SandboxReadOnly
	case "workspace-write":
		if v.network == "true" {
			return model.SandboxWorkspaceWrite
		}
		return model.SandboxWorkspaceWriteNoNetwork
	case "danger-full-access":
		return model.SandboxNone
	}
	return model.SandboxUnknown
}

type noter func(n *parse.Node, ptr, want string)

func silent(*parse.Node, string, string) {}

// readSettings reads one layer; a value that cannot be read takes the riskier
// reading.
func readSettings(m *parse.Node, ptr string, note noter) settings {
	v := settings{
		approval: word(m.Get("approval_policy"), ptr+"/approval_policy", note),
		sandbox:  word(m.Get("sandbox_mode"), ptr+"/sandbox_mode", note),
		search:   webSearch(m, ptr, note),
	}
	switch w := m.Get("sandbox_workspace_write"); {
	case w == nil || w.Kind == parse.Null:
	case w.Kind != parse.Map:
		note(w, ptr+"/sandbox_workspace_write", "map")
		v.network = "true"
	default:
		v.network = flag(w.Get("network_access"), ptr+"/sandbox_workspace_write/network_access", note)
	}
	return v
}

func word(n *parse.Node, ptr string, note noter) string {
	if n == nil || n.Kind == parse.Null {
		return ""
	}
	if s, ok := n.Str(); ok && strings.TrimSpace(s) != "" {
		return s
	}
	note(n, ptr, "string")
	return "unknown"
}

func flag(n *parse.Node, ptr string, note noter) string {
	if n == nil || n.Kind == parse.Null {
		return ""
	}
	if n.Kind == parse.Bool {
		return n.Value
	}
	note(n, ptr, "boolean")
	return "true"
}

// webSearch is "true" when any of the places that switch the tool on does.
func webSearch(m *parse.Node, ptr string, note noter) string {
	found := ""
	add := func(v string) {
		if v == "true" || found == "" {
			found = v
		}
	}
	switch n := m.Get("web_search"); {
	case n == nil || n.Kind == parse.Null:
	case n.Kind == parse.Bool:
		add(n.Value)
	case n.Kind == parse.String && n.Value == "disabled":
		add("false")
	case n.Kind == parse.String:
		add("true")
	default:
		note(n, ptr+"/web_search", "string")
		add("true")
	}
	for _, t := range []struct{ table, key string }{
		{"tools", "web_search"}, {"features", "web_search"}, {"features", "web_search_request"},
	} {
		tab := m.Get(t.table)
		if tab == nil || tab.Kind == parse.Null {
			continue
		}
		if tab.Kind != parse.Map {
			note(tab, ptr+"/"+t.table, "map")
			add("true")
			continue
		}
		if n := tab.Get(t.key); n != nil && n.Kind == parse.Map {
			add("true")
		} else {
			add(flag(n, ptr+"/"+t.table+"/"+t.key, note))
		}
	}
	return found
}

// layer is the user config as it bears on a project.
type layer struct {
	base     settings
	profile  string
	profiles *parse.Node
}

func layerOf(root *parse.Node) layer {
	def, _ := root.Get("profile").Str()
	return layer{base: readSettings(root, "", silent), profile: def, profiles: root.Get("profiles")}
}

// selected is the profile in force in a project whose config is root: its
// values win over the config files.
func (l layer) selected(root *parse.Node) settings {
	name := l.profile
	if own, ok := root.Get("profile").Str(); ok && own != "" {
		name = own
	}
	return l.named(root, name)
}

// named is one profile as the user config and a project file declare it.
func (l layer) named(root *parse.Node, name string) settings {
	var v settings
	if p := l.profiles.Get(name); p != nil && p.Kind == parse.Map {
		v = readSettings(p, "", silent)
	}
	if p := root.Get("profiles").Get(name); p != nil && p.Kind == parse.Map {
		v = readSettings(p, "", silent).over(v)
	}
	return v
}

func isProject(f collect.File) bool {
	return f.Scope == string(model.ScopeProject) || f.Scope == string(model.ScopeLocal)
}

// userConfigs are the same user's own config files beside this one.
func userConfigs(in collect.Input) []collect.Input {
	var out []collect.Input
	for _, r := range in.Related {
		if r.File.Kind == KindConfig && r.File.User.Raw() == in.File.User.Raw() && !isProject(r.File) {
			out = append(out, r)
		}
	}
	return out
}

func userLayer(in collect.Input) layer {
	for _, r := range userConfigs(in) {
		if t, refusal := collect.TreeOf(r, parse.TOML, parse.ConfigLimits(nil)); refusal == nil && t != nil {
			return layerOf(t.Root)
		}
	}
	return layer{}
}

// trust says whether Codex reads a project's config file; the later values win
// when two readings disagree.
type trust int

const (
	trustNo trust = iota
	trustUnlisted
	trustUnknown
	trustYes
)

func trustOf(in collect.Input, project string) trust {
	configs := userConfigs(in)
	if len(configs) == 0 || project == "" {
		return trustUnknown
	}
	out := trustNo
	for _, r := range configs {
		out = max(out, trustIn(r, project, in.File.User.Raw()))
	}
	return out
}

func trustIn(r collect.Input, project, user string) trust {
	t, refusal := collect.TreeOf(r, parse.TOML, parse.ConfigLimits(nil))
	if refusal != nil || t == nil || r.File.Truncated || len(collect.TreeNotes(r, t)) > 0 {
		return trustUnknown
	}
	projects := t.Root.Get("projects")
	if projects == nil {
		return trustUnlisted
	}
	if projects.Kind != parse.Map {
		return trustUnknown
	}
	out, nearest := trustUnlisted, 0
	for _, e := range projects.Entries {
		p := collect.ProjectKey(e.Key, user)
		if p == "" || (p != project && !strings.HasPrefix(project, strings.TrimSuffix(p, "/")+"/")) || len(p) < nearest {
			continue
		}
		level := entryTrust(e.Value)
		if len(p) == nearest {
			level = max(level, out)
		}
		out, nearest = level, len(p)
	}
	return out
}

func entryTrust(n *parse.Node) trust {
	if n == nil || n.Kind != parse.Map {
		return trustUnknown
	}
	v := n.Get("trust_level")
	if v == nil {
		return trustUnlisted
	}
	switch s, _ := v.Str(); s {
	case "trusted":
		return trustYes
	case "untrusted":
		return trustNo
	}
	return trustUnknown
}
