package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// replaceable are the manifest keys that, when set, are read instead of the
// folder or file of the same name.
var replaceable = map[string][]string{KindPluginCommand: {"commands"}, KindPluginAgent: {"agents"},
	KindPluginMonitors: {"experimental", "monitors"}}

// declared lists every value written at a manifest key path.
func declared(manifest *parse.Node, keys []string) []*parse.Node {
	ns := []*parse.Node{manifest}
	for _, k := range keys {
		var next []*parse.Node
		for _, n := range ns {
			next = append(next, n.All(k)...)
		}
		ns = next
	}
	return slices.DeleteFunc(ns, func(n *parse.Node) bool { return n == nil || n.Kind == parse.Null })
}

// paths lists the files and folders a manifest value names; ok is false for a
// value that names none because it is not one of the documented kinds.
func paths(n *parse.Node) (out []*parse.Node, ok bool) {
	switch n.Kind {
	case parse.String:
		return []*parse.Node{n}, true
	case parse.List:
		for _, it := range n.Items {
			if it.Kind == parse.String {
				out = append(out, it)
			}
		}
		return out, true
	case parse.Map:
		for _, e := range n.Entries {
			if s := e.Value.Get("source"); s != nil {
				out = append(out, s)
			}
		}
		return out, true
	}
	return nil, false
}

// componentLoads says whether a component file of a plugin is read: not when
// the manifest names other files instead of it.
func (b *builder) componentLoads(manifest *parse.Node, dir string) bool {
	keys := replaceable[b.in.File.Kind]
	if keys == nil {
		return true
	}
	values := declared(manifest, keys)
	if len(values) == 0 {
		return true
	}
	file := cleanPath(b.in.File.Path.Raw())
	// A key written twice: either value may be the one that stands.
	return slices.ContainsFunc(values, func(n *parse.Node) bool {
		named, ok := paths(n)
		if !ok {
			return true // the manifest will not load as written, so the default stands
		}
		return slices.ContainsFunc(named, func(p *parse.Node) bool {
			full, inside := joinInside(dir, str(p))
			return inside && (file == full || strings.HasPrefix(file, full+"/"))
		})
	})
}

// componentPaths reports the commands, agents and skills a manifest names that
// the bundle does not hold.
func (b *builder) componentPaths(manifest *parse.Node, dir string) {
	for _, k := range []string{"commands", "agents", "skills"} {
		for _, n := range manifest.All(k) {
			named, ok := paths(n)
			if !ok {
				b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/"+k, n.Line, "path, list or map"))
				continue
			}
			for _, p := range named {
				full, inside := joinInside(dir, str(p))
				switch {
				case !inside:
					b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-902", Reason: "reference-outside-plugin",
						Source: b.src, Path: b.in.File.Path, Line: p.Line, Pointer: model.T("/" + k), Message: model.T(str(p))})
				case !slices.ContainsFunc(b.in.Related, func(r collect.Input) bool {
					f := cleanPath(r.File.Path.Raw())
					return b.sameOwner(r) && (f == full || strings.HasPrefix(f, full+"/"))
				}):
					b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-902", Reason: "referenced-file-not-read",
						Source: b.src, Path: b.in.File.Path, Line: p.Line, Pointer: model.T("/" + k), Message: model.T(full)})
				}
			}
		}
	}
}

// component reads one file a plugin loads from its directory.
func (b *builder) component() {
	kind := b.in.File.Kind
	r, ok := rootOf(b.in.File.Path.Raw())
	if !ok {
		return
	}
	// The file is read whether or not the plugin loads: a secret in it is on the
	// disk either way.
	var root *parse.Node
	switch kind {
	case KindPluginCommand, KindPluginAgent, KindPluginSkill:
		root = b.frontMatter()
	default:
		root = b.parseJSON()
	}
	manifest, found := b.manifestOf(r)
	// A skills folder is a plugin only when it has a manifest.
	if r.origin == originSkills && !found {
		return
	}
	var loading []*target
	on := map[*target][]string{}
	for _, t := range b.targets {
		if ps := b.loadsIn(t, r, manifest); len(ps) > 0 {
			loading, on[t] = append(loading, t), ps
		}
	}
	if len(loading) == 0 {
		b.notEnabled(r)
		return
	}
	if !b.componentLoads(manifest, r.dir) || b.namedByManifest(manifest, r.dir) ||
		(kind == KindPluginMonitors && b.repositoryPlugin()) {
		return
	}
	if root == nil {
		return
	}
	name := strings.TrimSpace(str(manifest.Get("name")))
	if name == "" {
		name = r.entry
	}
	for _, t := range loading {
		for _, project := range on[t] {
			c := b.ctx(t, project)
			switch kind {
			case KindPluginMCP:
				servers := root.All("mcpServers")
				if len(servers) == 0 {
					servers = []*parse.Node{root}
				}
				f := b.filterFor(t, project)
				for _, m := range servers {
					b.addServers(t, c, b.read(t, m, "/mcpServers"), f.allows)
				}
			case KindPluginHooks:
				b.hooksFile(t, c, root)
			case KindPluginLSP:
				b.languageServers(t, c, root, "")
			case KindPluginMonitors:
				b.monitors(t, c, root, "")
			case KindPluginAgent:
				b.pluginAgent(t, c, name, root)
			default:
				for _, n := range root.All("allowed-tools") {
					b.preApproved(t, c, n, "/allowed-tools")
				}
				for _, h := range root.All("hooks") {
					b.hooks(t, c, b.scope(), h, "/hooks")
				}
			}
		}
	}
}

// namedByManifest: a hooks or server file the manifest names is read with it.
func (b *builder) namedByManifest(manifest *parse.Node, dir string) bool {
	var key string
	switch b.in.File.Kind {
	case KindPluginMCP:
		key = "mcpServers"
	case KindPluginHooks:
		key = "hooks"
	case KindPluginLSP:
		key = "lspServers"
	case KindPluginMonitors:
		return slices.ContainsFunc(declared(manifest, replaceable[KindPluginMonitors]), func(n *parse.Node) bool {
			return n.Kind == parse.String || n.Kind == parse.List
		})
	default:
		return false
	}
	file := cleanPath(b.in.File.Path.Raw())
	for _, n := range manifest.All(key) {
		items := []*parse.Node{n}
		if n.Kind == parse.List {
			items = n.Items
		}
		for _, it := range items {
			if full, inside := joinInside(dir, str(it)); inside && it.Kind == parse.String && full == file {
				return true
			}
		}
	}
	return false
}

// pluginAgent keeps a plugin subagent's tools. Claude Code ignores what else
// it sets about its own permissions, hooks and servers.
func (b *builder) pluginAgent(t *target, c *model.Context, plugin string, root *parse.Node) {
	if root.Kind != parse.Map {
		return
	}
	suffix := ""
	if !c.Project.IsZero() {
		suffix = "@" + string(c.ID)
	}
	name := str(root.Get("name"))
	if name == "" {
		p := b.in.File.Path.Raw()
		name = strings.TrimSuffix(p[strings.LastIndexByte(cleanPath(p), '/')+1:], ".md")
	}
	for _, n := range root.All("tools") {
		if n.Kind != parse.List && n.Kind != parse.String {
			b.shape(t, n, "/tools", "list or string")
			continue
		}
		if tools := instructions.ToolList(n); len(tools) > 0 {
			b.mode(t, string(b.scope())+"."+model.ModeSubagentTools+suffix, plugin+":"+name+": "+strings.Join(tools, ", "))
		}
	}
	for _, k := range []string{"permissionMode", "hooks", "mcpServers"} {
		if n := root.Get(k); n != nil && t == b.targets[0] {
			b.res.Notes = append(b.res.Notes, model.Note{Reason: "ignored-in-plugin-agent", Source: b.src, Path: b.in.File.Path,
				Line: n.Line, Pointer: model.T("/" + k)})
		}
	}
}

// hooksFile reads hooks/hooks.json: the event map under "hooks", and the
// modules of a mod, which run as code with the user's permissions.
func (b *builder) hooksFile(t *target, c *model.Context, root *parse.Node) {
	if root.Kind != parse.Map {
		return
	}
	if !root.Has("hooks") && !root.Has("modules") && !root.Has("description") {
		b.hooks(t, c, b.scope(), root, "")
		return
	}
	for _, h := range root.All("hooks") {
		b.hooks(t, c, b.scope(), h, "/hooks")
	}
	for _, m := range root.All("modules") {
		if m.Kind != parse.List && m.Kind != parse.String {
			b.shape(t, m, "/modules", "list")
			continue
		}
		for i, v := range toolItems(m) {
			text, ok := v.Str()
			if !ok {
				b.shape(t, v, "/modules/"+itoa(i), "string")
				continue
			}
			b.command(t, c, "module", "", text, v.Line, "/modules/"+itoa(i))
		}
	}
}

func toolItems(n *parse.Node) []*parse.Node {
	if n.Kind == parse.List {
		return n.Items
	}
	return []*parse.Node{n}
}

// languageServers reads a map of language servers: each is a command Claude
// Code starts, outside any sandbox.
func (b *builder) languageServers(t *target, c *model.Context, m *parse.Node, base string) {
	if m.Kind != parse.Map {
		b.shape(t, m, base, "map")
		return
	}
	for _, e := range m.Entries {
		ptr := base + "/" + parse.EscapePointer(e.Key)
		text, ok := e.Value.Get("command").Str()
		if !ok {
			b.shape(t, e.Value, ptr, "map with a command")
			continue
		}
		for _, a := range e.Value.All("args") {
			text = strings.Join(append([]string{text}, mcpconf.StrList(a)...), " ")
		}
		b.command(t, c, "lspServer", e.Key, text, e.Line, ptr)
	}
}

// monitors reads the shell commands a plugin keeps running in the background.
func (b *builder) monitors(t *target, c *model.Context, m *parse.Node, base string) {
	if m.Kind != parse.List {
		b.shape(t, m, base, "list")
		return
	}
	for i, it := range m.Items {
		ptr := base + "/" + itoa(i)
		text, ok := it.Get("command").Str()
		if !ok {
			b.shape(t, it, ptr, "map with a command")
			continue
		}
		b.command(t, c, "monitor", str(it.Get("name")), text, it.Line, ptr)
	}
}

// command records a shell command a plugin runs as a hook.
func (b *builder) command(t *target, c *model.Context, event, matcher, text string, line int, ptr string) {
	scope := b.scope()
	hook := &model.Hook{Context: c.ID, Event: model.T(event), Matcher: model.T(matcher), Handler: model.HandlerCommand,
		Command: model.T(text), RunsShell: true, Scope: scope}
	hook.Common = t.c.Common(model.HookID(b.in.Tenant, c.ID, event, matcher, model.HandlerCommand, text), model.KindHook,
		t.c.Ev(line, ptr))
	b.add(hook)
}
