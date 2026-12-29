package claudecode

import (
	"path"
	"regexp"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// manifestOf is the plugin's plugin.json among the files of the bundle: whether
// there is one, and what it says when it can be read.
func (b *builder) manifestOf(r pluginRoot) (root *parse.Node, found bool) {
	want := r.dir + "/.claude-plugin/plugin.json"
	for _, in := range append([]collect.Input{b.in}, b.in.Related...) {
		if in.File.Kind == KindPlugin && cleanPath(in.File.Path.Raw()) == want && b.sameOwner(in) {
			if t := b.treeOf(in); t != nil && t.Root.Kind == parse.Map {
				return t.Root, true
			}
			return nil, true
		}
	}
	return nil, false
}

func (b *builder) sameOwner(r collect.Input) bool {
	return r.File.User.Raw() == b.in.File.User.Raw() && r.File.Scope == b.in.File.Scope
}

// plugin reads .claude-plugin/plugin.json: a Skill for the plugin, and the
// servers, hooks and commands it declares. Each may be written inline, as the
// path of a file, or as a list of those. A path is resolved against the files
// of the bundle; one that was not collected is reported, because what it holds
// is not known.
func (b *builder) plugin() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	dir := parentDir(parentDir(b.in.File.Path.Raw()))
	r, ok := rootOf(b.in.File.Path.Raw())
	if !ok || r.dir != cleanPath(dir) {
		r = pluginRoot{dir: cleanPath(dir), entry: dir[strings.LastIndexByte(dir, '/')+1:]}
		if m, ok := rootOf(b.in.File.Path.Raw()); ok {
			r.origin, r.market = m.origin, m.market
		}
	}
	name := str(root.Get("name"))
	if name == "" {
		name = r.entry
	}
	source := pluginSource(root, b.in.File.Path.Raw())
	version, badVersion := instructions.DeclaredVersion(root)
	if badVersion != nil && len(b.targets) > 0 {
		b.shape(b.targets[0], badVersion, "/version", "plain version")
	}
	for ti, t := range b.targets {
		on := b.loadsIn(t, r, root)
		if len(on) == 0 {
			if ti == 0 {
				b.notEnabled(r)
			}
			continue
		}
		// Its bin folder and scripts are not collected, so it reads as carrying them.
		s := &model.Skill{Name: model.T(name), Source: model.T(source), Dir: model.T(dir), Digest: b.in.File.SHA256,
			Version: model.T(version), HasScripts: true, Agent: t.agent.ID}
		s.Common = t.c.Common(model.SkillID(b.in.Tenant, t.agent.ID, dir, b.in.File.SHA256), model.KindSkill, t.c.Ev(root.Line, ""))
		s.Ambiguous = root.Ambiguous("name")
		b.add(s)
		for _, project := range on {
			c := b.ctx(t, project)
			f := b.filterFor(t, project)
			for _, m := range root.All("mcpServers") {
				b.pluginServers(t, c, f, m, dir)
			}
			for _, h := range root.All("hooks") {
				b.pluginHooks(t, c, h, dir)
			}
			for _, n := range root.All("lspServers") {
				b.pluginDeclared(t, c, n, dir, "/lspServers", b.languageServers)
			}
			for _, x := range root.All("experimental") {
				for _, n := range x.All("monitors") {
					if !b.repositoryPlugin() {
						b.pluginDeclared(t, c, n, dir, "/experimental/monitors", b.monitors)
					}
				}
			}
			for _, m := range root.All("commands") {
				b.inlineCommands(t, c, name, m)
			}
		}
		if ti == 0 {
			b.componentPaths(root, dir)
			b.res.Notes = append(b.res.Notes, model.Note{Reason: collect.ReasonLimits, Source: b.src, Path: b.in.File.Path,
				Message: model.T("a plugin's bin folder, scripts, output styles, themes and workflows are not collected, nor are files its manifest names outside the standard layout")})
		}
	}
}

// repositoryPlugin is a plugin a repository carries: its monitors do not load.
func (b *builder) repositoryPlugin() bool {
	s := b.scope()
	return s == model.ScopeProject || s == model.ScopeLocal
}

// pluginDeclared reads a manifest value written inline, as a path, or as a list
// of paths, with the reader of the file it replaces.
func (b *builder) pluginDeclared(t *target, c *model.Context, n *parse.Node, dir, ptr string,
	read func(*target, *model.Context, *parse.Node, string)) {
	switch {
	case n.Kind == parse.String:
		if r, tree, _ := b.referenced(t, n, dir, ptr); tree != nil {
			tf := *t
			tf.c.Source, tf.c.Path = collect.SourceID(*r), r.File.Path
			read(&tf, c, tree.Root, ptr)
		}
	case n.Kind == parse.List && len(n.Items) > 0 && n.Items[0].Kind == parse.String:
		for i, it := range n.Items {
			b.pluginDeclared(t, c, it, dir, ptr+"/"+itoa(i), read)
		}
	default:
		read(t, c, n, ptr)
	}
}

// inlineCommands reads the commands a manifest writes as a map: a command's
// allowedTools run without asking.
func (b *builder) inlineCommands(t *target, c *model.Context, plugin string, m *parse.Node) {
	if m.Kind != parse.Map {
		return
	}
	for _, e := range m.Entries {
		ptr := "/commands/" + parse.EscapePointer(e.Key) + "/allowedTools"
		for _, n := range e.Value.All("allowedTools") {
			b.preApproved(t, c, n, ptr)
		}
	}
}

// preApproved makes an allow rule of each tool a command or skill lists: it
// runs them without asking while it is in use.
func (b *builder) preApproved(t *target, c *model.Context, n *parse.Node, ptr string) {
	switch n.Kind {
	case parse.Null:
		return
	case parse.String:
	case parse.List:
		b.listOfStrings(t, n, ptr)
	default:
		b.shape(t, n, ptr, "list or string")
		return
	}
	scope := b.scope()
	if scope == model.ScopeUser && !c.Project.IsZero() {
		scope = model.ScopeLocal // a plugin one project enables pre-approves there alone
	}
	for i, rule := range instructions.ToolList(n) {
		b.permission(t, c, scope, model.DecisionAllow, rule, b.in.File.Path.Raw(), ptr+"/"+itoa(i), n.Line, false)
	}
}

// pluginServers reads the plugin's mcpServers: a map of definitions, the path
// of a file, or a list of paths and maps.
func (b *builder) pluginServers(t *target, uc *model.Context, f filter, m *parse.Node, dir string) {
	switch m.Kind {
	case parse.Map:
		b.addServers(t, uc, b.read(t, m, "/mcpServers"), f.allows)
	case parse.String:
		b.pluginServerFile(t, uc, f, m, dir, "/mcpServers")
	case parse.List:
		for i, it := range m.Items {
			ptr := "/mcpServers/" + itoa(i)
			switch it.Kind {
			case parse.Map:
				b.addServers(t, uc, b.read(t, it, ptr), f.allows)
			case parse.String:
				b.pluginServerFile(t, uc, f, it, dir, ptr)
			default:
				b.shapeOnce(t, collect.ShapeNote(b.in, ptr, it.Line, "path or map"))
			}
		}
	default:
		b.shapeOnce(t, collect.ShapeNote(b.in, "/mcpServers", m.Line, "map, path or list"))
	}
}

func (b *builder) pluginServerFile(t *target, uc *model.Context, f filter, n *parse.Node, dir, ptr string) {
	r, tree, _ := b.referenced(t, n, dir, ptr)
	if tree == nil {
		return
	}
	servers := tree.Root.Get("mcpServers")
	if servers == nil {
		servers = tree.Root
	}
	tf := *t
	tf.c.Source, tf.c.Path = collect.SourceID(*r), r.File.Path
	b.addServers(&tf, uc, b.read(&tf, servers, "/mcpServers"), f.allows)
}

// pluginHooks reads the plugin's hooks: a map (with or without a wrapping
// "hooks" key), the path of a file, or a list of those.
func (b *builder) pluginHooks(t *target, uc *model.Context, h *parse.Node, dir string) {
	switch h.Kind {
	case parse.Map:
		b.pluginHookMap(t, uc, h, "/hooks")
	case parse.String:
		b.pluginHookFile(t, uc, h, dir, "/hooks")
	case parse.List:
		for i, it := range h.Items {
			ptr := "/hooks/" + itoa(i)
			switch it.Kind {
			case parse.Map:
				b.pluginHookMap(t, uc, it, ptr)
			case parse.String:
				b.pluginHookFile(t, uc, it, dir, ptr)
			default:
				b.shapeOnce(t, collect.ShapeNote(b.in, ptr, it.Line, "path or map"))
			}
		}
	default:
		b.shapeOnce(t, collect.ShapeNote(b.in, "/hooks", h.Line, "map, path or list"))
	}
}

func (b *builder) pluginHookMap(t *target, uc *model.Context, h *parse.Node, base string) {
	if h.Has("hooks") {
		b.hooks(t, uc, b.scope(), h.Get("hooks"), base+"/hooks")
		return
	}
	b.hooks(t, uc, b.scope(), h, base)
}

func (b *builder) pluginHookFile(t *target, uc *model.Context, n *parse.Node, dir, ptr string) {
	r, tree, _ := b.referenced(t, n, dir, ptr)
	if tree == nil {
		return
	}
	tf := *t
	tf.c.Source, tf.c.Path = collect.SourceID(*r), r.File.Path
	h := tree.Root
	if w := h.Get("hooks"); w != nil {
		h = w
	}
	b.hooks(&tf, uc, b.scope(), h, "/hooks")
}

// referenced finds the file a plugin names by path among the files of the
// bundle and parses it. The path is only data matched against the bundle's
// entries; nothing is opened. A reference that is absolute, or climbs out of
// the plugin's directory, is named and not resolved; so is a file of another
// user or scope. When the file was not collected, or does not parse, the
// plugin is reported (once, whatever the number of users): what the file holds
// is not known.
func (b *builder) referenced(t *target, n *parse.Node, dir, ptr string) (*collect.Input, *parse.Tree, string) {
	ref := str(n)
	outside := func() (*collect.Input, *parse.Tree, string) {
		if t == b.targets[0] {
			b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-902", Reason: "reference-outside-plugin", Source: b.src,
				Path: b.in.File.Path, Line: n.Line, Pointer: model.T(ptr), Message: model.T(ref)})
		}
		return nil, nil, ""
	}
	full, inside := joinInside(dir, ref)
	if !inside {
		return outside()
	}
	for i := range b.in.Related {
		r := &b.in.Related[i]
		if cleanPath(r.File.Path.Raw()) != full {
			continue
		}
		if r.File.User.Raw() != b.in.File.User.Raw() || r.File.Scope != b.in.File.Scope {
			return outside() // another user's or another scope's entry is not this plugin's file
		}
		if tree := b.treeOf(*r); tree != nil && tree.Root != nil && tree.Root.Kind == parse.Map {
			return r, tree, full
		}
		break
	}
	if t == b.targets[0] {
		b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-902", Reason: "referenced-file-not-read", Source: b.src,
			Path: b.in.File.Path, Line: n.Line, Pointer: model.T(ptr), Message: model.T(full)})
	}
	return nil, nil, full
}

// shapeOnce adds a shape note once, whatever the number of users.
func (b *builder) shapeOnce(t *target, n model.Note) {
	if t == b.targets[0] {
		b.res.Notes = append(b.res.Notes, n)
	}
}

func cleanPath(p string) string { return path.Clean(strings.ReplaceAll(p, `\`, "/")) }

var drivePath = regexp.MustCompile(`^[A-Za-z]:`)

// joinInside resolves a path a plugin names against the plugin's directory.
// It reports false for a reference that is absolute (or names a home or
// drive) or that leaves the directory once cleaned.
func joinInside(dir, ref string) (string, bool) {
	ref = strings.ReplaceAll(ref, `\`, "/")
	if strings.TrimSpace(ref) == "" || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, "~") || drivePath.MatchString(ref) {
		return "", false
	}
	dir = cleanPath(dir)
	full := path.Clean(dir + "/" + ref)
	if full != dir && !strings.HasPrefix(full, dir+"/") {
		return "", false
	}
	return full, true
}

// pluginSource is the plugin's repository, or its marketplace from the path
// it was installed under.
func pluginSource(root *parse.Node, path string) string {
	repo := root.Get("repository")
	if u := str(repo); u != "" {
		return u
	}
	if u := str(repo.Get("url")); u != "" {
		return u
	}
	segs := strings.Split(strings.ReplaceAll(path, `\`, "/"), "/")
	for i, s := range segs {
		if (s == "marketplaces" || s == "cache") && i+1 < len(segs) && i > 0 && segs[i-1] == "plugins" {
			return "marketplace:" + segs[i+1]
		}
	}
	return ""
}
