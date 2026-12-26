package claudecode

import (
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// frontMatter reads a Markdown file's front matter and scans its body for
// hidden text: a skill or a subagent definition steers the agent the way an
// instruction file does.
func (b *builder) frontMatter() *parse.Node {
	b.format = parse.FrontMatter
	var tree *parse.Tree
	var refusal *model.Note
	body, offset := []byte(nil), 0
	if b.in.Text != nil {
		tree, refusal, body, offset = instructions.FrontMatterBody(b.in.Text)
	}
	if b.in.Tree != nil {
		tree, refusal = b.in.Tree, nil
	}
	b.res.Notes = append(b.res.Notes, instructions.Scan(b.in, body, offset)...)
	if refusal != nil {
		n := *refusal
		n.Source, n.Path = b.src, b.in.File.Path
		b.res.Notes = append(b.res.Notes, n)
		b.refused = true
		return nil
	}
	b.tree = tree
	if tree == nil {
		return nil
	}
	return tree.Root
}

// skill reads SKILL.md: its name, its declared tools, and whether the
// directory holds anything besides Markdown (scripts it may run).
func (b *builder) skill() {
	root := b.frontMatter()
	dir := parentDir(b.in.File.Path.Raw())
	name := str(root.Get("name"))
	if strings.TrimSpace(name) == "" {
		name = dir[strings.LastIndexByte(dir, '/')+1:]
	}
	scripts := false
	for _, s := range b.in.File.Siblings {
		n := strings.ToLower(s.Raw())
		if n != "skill.md" && !strings.HasSuffix(n, ".md") {
			scripts = true
		}
	}
	if n := root.Get("allowed-tools"); n != nil && n.Kind != parse.List && n.Kind != parse.String && len(b.targets) > 0 {
		b.shape(b.targets[0], n, "/allowed-tools", "list or string")
	}
	tools := toolList(root.Get("allowed-tools"))
	for _, t := range b.targets {
		s := &model.Skill{Name: model.T(name), Dir: model.T(dir), Digest: b.in.File.SHA256, HasScripts: scripts,
			DeclaredTools: model.Texts(tools...), Agent: t.agent.ID}
		s.Common = t.c.Common(model.SkillID(b.in.Tenant, t.agent.ID, dir, b.in.File.SHA256), model.KindSkill, t.c.Ev(0, ""))
		s.Ambiguous = root.Ambiguous("name") || root.Ambiguous("allowed-tools")
		b.add(s)
	}
}

// toolList reads allowed-tools written as a list or as one string of names
// separated by commas or spaces (a parenthesised specifier stays whole).
func toolList(n *parse.Node) []string {
	if n == nil {
		return nil
	}
	if n.Kind == parse.List {
		return mcpconf.StrList(n)
	}
	s, ok := n.Str()
	if !ok {
		return nil
	}
	var out []string
	depth, start := 0, 0
	for i, r := range s + "," {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case (r == ',' || r == ' ') && depth == 0:
			if t := strings.TrimSpace(s[start:min(i, len(s))]); t != "" {
				out = append(out, t)
			}
			start = i + 1
		}
	}
	return out
}

// subagentKeys are the front matter keys of a subagent definition this
// collector reads or knows to be of no consequence here.
var subagentKeys = []string{"name", "description", "tools", "model", "color", "permissionMode", "hooks", "mcpServers"}

// agentDef reads a subagent definition. Its body is scanned like an
// instruction file. What it sets about itself counts for the agent: a
// permissionMode is a candidate for the agent's mode in the definition's
// scope (the looser value wins, so a stricter subagent hides nothing), its
// tools are kept by name, and the servers and hooks it declares are the
// context's.
func (b *builder) agentDef() {
	root := b.frontMatter()
	scope := b.scope()
	for _, t := range b.targets {
		c := b.ctx(t, b.defProject(t))
		if root == nil || root.Kind != parse.Map {
			continue
		}
		suffix := ""
		if scope == model.ScopeProject || scope == model.ScopeLocal {
			suffix = "@" + string(c.ID)
		}
		key := func(name string) string { return string(scope) + "." + name + suffix }
		// A subagent's mode is a separate candidate that can only loosen: which
		// key it goes under says whether the subagent can write or run code.
		modeKey := model.ModeSubagentPermissionReadOnly
		if b.subagentCanAct(root) {
			modeKey = model.ModeSubagentPermission
		}
		for _, n := range root.All("permissionMode") {
			if v, ok := scalar(n); ok {
				b.mode(t, key(modeKey), v)
				if !knownSubagentMode(v) && t == b.targets[0] {
					// Analysis does not let a value it does not know change the mode.
					b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-901", Reason: collect.ReasonUnknownValue,
						Source: b.src, Path: b.in.File.Path, Line: n.Line, Pointer: model.T("/permissionMode"), Message: model.T(v)})
				}
			} else if t == b.targets[0] {
				b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/permissionMode", n.Line, "string"))
			}
		}
		for _, n := range root.All("tools") {
			if n.Kind != parse.List && n.Kind != parse.String {
				if t == b.targets[0] {
					b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/tools", n.Line, "list or string"))
				}
				continue
			}
			if tools := toolList(n); len(tools) > 0 {
				b.mode(t, key(model.ModeSubagentTools), str(root.Get("name"))+": "+strings.Join(tools, ", "))
			}
		}
		for _, h := range root.All("hooks") {
			if h.Kind != parse.Map {
				if t == b.targets[0] {
					b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/hooks", h.Line, "map"))
				}
				continue
			}
			b.hooks(t, c, scope, h, "/hooks")
		}
		for _, m := range root.All("mcpServers") {
			b.subagentServers(t, c, m)
		}
	}
	if root != nil {
		b.unknownKeys(root, "", subagentKeys, "")
	}
}

// subagentCanAct says whether a subagent can write data or run code: it has
// no tools list (it inherits every tool), or names a tool that does, or one
// the catalogue does not know (an MCP tool, for instance). Every tools key
// counts. A key that yields no tool name at all (an empty string or list, a
// map, nothing but blanks), or a list item that is not a name, is read as
// every tool: what could not be read must not make the subagent look safe.
func (b *builder) subagentCanAct(root *parse.Node) bool {
	lists := root.All("tools")
	if len(lists) == 0 || b.in.Catalog == nil {
		return true
	}
	var names []string
	for _, n := range lists {
		switch n.Kind {
		case parse.String:
			names = append(names, toolList(n)...)
		case parse.List:
			for _, it := range n.Items {
				v, ok := scalar(it)
				if !ok {
					return true
				}
				names = append(names, v)
			}
		default:
			return true
		}
	}
	read := 0
	for _, tool := range names {
		name := strings.TrimSpace(tool)
		if i := strings.IndexByte(name, '('); i >= 0 {
			name = strings.TrimSpace(name[:i])
		}
		if name == "" {
			continue
		}
		read++
		ct, ok := b.in.Catalog.Tool(Name, name)
		if !ok || slices.Contains(ct.Classes, model.WriteData) || slices.Contains(ct.Classes, model.ExecuteCode) {
			return true
		}
	}
	return read == 0
}

// subagentModes are the permissionMode values Claude Code documents. A
// loosening value is read without case by analysis; a restricting one must be
// exact, because a product falls back to its default for a value it does not know.
var subagentModes = []string{"default", "acceptEdits", "plan", "dontAsk", "bypassPermissions", "auto"}

func knownSubagentMode(v string) bool {
	if slices.Contains(subagentModes, v) {
		return true
	}
	for _, loosening := range []string{"acceptEdits", "bypassPermissions", "auto"} {
		if strings.EqualFold(v, loosening) {
			return true
		}
	}
	return false
}

// subagentServers reads a subagent's mcpServers: a map of inline definitions,
// or a list whose strings name servers defined elsewhere (nothing to read) and
// whose maps are inline definitions. Inline servers are active while the
// subagent runs, which is the riskier reading.
func (b *builder) subagentServers(t *target, c *model.Context, m *parse.Node) {
	switch m.Kind {
	case parse.Map:
		b.addServers(t, c, b.read(t, m, "/mcpServers"), func(mcpconf.Entry) bool { return true })
	case parse.List:
		for i, it := range m.Items {
			switch it.Kind {
			case parse.String:
			case parse.Map:
				b.addServers(t, c, b.read(t, it, "/mcpServers/"+itoa(i)), func(mcpconf.Entry) bool { return true })
			default:
				if t == b.targets[0] {
					b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/mcpServers/"+itoa(i), it.Line, "name or map"))
				}
			}
		}
	default:
		if t == b.targets[0] {
			b.res.Notes = append(b.res.Notes, collect.ShapeNote(b.in, "/mcpServers", m.Line, "map or list"))
		}
	}
}

// defProject is the context of a definition: the project's for a project file.
func (b *builder) defProject(t *target) string {
	if b.scope() == model.ScopeProject || b.scope() == model.ScopeLocal {
		return b.project(t)
	}
	return ""
}

// plugin reads .claude-plugin/plugin.json: a Skill for the plugin, and the
// servers and hooks it declares. Each may be written inline, as the path of a
// file, or as a list of those. A path is resolved against the files of the
// bundle; one that was not collected is reported, because what it holds is
// not known.
func (b *builder) plugin() {
	root := b.parseJSON()
	if root == nil || root.Kind != parse.Map {
		return
	}
	dir := parentDir(parentDir(b.in.File.Path.Raw()))
	name := str(root.Get("name"))
	if name == "" {
		name = dir[strings.LastIndexByte(dir, '/')+1:]
	}
	source := pluginSource(root, b.in.File.Path.Raw())
	runs := root.Has("mcpServers") || root.Has("hooks") || root.Has("commands") || root.Has("agents")
	for ti, t := range b.targets {
		s := &model.Skill{Name: model.T(name), Source: model.T(source), Dir: model.T(dir), Digest: b.in.File.SHA256,
			HasScripts: runs, Agent: t.agent.ID}
		s.Common = t.c.Common(model.SkillID(b.in.Tenant, t.agent.ID, dir, b.in.File.SHA256), model.KindSkill, t.c.Ev(root.Line, ""))
		s.Ambiguous = root.Ambiguous("name")
		b.add(s)
		uc := b.ctx(t, "")
		f := b.filterFor(t, "")
		for _, m := range root.All("mcpServers") {
			b.pluginServers(t, uc, f, m, dir)
		}
		for _, h := range root.All("hooks") {
			b.pluginHooks(t, uc, h, dir)
		}
		if ti == 0 {
			b.res.Notes = append(b.res.Notes, model.Note{Reason: collect.ReasonLimits, Source: b.src, Path: b.in.File.Path,
				Message: model.T("a plugin also loads servers, hooks, commands and agents from files in its own directory (for example .mcp.json) that the bundle does not hold")})
		}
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
		b.hooks(t, uc, model.ScopeUser, h.Get("hooks"), base+"/hooks")
		return
	}
	b.hooks(t, uc, model.ScopeUser, h, base)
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
	b.hooks(&tf, uc, model.ScopeUser, h, "/hooks")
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

var modePattern = regexp.MustCompile(`^[0-7]{3,4}$`)

// safeMode keeps a file mode only when it is octal digits: the mode comes
// from a bundle and goes into a record as a plain string.
func safeMode(m string) string {
	if modePattern.MatchString(m) {
		return m
	}
	return ""
}

// credentials records the credential file by its metadata: where it is, its
// mode, the names of its keys. Its content never enters a bundle.
func (b *builder) credentials() {
	f := b.in.File
	keys := make([]string, 0, len(f.JSONKeys))
	guess := ""
	for _, k := range f.JSONKeys {
		keys = append(keys, k.Raw())
		if g := mcpconf.KindGuess(k.Raw()); g != "" && guess == "" {
			guess = g
		}
	}
	for _, t := range b.targets {
		cr := mcpconf.Cred(t.c, model.PlaceFile, "", strings.Join(keys, ","), mcpconf.Placeholder{}, 0)
		cr.KindGuess, cr.FileMode, cr.SharedFolder = guess, safeMode(f.Mode), f.SharedFolder
		b.add(cr)
	}
	b.format = ""
}
