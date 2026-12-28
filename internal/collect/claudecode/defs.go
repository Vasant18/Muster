package claudecode

import (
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
