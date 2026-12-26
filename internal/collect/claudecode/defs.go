package claudecode

import (
	"regexp"
	"strings"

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

// agentDef reads a subagent definition: its body is scanned like an
// instruction file; its front matter keys are kept as evidence only.
func (b *builder) agentDef() {
	root := b.frontMatter()
	for _, t := range b.targets {
		b.ctx(t, b.defProject(t))
	}
	if root != nil {
		b.unknownKeys(root, "", []string{"name", "description", "tools", "model", "color", "permissionMode"}, "")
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
// servers and hooks it declares inline.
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
	for _, t := range b.targets {
		s := &model.Skill{Name: model.T(name), Source: model.T(source), Dir: model.T(dir), Digest: b.in.File.SHA256,
			HasScripts: runs, Agent: t.agent.ID}
		s.Common = t.c.Common(model.SkillID(b.in.Tenant, t.agent.ID, dir, b.in.File.SHA256), model.KindSkill, t.c.Ev(root.Line, ""))
		s.Ambiguous = root.Ambiguous("name")
		b.add(s)
		uc := b.ctx(t, "")
		f := b.filterFor(t, "")
		for _, m := range root.All("mcpServers") {
			b.addServers(t, uc, mcpconf.Servers(t.c, m, "/mcpServers"), f.allows)
		}
		for _, h := range root.All("hooks") {
			if h.Has("hooks") {
				b.hooks(t, uc, model.ScopeUser, h.Get("hooks"), "/hooks/hooks")
			} else {
				b.hooks(t, uc, model.ScopeUser, h, "/hooks")
			}
		}
	}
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
