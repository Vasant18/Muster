package instructions

import (
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Definition reads a Markdown file with front matter that steers an agent (a
// skill, a subagent): the tree, the parser's refusal and the hidden-text notes
// of the body.
func Definition(in collect.Input) (*parse.Tree, *model.Note, []model.Note) {
	var tree *parse.Tree
	var refusal *model.Note
	body, offset := []byte(nil), 0
	if in.Text != nil {
		tree, refusal, body, offset = FrontMatterBody(in.Text)
		// The body comes back cut to the limit, so Scan cannot see that it was.
		in.File.Truncated = in.File.Truncated || len(in.Text) > MaxBytes
	}
	if in.Tree != nil {
		tree, refusal = in.Tree, nil
	}
	return tree, refusal, Scan(in, body, offset)
}

// SkillFile is what a SKILL.md says about its skill.
type SkillFile struct {
	Name, Dir             string
	Tools                 []string
	HasScripts, Ambiguous bool
	BadTools              *parse.Node // allowed-tools of a kind that is not read
}

// ReadSkill reads a SKILL.md's front matter (root is nil when there is none)
// and the names of the other files in its directory.
func ReadSkill(f collect.File, root *parse.Node) SkillFile {
	p := strings.ReplaceAll(f.Path.Raw(), `\`, "/")
	s := SkillFile{Dir: p[:max(strings.LastIndexByte(p, '/'), 0)]}
	s.Name, _ = root.Get("name").Str()
	if strings.TrimSpace(s.Name) == "" {
		s.Name = s.Dir[strings.LastIndexByte(s.Dir, '/')+1:]
	}
	for _, sib := range f.Siblings {
		n := strings.ToLower(sib.Raw())
		if n != "skill.md" && !strings.HasSuffix(n, ".md") {
			s.HasScripts = true
		}
	}
	tools := root.Get("allowed-tools")
	if tools != nil && tools.Kind != parse.List && tools.Kind != parse.String {
		s.BadTools = tools
	}
	s.Tools = ToolList(tools)
	s.Ambiguous = root.Ambiguous("name") || root.Ambiguous("allowed-tools")
	return s
}

// Record is the skill as one agent has it.
func (s SkillFile) Record(c model.Common, digest string, agent model.ID) *model.Skill {
	r := &model.Skill{Common: c, Name: model.T(s.Name), Dir: model.T(s.Dir), Digest: digest, HasScripts: s.HasScripts,
		DeclaredTools: model.Texts(s.Tools...), Agent: agent}
	r.Ambiguous = s.Ambiguous
	return r
}

// ToolList reads a tools value written as a list or as one string of names
// separated by commas or spaces (a parenthesised specifier stays whole).
func ToolList(n *parse.Node) []string {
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
