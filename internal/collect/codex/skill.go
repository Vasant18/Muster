package codex

import (
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// skill reads a SKILL.md as Claude Code's are read. A skill whose front matter
// cannot be read is still listed.
func skill(s *scaffold.Sink) {
	s.Format = parse.FrontMatter
	tree, refusal, notes := instructions.Definition(s.In)
	for _, n := range notes {
		s.Note(n)
	}
	var root *parse.Node
	switch {
	case refusal != nil:
		n := *refusal
		n.Source, n.Path = s.Src, s.In.File.Path
		s.Note(n)
		s.Refused = true
	case tree != nil:
		s.Tree = tree
		for _, n := range collect.TreeNotes(s.In, tree) {
			s.Note(n)
		}
		root = tree.Root
	}
	if root != nil && root.Kind != parse.Map {
		s.Shape(root, "", "map")
	}
	sf := instructions.ReadSkill(s.In.File, root)
	s.Shape(sf.BadTools, "/allowed-tools", "list or string")
	s.Shape(sf.BadVersion, "/version", "plain version")
	id := model.SkillID(s.In.Tenant, s.Agent.ID, sf.Dir, s.In.File.SHA256)
	s.Add(sf.Record(s.Ctx.Common(id, model.KindSkill, s.Ctx.Ev(0, "")), s.In.File.SHA256, s.Agent.ID))
}
