package ingest

import (
	"slices"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
)

// shareInstructionFile gives every other editor that reads the file its own
// context for it. The file is read once, by the collector that claims its
// kind; the catalogue's reader table says who else reads it.
func (r *reader) shareInstructionFile(in collect.Input, src model.ID) []model.Record {
	if r.opt.Catalog == nil || in.File.Metadata {
		return nil
	}
	own := instructions.ToolOfKind(in.File.Kind)
	var out []model.Record
	for _, tool := range r.opt.Catalog.ReadersOf(in.File.Path.Raw()) {
		if tool != own {
			out = append(out, instructions.FileContext(in, tool, src))
		}
	}
	return out
}

// shareSkills copies each skill that other editors read from the same folder
// to them. A copy is made only for an editor the bundle shows.
func (r *reader) shareSkills() {
	if r.opt.Catalog == nil {
		return
	}
	agents := map[model.ID]*model.Agent{}
	for _, rec := range r.out.Records {
		if a, ok := rec.(*model.Agent); ok {
			agents[a.ID] = a
		}
	}
	var copies []model.Record
	for _, rec := range r.out.Records {
		s, ok := rec.(*model.Skill)
		if !ok || s.Dir.IsZero() {
			continue
		}
		owner := agents[s.Agent]
		if owner == nil {
			continue
		}
		for _, tool := range r.opt.Catalog.ReadersOf(s.Dir.Raw()) {
			id := model.AgentID(r.opt.Tenant, r.host, tool, owner.OSUser.Raw(), "user")
			if tool == owner.Tool || agents[id] == nil {
				continue
			}
			c := *s
			c.Agent = id
			c.ID = model.SkillID(r.opt.Tenant, id, s.Dir.Raw(), s.Digest)
			c.Evidence = slices.Clone(s.Evidence)
			c.DeclaredTools = slices.Clone(s.DeclaredTools)
			copies = append(copies, &c)
		}
	}
	r.out.Records = append(r.out.Records, copies...)
}
