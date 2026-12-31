package ingest

import (
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// weaken remembers the agent records that rest on a file which does not show
// that the agent is installed.
func (r *reader) weaken(res collect.Result) {
	for _, rec := range res.Records {
		if a, ok := rec.(*model.Agent); ok && slices.Contains(res.Unproven, a.ID) {
			if r.weak == nil {
				r.weak = map[*model.Agent]bool{}
			}
			r.weak[a] = true
			if by, ok := res.ProvenBy[a.ID]; ok {
				if r.provenBy == nil {
					r.provenBy = map[model.ID]model.ID{}
				}
				r.provenBy[a.ID] = by
			}
		}
	}
}

// dropUnproven removes the agents that nothing but a project's files names,
// with what those files said, and notes each such file.
func (r *reader) dropUnproven() {
	if len(r.weak) == 0 {
		return
	}
	shown := map[model.ID]bool{}
	for _, rec := range r.out.Records {
		if a, ok := rec.(*model.Agent); ok && !r.weak[a] {
			shown[a.ID] = true
		}
	}
	for id, by := range r.provenBy {
		if shown[by] {
			shown[id] = true
		}
	}
	gone := map[model.ID]bool{}
	var files []*model.Agent
	for _, rec := range r.out.Records {
		if a, ok := rec.(*model.Agent); ok && !shown[a.ID] {
			gone[a.ID] = true
			files = append(files, a)
		}
	}
	contexts := map[model.ID]bool{}
	for _, rec := range r.out.Records {
		if c, ok := rec.(*model.Context); ok && gone[c.Agent] {
			contexts[c.ID] = true
		}
	}
	type counts struct{ servers, rules, hooks, skills, credentials int }
	// Two files with the same content share a source ID, so the path counts too.
	type file struct {
		src  model.ID
		path string
	}
	lost := map[file]*counts{}
	of := func(c model.Common) *counts {
		var src file
		if len(c.Evidence) > 0 {
			src = file{c.Evidence[0].Source, c.Evidence[0].Path.Raw()}
		}
		if lost[src] == nil {
			lost[src] = &counts{}
		}
		return lost[src]
	}
	r.out.Records = slices.DeleteFunc(r.out.Records, func(rec model.Record) bool {
		switch v := rec.(type) {
		case *model.Agent:
			return gone[v.ID]
		case *model.McpServer:
			n := len(v.UsedBy)
			v.UsedBy = slices.DeleteFunc(v.UsedBy, func(id model.ID) bool { return contexts[id] })
			if n == 0 || len(v.UsedBy) > 0 {
				return false
			}
			of(v.Common).servers++
			return true
		case *model.Credential:
			if gone[v.Agent] {
				of(v.Common).credentials++
				return true
			}
		case *model.Permission:
			if contexts[v.Context] {
				of(v.Common).rules++
				return true
			}
		case *model.Hook:
			if contexts[v.Context] {
				of(v.Common).hooks++
				return true
			}
		case *model.Skill:
			if gone[v.Agent] {
				of(v.Common).skills++
				return true
			}
		}
		return false
	})
	for _, a := range files {
		e := a.Evidence[0]
		n := counts{}
		if c := lost[file{e.Source, e.Path.Raw()}]; c != nil {
			n = *c
		}
		r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-900", Reason: "context-without-agent", Source: e.Source, Path: e.Path,
			Message: model.T(fmt.Sprintf("%s is not shown by this bundle; not listed from this file: %d servers, %d permission rules, %d hooks, %d skills, %d credentials",
				a.Name.Raw(), n.servers, n.rules, n.hooks, n.skills, n.credentials))})
	}
}
