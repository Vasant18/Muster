package ingest

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
)

// overLimit marks the rule and instruction files past the limit of their tool
// and place, chosen by path so that the bundle's order decides nothing.
func (r *reader) overLimit(gone map[string]bool) map[int]bool {
	type place struct{ tool, scope, user, project string }
	files := map[place][]int{}
	for i, f := range r.m.Files {
		tool := instructions.CountedTool(f.Kind, f.Path.Raw())
		if tool == "" || gone[f.Path.Raw()] {
			continue
		}
		at := place{tool: tool, scope: f.Scope, user: f.User.Raw()}
		if f.Scope == string(model.ScopeProject) || f.Scope == string(model.ScopeLocal) {
			at.scope = string(model.ScopeProject)
			at.project = collect.FileProject(collect.File{Path: f.Path, Project: f.Project}, at.user)
		}
		files[at] = append(files[at], i)
	}
	over := map[int]bool{}
	for _, list := range files {
		if len(list) <= instructions.MaxPerProject {
			continue
		}
		slices.SortFunc(list, func(a, b int) int {
			x, y := r.m.Files[a], r.m.Files[b]
			return cmp.Or(cmp.Compare(x.Path.Raw(), y.Path.Raw()), cmp.Compare(x.SHA256, y.SHA256))
		})
		for _, i := range list[instructions.MaxPerProject:] {
			over[i] = true
		}
	}
	return over
}

// leaveOut records the files that were counted and not read: a source for each,
// which the secret lines of notes.txt may name, and one note per tool.
func (r *reader) leaveOut(over map[int]bool) {
	if len(over) == 0 {
		return
	}
	read := map[model.ID]bool{}
	for _, rec := range r.out.Records {
		if s, ok := rec.(*model.Source); ok {
			read[s.ID] = true
		}
	}
	count := map[string]int{}
	first := map[string]collect.Input{}
	var tools []string
	for i, f := range r.m.Files {
		if !over[i] {
			continue
		}
		in := collect.Input{Tenant: r.opt.Tenant, Host: r.host, File: collect.File{Path: f.Path, Kind: f.Kind, Scope: f.Scope,
			User: f.User, Project: f.Project, SHA256: f.SHA256, Size: f.Size, Mode: f.Mode, UID: f.UID, MTime: f.MTime}}
		if id := collect.SourceID(in); !read[id] {
			read[id] = true
			s := collect.Source(in, "", "", "", nil, false)
			s.Parse = model.ParseNotParsed
			r.out.Records = append(r.out.Records, s)
		}
		r.out.FilesSkipped++
		tool := instructions.CountedTool(f.Kind, f.Path.Raw())
		if count[tool] == 0 {
			tools = append(tools, tool)
		}
		count[tool]++
		if was, ok := first[tool]; !ok || f.Path.Raw() < was.File.Path.Raw() {
			first[tool] = in
		}
	}
	slices.Sort(tools)
	for _, tool := range tools {
		in := first[tool]
		r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-902", Reason: collect.ReasonLimits, Source: collect.SourceID(in),
			Path: in.File.Path, Message: model.T(fmt.Sprintf("%d %s rule or instruction files were not read: at most %d per tool and project are",
				count[tool], tool, instructions.MaxPerProject))})
	}
}
