package ingest

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
)

// pastLimit is a rule or instruction file past the limit of its tool and place.
type pastLimit struct {
	file        int
	tool, where string
	of          int // how many of that tool and place are past it
}

// overLimit finds the rule and instruction files past the limit, chosen by the
// allowlist's order, as the collectors do, and then by path, so that the
// bundle's order decides nothing.
func (r *reader) overLimit(gone map[string]bool) []pastLimit {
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
	byPath := func(a, b int) int {
		x, y := r.m.Files[a], r.m.Files[b]
		return cmp.Or(cmp.Compare(x.Path.Raw(), y.Path.Raw()), cmp.Compare(x.SHA256, y.SHA256))
	}
	var over []pastLimit
	for at, list := range files {
		if len(list) <= instructions.MaxPerProject {
			continue
		}
		where := cmp.Or(at.project, "the system folders")
		if at.project == "" && at.user != "" {
			where = "~" + at.user
		}
		rank := make(map[int]int, len(list))
		for _, i := range list {
			rank[i] = r.allowRank(r.m.Files[i])
		}
		slices.SortFunc(list, func(a, b int) int { return cmp.Or(cmp.Compare(rank[a], rank[b]), byPath(a, b)) })
		left := list[instructions.MaxPerProject:]
		for _, i := range left {
			over = append(over, pastLimit{file: i, tool: at.tool, where: where, of: len(left)})
		}
	}
	slices.SortFunc(over, func(a, b pastLimit) int {
		return cmp.Or(cmp.Compare(a.tool, b.tool), cmp.Compare(a.where, b.where), byPath(a.file, b.file))
	})
	return over
}

// allowRank is the place in the allowlist of the entry that names a rule file,
// after every entry when none does. A single file comes before a folder's.
func (r *reader) allowRank(f bundle.File) int {
	path := strings.ReplaceAll(f.Path.Raw(), `\`, "/")
	rel := map[string]string{catalog.RootFixed: path}
	if home, ok := strings.CutPrefix(path, "~"); ok {
		_, rel[catalog.RootHome], _ = strings.Cut(home, "/")
	}
	root := strings.ReplaceAll(collect.ProjectRoot(collect.File{Path: f.Path, Project: f.Project}), `\`, "/")
	if in, ok := strings.CutPrefix(path, strings.TrimSuffix(root, "/")+"/"); ok {
		rel[catalog.RootProject] = in
	}
	for i, e := range r.opt.Allowlist.Entries {
		if at, ok := rel[e.Root]; ok && e.Kind == f.Kind && e.Match(at) {
			return i
		}
	}
	return len(r.opt.Allowlist.Entries)
}

// scanOnly reads the files past a limit for hidden text and nothing else: no
// context and no record comes of them, and each is listed.
func (r *reader) scanOnly(b *bundle.Bundle, over []pastLimit) {
	scanner := instructions.Collector{}
	for n, p := range over {
		f := r.m.Files[p.file]
		in := collect.Input{Tenant: r.opt.Tenant, Host: r.host, Text: b.Files[p.file], Catalog: r.opt.Catalog, File: collect.File{
			Path: f.Path, Kind: f.Kind, Scope: f.Scope, User: f.User, Project: f.Project, SHA256: f.SHA256, Size: f.Size,
			Mode: f.Mode, UID: f.UID, MTime: f.MTime, Truncated: f.Truncated}}
		res := collect.Run(scanner, in)
		for _, rec := range res.Records {
			if s, ok := rec.(*model.Source); ok {
				r.out.Records = append(r.out.Records, s)
			}
		}
		r.out.Notes = append(r.out.Notes, res.Notes...)
		r.out.Collectors[scanner.Name()] = scanner.Version()
		r.out.FilesRead++
		if n < MaxNotes {
			r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-902", Reason: collect.ReasonLimits, Source: collect.SourceID(in), Path: f.Path,
				Message: model.T(fmt.Sprintf("one of %d %s rule or instruction files of %s past the limit of %d: scanned for hidden text only",
					p.of, p.tool, p.where, instructions.MaxPerProject))})
		}
	}
	r.more("manifest", len(over)-MaxNotes, "rule files past a limit")
}
