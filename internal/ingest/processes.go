package ingest

import (
	"slices"
	"strconv"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/procs"
)

// listFile finds the process list of a bundle: the file of its kind, with its
// index. A bundle that holds more than one has no list that can be trusted.
func (r *reader) listFile() (i, n int) {
	i = -1
	for j, f := range r.m.Files {
		if f.Kind == procs.Kind {
			if n == 0 {
				i = j
			}
			n++
		}
	}
	return i, n
}

// processes reads the process list the operator gave to collect, when the
// bundle holds one, and marks the agents it shows running. Nothing else sets
// seen_running from a bundle, and nothing is ever marked not running: a list
// says what ran when it was taken, and an agent it does not show stays unknown.
func (r *reader) processes(b *bundle.Bundle, gone map[string]bool) {
	i, n := r.listFile()
	if i < 0 {
		return
	}
	f := r.m.Files[i]
	id := model.SourceID(r.opt.Tenant, f.SHA256)
	src := &model.Source{Path: model.T(procs.Path), SHA256: f.SHA256, Size: f.Size, Format: "process-list", Parse: model.ParseOK}
	src.Common = model.Common{ID: id, Kind: model.KindSource, Tenant: r.opt.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: id, Path: model.T(procs.Path)}}}
	r.out.Records = append(r.out.Records, src)
	note := func(reason, msg string) {
		r.out.Notes = append(r.out.Notes, model.Note{Rule: "MS-900", Reason: reason, Source: id, Path: model.T(procs.Path), Message: model.T(msg)})
	}
	if n > 1 {
		src.Parse = model.ParseNotParsed
		note(procs.ReasonRepeated, strconv.Itoa(n)+" process lists are in the bundle; none was used")
		return
	}
	if gone[f.Path.Raw()] || len(b.Files[i]) == 0 {
		src.Parse = model.ParseNotParsed
		return
	}
	r.out.FilesRead++
	list := procs.Parse(b.Files[i])
	marks := procs.Match(list, r.facts())
	r.out.Notes = append(r.out.Notes, procs.Notes(id, list.Counts, marks.Counts)...)
	if f.Truncated && f.OrigSize != nil {
		r.out.Notes = append(r.out.Notes, procs.CollectedCutNote(id, *f.OrigSize))
	}
	for _, rec := range r.out.Records {
		a, ok := rec.(*model.Agent)
		if !ok || len(marks.Lines[a.ID]) == 0 {
			continue
		}
		a.SeenRunning = true
		for _, line := range marks.Lines[a.ID] {
			a.Evidence = append(a.Evidence, model.Evidence{Source: id, Path: model.T(procs.Path), Line: line})
		}
	}
}

// facts gives matching the agents and stdio servers of the host.
func (r *reader) facts() procs.Facts {
	f := procs.Facts{OS: r.m.Host.OS}
	if r.opt.Catalog != nil {
		f.Programs = r.opt.Catalog.AgentProcesses
	}
	agentOf := map[model.ID]model.ID{}
	for _, rec := range r.out.Records {
		switch x := rec.(type) {
		case *model.Agent:
			if x.Host == r.host {
				f.Agents = append(f.Agents, procs.Agent{ID: x.ID, Tool: x.Tool, User: x.OSUser.Raw()})
				agentOf[x.ID] = x.ID
			}
		case *model.Context:
			agentOf[x.ID] = x.Agent
		}
	}
	for _, rec := range r.out.Records {
		s, ok := rec.(*model.McpServer)
		if !ok || s.Transport != model.TransportStdio || s.Command.IsZero() {
			continue
		}
		srv := procs.Server{Command: s.Command.Raw()}
		for _, a := range s.Args {
			srv.Args = append(srv.Args, a.Raw())
		}
		for _, u := range s.UsedBy {
			if a, ok := agentOf[u]; ok {
				srv.Agents = append(srv.Agents, a)
			}
		}
		slices.Sort(srv.Agents)
		f.Servers = append(f.Servers, srv)
	}
	return f
}
