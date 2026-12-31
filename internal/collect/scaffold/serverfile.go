package scaffold

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// ServerFile is how one tool writes its MCP settings file.
type ServerFile struct {
	// Keys are the members that mark a top-level map as a server written
	// without the mcpServers wrapper.
	Keys []string
	// Active says which entries are switched on.
	Active func(mcpconf.Entry) bool
	// Entry reports what is wrong with the members only this tool reads.
	Entry func(n *parse.Node, ptr string)
}

// ReadServerFile reads the servers under mcpServers, written as
// mcpServers.<name>, as a list, or at the top level without the wrapper.
func (s *Sink) ReadServerFile(c *model.Context, root *parse.Node, f ServerFile) {
	if root.Kind == parse.List {
		s.serverSet(c, root, "", f)
		return
	}
	s.ReadServers(c, root, f)
	flat := &parse.Node{Kind: parse.Map, Line: root.Line}
	var other []string
	for _, e := range root.Entries {
		switch {
		case e.Key == "mcpServers" || strings.HasPrefix(e.Key, "mcpServers."):
		case e.Value.Kind == parse.Map && slices.ContainsFunc(f.Keys, e.Value.Has):
			flat.Entries = append(flat.Entries, e)
		default:
			other = append(other, e.Key)
		}
	}
	if len(flat.Entries) > 0 {
		s.Note(model.Note{Rule: "MS-901", Reason: collect.ReasonShape, Source: s.Src, Path: s.In.File.Path, Line: root.Line,
			Message: model.T("servers are written without the mcpServers wrapper")})
		s.serverSet(c, flat, "", f)
	}
	s.UnknownNames(root, "", other)
}

// ReadServers reads the servers of a file that holds other settings too: those
// under mcpServers and those written as mcpServers.<name>.
func (s *Sink) ReadServers(c *model.Context, root *parse.Node, f ServerFile) {
	for _, v := range root.All("mcpServers") {
		s.serverSet(c, v, "/mcpServers", f)
	}
	s.dottedServers(c, root, f)
}

// UnknownNames notes keys that were not read, each once.
func (s *Sink) UnknownNames(m *parse.Node, ptr string, keys []string) {
	if len(keys) == 0 {
		return
	}
	var ks []model.Text
	seen := map[string]bool{}
	for _, k := range keys {
		if !seen[k] {
			seen[k] = true
			ks = append(ks, model.T(k))
		}
	}
	s.Note(model.Note{Reason: collect.ReasonUnknownKeys, Source: s.Src, Path: s.In.File.Path, Line: m.Line,
		Pointer: model.T(ptr), Keys: ks})
}

func (s *Sink) dottedServers(c *model.Context, root *parse.Node, f ServerFile) {
	read := 0
	for _, e := range root.Entries {
		name, ok := strings.CutPrefix(e.Key, "mcpServers.")
		if !ok {
			continue
		}
		ptr := "/" + parse.EscapePointer(e.Key)
		if e.Value.Kind != parse.Map {
			s.Shape(e.Value, ptr, "map")
			continue
		}
		if read++; read > mcpconf.MaxServers {
			continue
		}
		s.oneServer(c, name, e.Value, ptr, e.Line, root.Ambiguous(e.Key), f)
	}
	if read > mcpconf.MaxServers {
		s.unreadServers(root.Line, "", read-mcpconf.MaxServers)
	}
}

func (s *Sink) unreadServers(line int, ptr string, n int) {
	s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonServers, Source: s.Src, Path: s.In.File.Path,
		Line: line, Pointer: model.T(ptr), Message: model.T(fmt.Sprintf("%d entries were not read", n))})
}

func (s *Sink) oneServer(c *model.Context, name string, n *parse.Node, ptr string, line int, ambiguous bool, f ServerFile) {
	es, notes := mcpconf.ReadOne(s.Ctx, name, n, ptr, line)
	for _, x := range es {
		x.Server.Ambiguous = x.Server.Ambiguous || ambiguous
	}
	for _, x := range notes {
		s.Note(x)
	}
	s.AddServers(c, es, f.Active)
	f.Entry(n, ptr)
}

// serverSet reads one set of servers, a map or (wrongly) a list.
func (s *Sink) serverSet(c *model.Context, m *parse.Node, base string, f ServerFile) {
	switch m.Kind {
	case parse.Map:
		s.ServersAt(c, m, base, f.Active)
		for i, e := range m.Entries {
			if i >= mcpconf.MaxServers {
				break
			}
			f.Entry(e.Value, base+"/"+parse.EscapePointer(e.Key))
		}
	case parse.List:
		s.Shape(m, base, "map")
		for i, it := range m.Items {
			if i >= mcpconf.MaxServers {
				s.unreadServers(m.Line, base, len(m.Items)-i)
				break
			}
			ptr := base + "/" + Itoa(i)
			name := Str(it.Get("name"))
			if name == "" {
				name = Itoa(i)
			}
			if it.Kind != parse.Map {
				s.Shape(it, ptr, "map")
				continue
			}
			s.oneServer(c, name, it, ptr, it.Line, false, f)
		}
	default:
		s.Shape(m, base, "map")
	}
}

// SwitchShapes reports disabled and disabledTools values of the wrong kind,
// and denied tools past the limit.
func (s *Sink) SwitchShapes(n *parse.Node, ptr string) {
	if n == nil || n.Kind != parse.Map {
		return
	}
	for _, v := range n.All("disabled") {
		if v.Kind != parse.Bool {
			s.Shape(v, ptr+"/disabled", "bool")
		}
	}
	for _, v := range n.All("disabledTools") {
		if v.Kind != parse.List {
			s.Shape(v, ptr+"/disabledTools", "list")
			continue
		}
		if i := slices.IndexFunc(v.Items, func(it *parse.Node) bool { return it.Kind != parse.String }); i >= 0 {
			s.Shape(v.Items[i], ptr+"/disabledTools/"+Itoa(i), "string")
		}
		if len(v.Items) > mcpconf.MaxDeniedTools {
			s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path, Line: v.Line,
				Pointer: model.T(ptr + "/disabledTools"),
				Message: model.T(fmt.Sprintf("%d denied tools were not recorded", len(v.Items)-mcpconf.MaxDeniedTools))})
		}
	}
}

// Permission records a rule of the context once. Its rank is the file's scope.
func (s *Sink) Permission(c *model.Context, d model.Decision, text, pattern string, line int, ptr string) {
	rank := map[model.Scope]int{model.ScopeManaged: 4, model.ScopeUser: 3, model.ScopeLocal: 2, model.ScopeProject: 1}[s.Scope()]
	s.PermissionRanked(c, d, text, pattern, rank, line, ptr)
}

// PermissionRanked is Permission for a tool that ranks its rules otherwise.
func (s *Sink) PermissionRanked(c *model.Context, d model.Decision, text, pattern string, rank, line int, ptr string) {
	scope := s.Scope()
	id := model.PermissionID(s.In.Tenant, c.ID, string(scope), d, text)
	if s.rules[id] {
		return
	}
	if s.rules == nil {
		s.rules = map[model.ID]bool{}
	}
	s.rules[id] = true
	p := &model.Permission{Context: c.ID, Scope: scope, Decision: d, Rule: model.T(text), ToolPattern: model.T(pattern), Rank: rank}
	p.Common = s.Ctx.Common(id, model.KindPermission, s.Ctx.Ev(line, ptr))
	s.Add(p)
}
