package windsurf

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const maxDeniedTools = 1000

var serverKeys = []string{"command", "url", "serverUrl"}

// readMCP reads mcp_config.json: the servers under mcpServers, and servers
// written at the top level without it.
func readMCP(s *scaffold.Sink) {
	root := s.Parse(parse.JSON5)
	if root == nil {
		return
	}
	c := s.FileContext()
	if root.Kind == parse.List {
		servers(s, c, root, "")
		markKnown(s, c)
		return
	}
	for _, v := range values(root, "mcpServers") {
		servers(s, c, v.n, v.ptr)
	}
	flat := &parse.Node{Kind: parse.Map, Line: root.Line}
	var other []string
	for _, e := range root.Entries {
		switch {
		case e.Key == "mcpServers" || strings.HasPrefix(e.Key, "mcpServers."):
		case e.Value.Kind == parse.Map && slices.ContainsFunc(serverKeys, e.Value.Has):
			flat.Entries = append(flat.Entries, e)
		default:
			other = append(other, e.Key)
		}
	}
	if len(flat.Entries) > 0 {
		s.Note(model.Note{Rule: "MS-901", Reason: collect.ReasonShape, Source: s.Src, Path: s.In.File.Path, Line: root.Line,
			Message: model.T("servers are written without the mcpServers wrapper")})
		servers(s, c, flat, "")
	}
	dottedServers(s, c, root)
	unknown(s, root, "", other)
	markKnown(s, c)
}

func unknown(s *scaffold.Sink, m *parse.Node, ptr string, keys []string) {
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

// dottedServers reads servers written as mcpServers.<name>.
func dottedServers(s *scaffold.Sink, c *model.Context, root *parse.Node) {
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
		one(s, c, name, e.Value, ptr, e.Line, root.Ambiguous(e.Key))
	}
	if read > mcpconf.MaxServers {
		unreadServers(s, root.Line, "", read-mcpconf.MaxServers)
	}
}

func unreadServers(s *scaffold.Sink, line int, ptr string, n int) {
	s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonServers, Source: s.Src, Path: s.In.File.Path,
		Line: line, Pointer: model.T(ptr), Message: model.T(fmt.Sprintf("%d entries were not read", n))})
}

// one reads a single server entry.
func one(s *scaffold.Sink, c *model.Context, name string, n *parse.Node, ptr string, line int, ambiguous bool) {
	es, notes := mcpconf.ReadOne(s.Ctx, name, n, ptr, line)
	for _, x := range es {
		x.Server.Ambiguous = x.Server.Ambiguous || ambiguous
	}
	for _, x := range notes {
		s.Note(x)
	}
	s.AddServers(c, es, active)
	entryShapes(s, n, ptr)
}

// servers reads one set of servers, a map or (wrongly) a list.
func servers(s *scaffold.Sink, c *model.Context, m *parse.Node, base string) {
	switch m.Kind {
	case parse.Map:
		s.ServersAt(c, m, base, active)
		for i, e := range m.Entries {
			if i >= mcpconf.MaxServers {
				break
			}
			entryShapes(s, e.Value, base+"/"+parse.EscapePointer(e.Key))
		}
	case parse.List:
		s.Shape(m, base, "map")
		for i, it := range m.Items {
			if i >= mcpconf.MaxServers {
				unreadServers(s, m.Line, base, len(m.Items)-i)
				break
			}
			ptr := base + "/" + scaffold.Itoa(i)
			name := scaffold.Str(it.Get("name"))
			if name == "" {
				name = scaffold.Itoa(i)
			}
			if it.Kind != parse.Map {
				s.Shape(it, ptr, "map")
				continue
			}
			one(s, c, name, it, ptr, it.Line, false)
		}
	default:
		s.Shape(m, base, "map")
	}
}

// entryShapes reports the members only this tool reads that hold the wrong
// kind of value, and the denied tools that were not recorded.
func entryShapes(s *scaffold.Sink, n *parse.Node, ptr string) {
	if n == nil || n.Kind != parse.Map {
		return
	}
	for _, v := range n.All("disabled") {
		if v.Kind != parse.Bool {
			s.Shape(v, ptr+"/disabled", "bool")
		}
	}
	for _, key := range []string{"transport", "oauthClientSecret", "oauthClientId"} {
		for _, v := range n.All(key) {
			if v.Kind != parse.String {
				s.Shape(v, ptr+"/"+key, "string")
			}
		}
	}
	for _, v := range n.All("disabledTools") {
		if v.Kind != parse.List {
			s.Shape(v, ptr+"/disabledTools", "list")
			continue
		}
		if i := slices.IndexFunc(v.Items, func(it *parse.Node) bool { return it.Kind != parse.String }); i >= 0 {
			s.Shape(v.Items[i], ptr+"/disabledTools/"+scaffold.Itoa(i), "string")
		}
		if len(v.Items) > maxDeniedTools {
			s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path, Line: v.Line,
				Pointer: model.T(ptr + "/disabledTools"),
				Message: model.T(fmt.Sprintf("%d denied tools were not recorded", len(v.Items)-maxDeniedTools))})
		}
	}
}

// switchedOff is true only when every reading of disabled is true.
func switchedOff(n *parse.Node) bool {
	vs := n.All("disabled")
	for _, v := range vs {
		if v.Kind != parse.Bool || v.Value != "true" {
			return false
		}
	}
	return len(vs) > 0
}

// transport is what the transport member says, when there is one. Several
// values take the one that is furthest from the default.
func transport(n *parse.Node) (model.Transport, bool) {
	var out model.Transport
	for _, v := range n.All("transport") {
		if v.Kind == parse.Null {
			continue
		}
		t, ok := v.Str()
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "sse":
			out = model.TransportSSE
		case "":
			if !ok {
				out = model.TransportUnknown
			}
		case "http":
			if out == "" {
				out = model.TransportHTTP
			}
		default:
			out = model.TransportUnknown
		}
	}
	return out, out != ""
}

// denied is the tools every reading of disabledTools switches off.
func denied(n *parse.Node) []model.Text {
	vs := n.All("disabledTools")
	if len(vs) == 0 {
		return nil
	}
	lists := map[string]int{}
	for i, v := range vs {
		for _, t := range mcpconf.StrList(v) {
			if lists[t] == i {
				lists[t] = i + 1
			}
		}
	}
	var out []model.Text
	for _, t := range mcpconf.StrList(vs[0]) {
		if t != "" && lists[t] == len(vs) && len(out) < maxDeniedTools {
			lists[t] = 0
			out = append(out, model.T(short(t)))
		}
	}
	return out
}

// adjust reads the members of a server entry that only this tool has.
func adjust(c mcpconf.Ctx) func(*parse.Node, *mcpconf.Entry) {
	return func(n *parse.Node, e *mcpconf.Entry) {
		e.Disabled = switchedOff(n)
		srv := e.Server
		srv.Ambiguous = srv.Ambiguous || n.Ambiguous("disabled") || n.Ambiguous("disabledTools") || n.Ambiguous("transport")
		srv.ToolsDeny = denied(n)
		var secrets []parse.Entry
		for _, x := range n.Entries {
			if x.Key == "oauthClientSecret" {
				secrets = append(secrets, x)
			}
		}
		if len(secrets) > 0 {
			e.Creds = append(e.Creds, mcpconf.MapCreds(c, &parse.Node{Kind: parse.Map, Line: n.Line, Entries: secrets},
				srv.Evidence[0].Pointer.Raw(), model.PlaceConfigLiteral, model.PlaceEnvReference)...)
		}
		if e.URL == "" {
			return
		}
		if t, ok := transport(n); ok && t != srv.Transport {
			u := mcpconf.SplitURL(e.URL)
			srv.Transport = t
			srv.ID = model.McpRemoteID(c.Tenant, t, u.Scheme, u.Host, u.Port, u.Path)
			if u.Host == "" {
				srv.ID = model.NewID(c.Tenant, model.KindMcpServer, string(t), e.URL)
			}
		}
		if slices.ContainsFunc([]string{"oauthClientId", "oauthClientSecret", "oauthResource", "oauthScopes"}, n.Has) {
			srv.Auth = model.AuthOAuth
		}
	}
}
