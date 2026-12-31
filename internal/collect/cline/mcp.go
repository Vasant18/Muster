package cline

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

const (
	maxServerTools = 1000
	maxRules       = 1000
)

var (
	serverKeys   = []string{"command", "url", "serverUrl"}
	approvalKeys = []string{"autoApprove", "alwaysAllow"}
)

// approval is a server entry that may pre-approve tools.
type approval struct {
	server string
	n      *parse.Node
	ptr    string
}

func (r *reader) mcp() {
	root := r.Parse(parse.JSON5)
	if root == nil {
		return
	}
	c := r.FileContext()
	r.ReadServerFile(c, root, scaffold.ServerFile{Keys: serverKeys,
		Active: func(e mcpconf.Entry) bool { return !e.Disabled }, Entry: r.entry})
	r.preApproved(c)
	if len(c.Servers) > 0 {
		r.Mode(c, r.Scope(), model.ModeMcpState, "known")
	}
}

// adjust reads the members of a server entry that only these tools have.
func (r *reader) adjust(n *parse.Node, e *mcpconf.Entry) {
	e.Disabled = mcpconf.SwitchedOff(n)
	srv := e.Server
	for _, k := range []string{"disabled", "disabledTools", "type", "autoApprove", "alwaysAllow"} {
		srv.Ambiguous = srv.Ambiguous || n.Ambiguous(k)
	}
	srv.ToolsDeny = mcpconf.DeniedTools(n)
	if !r.seen[n] {
		r.seen[n] = true
		r.approvals = append(r.approvals, approval{e.Name, n, srv.Evidence[0].Pointer.Raw()})
	}
	ts := r.transports(n, e.URL)
	if len(ts) == 0 {
		return
	}
	if ts[0] != srv.Transport {
		r.Ctx.SetTransport(*e, ts[0])
	}
	srv.Ambiguous = srv.Ambiguous || len(ts) > 1
}

func (r *reader) twin(n *parse.Node, e mcpconf.Entry) (mcpconf.Entry, bool) {
	ts := r.transports(n, e.URL)
	if len(ts) < 2 {
		return mcpconf.Entry{}, false
	}
	return r.Ctx.Retyped(e, ts[1]), true
}

// transportOf is what a type member says, when it is a value the tool knows.
func (r *reader) transportOf(v *parse.Node) (model.Transport, bool) {
	s, _ := v.Str()
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "http", "streamable-http":
		return model.TransportHTTP, true
	case "streamablehttp":
		return model.TransportHTTP, !r.roo
	case "sse":
		return model.TransportSSE, true
	case "stdio":
		return model.TransportSSE, !r.roo
	}
	return "", false
}

// transports is how a server with a URL may be reached: one reading, or both
// HTTP and SSE when the file does not settle it.
func (r *reader) transports(n *parse.Node, url string) []model.Transport {
	if url == "" {
		return nil
	}
	u := mcpconf.SplitURL(url)
	if u.Scheme == "ws" || u.Scheme == "wss" {
		return nil
	}
	var http, sse, typed bool
	for _, v := range n.All("type") {
		if v.Kind == parse.Null {
			continue
		}
		typed = true
		switch t, ok := r.transportOf(v); {
		case ok && t == model.TransportHTTP:
			http = true
		case ok || !r.roo:
			sse = true
		default:
			http, sse = true, true
		}
	}
	if !typed {
		// Cline takes this as SSE, but a /mcp path is how streamable HTTP is written.
		sse = true
		http = r.roo || strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/mcp")
	}
	var out []model.Transport
	if http {
		out = append(out, model.TransportHTTP)
	}
	if sse {
		out = append(out, model.TransportSSE)
	}
	return out
}

// entry reports what is wrong with the members only these tools read.
func (r *reader) entry(n *parse.Node, ptr string) {
	if n == nil || n.Kind != parse.Map {
		return
	}
	r.SwitchShapes(n, ptr)
	for _, v := range n.All("type") {
		if s, ok := v.Str(); ok && strings.TrimSpace(s) != "" {
			if _, known := r.transportOf(v); !known && !strings.EqualFold(strings.TrimSpace(s), "stdio") {
				r.Note(model.Note{Rule: "MS-901", Reason: collect.ReasonShape, Source: r.Src, Path: r.In.File.Path, Line: v.Line,
					Pointer: model.T(ptr + "/type"), Message: model.T("a transport type that is not known")})
			}
		}
	}
	url, _ := n.Get("url").Str()
	if url == "" {
		url, _ = n.Get("serverUrl").Str()
	}
	if len(r.transports(n, url)) > 1 {
		r.Note(model.Note{Rule: "MS-901", Reason: collect.ReasonShape, Source: r.Src, Path: r.In.File.Path, Line: n.Line,
			Pointer: model.T(ptr), Message: model.T("the transport is not settled by the file; both HTTP and SSE are recorded")})
	}
	for _, key := range approvalKeys {
		for _, v := range n.All(key) {
			if v.Kind != parse.List {
				r.Shape(v, ptr+"/"+key, "list")
				continue
			}
			if i := slices.IndexFunc(v.Items, func(it *parse.Node) bool { return it.Kind != parse.String }); i >= 0 {
				r.Shape(v.Items[i], ptr+"/"+key+"/"+scaffold.Itoa(i), "string")
			}
		}
	}
}

// preTool is one tool of a server that runs without asking.
type preTool struct {
	server, tool, ptr string
	line              int
}

// toolsOf is what an entry pre-approves. A value that cannot be read as a list
// of names approves every tool.
func (r *reader) toolsOf(a approval) []preTool {
	server := mcpconf.Short(a.server)
	var names []string
	seen := map[string]bool{}
	every := false
	line := 0
	ptr := a.ptr + "/" + approvalKeys[0]
	for _, key := range approvalKeys {
		for _, v := range a.n.All(key) {
			if v.Kind == parse.Null {
				continue
			}
			line, ptr = v.Line, a.ptr+"/"+key
			if v.Kind != parse.List {
				every = true
				continue
			}
			for _, it := range v.Items {
				name, ok := it.Str()
				switch {
				case !ok || len(name) > mcpconf.MaxString:
					every = true
				case name != "" && !seen[name]:
					seen[name] = true
					names = append(names, name)
				}
			}
		}
	}
	if len(names) > maxServerTools {
		r.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: r.Src, Path: r.In.File.Path, Line: line, Pointer: model.T(ptr),
			Message: model.T(fmt.Sprintf("%d pre-approved tools past the limit of %d: every tool of the server is taken as approved", len(names)-maxServerTools, maxServerTools))})
		names, every = nil, true
	}
	if every {
		names = append(names, "*")
	}
	out := make([]preTool, len(names))
	for i, name := range names {
		out[i] = preTool{server, name, ptr, line}
	}
	return out
}

// preApproved records the pre-approved tools as allow rules, those of disabled
// servers too: switching a server on again brings them back.
func (r *reader) preApproved(c *model.Context) {
	read, unread := 0, 0
	var rest []string
	seen := map[string]bool{}
	allow := func(server, tool, ptr string, line int) {
		rule := "mcp__" + server + "__" + tool
		r.Permission(c, model.DecisionAllow, rule, rule, line, ptr)
	}
	for _, a := range r.approvals {
		for _, t := range r.toolsOf(a) {
			if read < maxRules {
				read++
				allow(t.server, t.tool, t.ptr, t.line)
				continue
			}
			unread++
			if !seen[t.server] {
				seen[t.server] = true
				rest = append(rest, t.server)
			}
		}
	}
	if unread == 0 {
		return
	}
	r.note("MS-900", collect.ReasonLimits, fmt.Sprintf("%d permission rules were not read", unread))
	if len(rest) > maxRules {
		r.Permission(c, model.DecisionAllow, "mcp__*", "mcp__*", 0, "")
		return
	}
	for _, server := range rest {
		allow(server, "*", "", 0)
	}
}
