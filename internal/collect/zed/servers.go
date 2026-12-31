package zed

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

var serverKeys = []string{"command", "args", "env", "url", "headers", "enabled", "source", "settings", "timeout", "oauth", "name"}

type entry struct {
	name, ptr string
	n         *parse.Node
	line      int
}

func (r reader) servers(c *model.Context, root *parse.Node) {
	const base = "/context_servers"
	var entries []entry
	seen := map[string]int{}
	cut := 0
	add := func(name, ptr string, n *parse.Node, line int) {
		if len(entries) >= mcpconf.MaxServers {
			cut++
			return
		}
		seen[name]++
		entries = append(entries, entry{name, ptr, n, line})
	}
	for _, m := range root.All("context_servers") {
		switch m.Kind {
		case parse.Null:
		case parse.Map:
			for _, e := range m.Entries {
				add(e.Key, base+"/"+parse.EscapePointer(e.Key), e.Value, e.Line)
			}
		case parse.List:
			r.Shape(m, base, "map")
			for i, it := range m.Items {
				name := scaffold.Str(it.Get("name"))
				if name == "" {
					name = scaffold.Itoa(i)
				}
				add(name, base+"/"+scaffold.Itoa(i), it, it.Line)
			}
		default:
			r.Shape(m, base, "map")
		}
	}
	for _, e := range entries {
		r.server(c, e, seen[e.name] > 1)
	}
	if cut > 0 {
		r.note("MS-900", collect.ReasonServers, base, 0, fmt.Sprintf("%d entries were not read", cut))
	}
	if len(c.Servers) > 0 {
		r.Mode(c, r.Scope(), model.ModeMcpState, "known")
	}
}

// flatten rewrites the older layout, where command is an object holding path,
// args and env, into the current one. Both sets of members are kept.
func flatten(n *parse.Node) (*parse.Node, bool) {
	out := &parse.Node{Kind: parse.Map, Line: n.Line}
	moved := false
	for _, e := range n.Entries {
		if e.Key != "command" || e.Value.Kind != parse.Map || !e.Value.Has("path") {
			out.Entries = append(out.Entries, e)
			continue
		}
		moved = true
		for _, in := range e.Value.Entries {
			switch in.Key {
			case "path":
				in.Key = "command"
				out.Entries = append(out.Entries, in)
			case "args", "env":
				out.Entries = append(out.Entries, in)
			}
		}
	}
	return out, moved
}

func (r reader) server(c *model.Context, e entry, twice bool) {
	n := e.n
	if r.mapOf(n, e.ptr) == nil {
		// The name alone is still a server.
		n = &parse.Node{Kind: parse.Map, Line: e.line}
	}
	read, moved := flatten(n)
	es, notes := mcpconf.ReadOne(r.Ctx, mcpconf.Short(e.name), read, e.ptr, e.line)

	// Put the pointers back on the names the file uses.
	top := map[string]bool{"env": n.Has("env"), "args": n.Has("args")}
	back := func(p model.Text) model.Text {
		s := p.Raw()
		for _, key := range []string{"env", "args"} {
			at := e.ptr + "/" + key
			if moved && !top[key] && (s == at || strings.HasPrefix(s, at+"/")) {
				return model.T(e.ptr + "/command" + strings.TrimPrefix(s, e.ptr))
			}
		}
		return p
	}
	for _, x := range notes {
		x.Pointer = back(x.Pointer)
		r.Note(x)
	}

	off := n.Has("enabled")
	for _, v := range n.All("enabled") {
		on, ok := v.Truth()
		if !ok && v.Kind != parse.Null {
			r.Shape(v, e.ptr+"/enabled", "bool")
		}
		off = off && ok && !on
	}

	authorization, unreadable := false, false
	for _, h := range read.All("headers") {
		switch h.Kind {
		case parse.Map:
			for _, k := range h.Keys() {
				authorization = authorization || strings.EqualFold(k, "authorization")
			}
		case parse.Null:
		default:
			unreadable = true
		}
	}

	creds := map[model.ID]bool{}
	for i := range es {
		x := &es[i]
		x.Disabled = off
		s := x.Server
		s.Ambiguous = s.Ambiguous || twice || n.Ambiguous("enabled")
		switch {
		case x.URL != "":
			// Zed signs in with OAuth when no Authorization header is written.
			switch {
			case unreadable:
				s.Auth = model.AuthUnknown
			case !authorization && !strings.ContainsAny(x.URL, "@$") && (s.Auth == model.AuthNone || s.Auth == model.AuthUnknown):
				s.Auth = model.AuthOAuth
			}
		case s.Transport == model.TransportUnknown && e.n.Kind == parse.Map &&
			!slices.ContainsFunc([]string{"command", "url", "serverUrl", "httpUrl"}, read.Has):
			// An extension provides it, and its ID is the name.
			s.Package = model.T(mcpconf.Short(e.name))
		}
		for _, cr := range x.Creds {
			creds[cr.ID] = true
			for j := range cr.Evidence {
				cr.Evidence[j].Pointer = back(cr.Evidence[j].Pointer)
			}
		}
	}
	r.AddServers(c, es, func(x mcpconf.Entry) bool { return !x.Disabled })

	// mcpconf reads the last env and headers; every other reading counts too.
	for _, m := range []struct {
		key      string
		lit, ref model.Place
	}{{"env", model.PlaceEnvLiteral, model.PlaceEnvReference}, {"headers", model.PlaceHeaderLiteral, model.PlaceHeaderReference}} {
		for _, v := range read.All(m.key) {
			for _, cr := range mcpconf.MapCreds(r.Ctx, v, e.ptr+"/"+m.key, m.lit, m.ref) {
				if creds[cr.ID] {
					continue
				}
				creds[cr.ID] = true
				cr.Evidence[0].Pointer = back(cr.Evidence[0].Pointer)
				r.Add(cr)
			}
		}
	}
	if e.n.Kind == parse.Map {
		var unknown []string
		for _, k := range n.Keys() {
			if !slices.Contains(serverKeys, k) {
				unknown = append(unknown, k)
			}
		}
		r.UnknownNames(n, e.ptr, unknown)
	}
}
