package goose

import (
	"fmt"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const maxHooks = 500

type hookReader struct {
	r      reader
	c      *model.Context
	read   int
	unread int
}

// plugin reads a plugin's plugin.json or hooks/hooks.json.
func (r reader) plugin() {
	r.pluginContents()
	root := r.Parse(parse.JSON5)
	if root == nil {
		return
	}
	h := &hookReader{r: r, c: r.FileContext()}
	switch {
	case !strings.HasSuffix(slashed(r.In.File.Path.Raw()), "/hooks/hooks.json"):
		for _, v := range root.All("hooks") {
			if v.Kind == parse.String {
				r.note("MS-901", collect.ReasonShape, "/hooks", v.Line, "hooks are kept in another file, which is not read")
				continue
			}
			h.events(v, "/hooks")
		}
	case root.Has("hooks"):
		for _, v := range root.All("hooks") {
			h.events(v, "/hooks")
		}
		r.Unknown(root, "", []string{"hooks", "description"}, "")
	case root.Kind != parse.Map || len(root.Entries) > 0:
		r.note("MS-901", collect.ReasonShape, "/hooks", root.Line, "events are written without the hooks member")
		h.events(root, "")
	}
	r.unread("/hooks", h.unread, "hooks")
}

func slashed(p string) string { return strings.ReplaceAll(p, `\`, "/") }

// pluginFolder is the folder of the plugin a file belongs to.
func pluginFolder(path string) string {
	p := slashed(path)
	if d, ok := strings.CutSuffix(p, "/hooks/hooks.json"); ok {
		return d
	}
	return p[:max(strings.LastIndexByte(p, '/'), 0)]
}

// pluginContents says once per user, on the first plugin file, how many plugin
// folders have contents that are not read.
func (r reader) pluginContents() {
	me := r.In.File.Path.Raw()
	folders := map[string]bool{pluginFolder(me): true}
	for _, o := range r.In.Related {
		if o.File.Kind != KindPlugin || o.File.User.Raw() != r.In.File.User.Raw() {
			continue
		}
		if o.File.Path.Raw() < me {
			return
		}
		folders[pluginFolder(o.File.Path.Raw())] = true
	}
	what := "plugin folders"
	if len(folders) == 1 {
		what = "plugin folder"
	}
	r.note("MS-900", ReasonPluginContents, "", 0,
		fmt.Sprintf("%d %s: skills and MCP files inside are not read", len(folders), what))
}

func (h *hookReader) add(event, matcher string, kind model.Handler, text string, line int, ptr string, ambiguous bool) {
	if h.read >= maxHooks {
		h.unread++
		return
	}
	h.read++
	h.r.Hook(h.c, h.r.Scope(), mcpconf.Short(event), matcher, kind, text, line, ptr, ambiguous)
}

func (h *hookReader) events(n *parse.Node, ptr string) {
	switch n.Kind {
	case parse.Map:
		for _, e := range n.Entries {
			h.groups(e.Key, e.Value, ptr+"/"+parse.EscapePointer(e.Key))
		}
	case parse.List:
		h.r.Shape(n, ptr, "map")
		for i, it := range n.Items {
			h.groups("", it, ptr+"/"+scaffold.Itoa(i))
		}
	case parse.Null:
	default:
		h.r.Shape(n, ptr, "map")
		h.handler("", "", n, ptr)
	}
}

func (h *hookReader) groups(event string, n *parse.Node, ptr string) {
	switch n.Kind {
	case parse.List:
		for i, it := range n.Items {
			h.group(event, it, ptr+"/"+scaffold.Itoa(i))
		}
	case parse.Null:
	default:
		h.r.Shape(n, ptr, "list")
		h.group(event, n, ptr)
	}
}

// group reads a matcher and its handlers; anything else is read as a handler.
func (h *hookReader) group(event string, g *parse.Node, ptr string) {
	if g.Kind != parse.Map || !g.Has("hooks") {
		h.r.Shape(g, ptr, "group of hooks")
		h.handler(event, "", g, ptr)
		return
	}
	matcher := ""
	if vs := g.All("matcher"); len(vs) == 1 {
		s, ok := vs[0].Str()
		switch {
		case !ok:
			h.r.Shape(vs[0], ptr+"/matcher", "string")
		case len(s) > mcpconf.MaxString:
			h.r.note("MS-900", collect.ReasonLimits, ptr+"/matcher", vs[0].Line,
				"a matcher is too long to keep; the hook is read as matching every tool")
		default:
			matcher = s
		}
	}
	for _, v := range g.All("hooks") {
		if v.Kind == parse.List {
			for i, it := range v.Items {
				h.handler(event, matcher, it, ptr+"/hooks/"+scaffold.Itoa(i))
			}
			continue
		}
		h.r.Shape(v, ptr+"/hooks", "list")
		h.handler(event, matcher, v, ptr+"/hooks")
	}
	if g.Has("command") {
		h.handler(event, matcher, g, ptr)
	}
}

// handler records one handler. Every command is kept, whatever the type says.
func (h *hookReader) handler(event, matcher string, n *parse.Node, ptr string) {
	if n.Kind != parse.Map {
		h.r.Shape(n, ptr, "map")
		kind := model.HandlerUnknown
		s, ok := n.Str()
		if ok {
			kind = model.HandlerCommand
		}
		h.add(event, matcher, kind, s, n.Line, ptr, false)
		return
	}
	typ := ""
	for _, v := range n.All("type") {
		s, ok := v.Str()
		if !ok {
			h.r.Shape(v, ptr+"/type", "string")
			continue
		}
		typ = strings.ToLower(strings.TrimSpace(s))
	}
	amb := n.Ambiguous("type") || n.Ambiguous("command")
	commands := n.All("command")
	for _, v := range commands {
		s, ok := v.Str()
		if !ok {
			h.r.Shape(v, ptr+"/command", "string")
		}
		h.add(event, matcher, model.HandlerCommand, s, v.Line, ptr, amb)
	}
	if len(commands) > 0 {
		return
	}
	kind := model.HandlerUnknown
	if typ == "prompt" {
		kind = model.HandlerPrompt
	}
	h.add(event, matcher, kind, "", n.Line, ptr, amb)
}
