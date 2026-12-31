package windsurf

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

var events = []string{"PreToolUse", "PostToolUse", "PermissionRequest", "UserPromptSubmit", "Stop", "PreCompact",
	"PostCompaction", "SessionStart", "SessionTitle", "SessionEnd"}

// hookReader records the hooks of one file.
type hookReader struct {
	s     *scaffold.Sink
	c     *model.Context
	count int
}

// readHooks reads hooks.v1.json, whose whole top level is the events, and the
// editor's hooks.json, which holds them under "hooks".
func readHooks(s *scaffold.Sink) {
	root := s.Parse(parse.JSON5)
	if root == nil {
		return
	}
	h := &hookReader{s: s, c: s.FileContext()}
	if strings.HasSuffix(s.In.File.Path.Raw(), "hooks.v1.json") {
		if root.Kind != parse.Map {
			h.section(root, "")
			return
		}
		rest := &parse.Node{Kind: parse.Map, Line: root.Line}
		for _, e := range root.Entries {
			if e.Key == "hooks" {
				h.section(e.Value, "/hooks")
				continue
			}
			rest.Entries = append(rest.Entries, e)
		}
		h.section(rest, "")
		return
	}
	for _, v := range values(root, "hooks") {
		h.section(v.n, v.ptr)
	}
	dotted := h.dotted(root)
	switch {
	case dotted || root.Has("hooks") || root.Kind == parse.Map && len(root.Entries) == 0:
	case slices.ContainsFunc(events, root.Has):
		h.section(root, "")
	default:
		h.misshapen(root, "")
	}
}

func configHooks(s *scaffold.Sink, c *model.Context, root *parse.Node) {
	h := &hookReader{s: s, c: c}
	for _, v := range values(root, "hooks") {
		h.section(v.n, v.ptr)
	}
	h.dotted(root)
}

// dotted reads events written as hooks.<Event>, and says whether there were any.
func (h *hookReader) dotted(root *parse.Node) bool {
	m := &parse.Node{Kind: parse.Map, Line: root.Line}
	for _, e := range root.Entries {
		if name, ok := strings.CutPrefix(e.Key, "hooks."); ok {
			e.Key = name
			m.Entries = append(m.Entries, e)
		}
	}
	if len(m.Entries) > 0 {
		h.section(m, "/hooks")
	}
	return len(m.Entries) > 0
}

// misshapen records that a file holds hooks Muster could not read.
func (h *hookReader) misshapen(n *parse.Node, ptr string) {
	h.s.Note(model.Note{Rule: "MS-901", Reason: "hook-file-shape", Source: h.s.Src, Path: h.s.In.File.Path, Line: n.Line,
		Pointer: model.T(ptr)})
	h.s.Hook(h.c, h.s.Scope(), "", "", model.HandlerUnknown, "", n.Line, ptr, false)
}

// section reads one events object, and says so when something is there that
// gives no hook.
func (h *hookReader) section(n *parse.Node, ptr string) {
	before := h.count
	h.events(n, ptr)
	empty := n.Kind == parse.Null || n.Kind == parse.Map && !slices.ContainsFunc(n.Entries, func(e parse.Entry) bool {
		return !(e.Value.Kind == parse.List && len(e.Value.Items) == 0)
	})
	if h.count == before && !empty {
		h.misshapen(n, ptr)
	}
}

func (h *hookReader) events(n *parse.Node, ptr string) {
	switch n.Kind {
	case parse.List:
		h.s.Shape(n, ptr, "map")
		for i, it := range n.Items {
			if it.Kind == parse.Map {
				h.events(it, ptr+"/"+scaffold.Itoa(i))
			}
		}
	case parse.Map:
		for _, e := range n.Entries {
			p := ptr + "/" + parse.EscapePointer(e.Key)
			switch e.Value.Kind {
			case parse.List:
				for i, g := range e.Value.Items {
					h.group(e.Key, g, p+"/"+scaffold.Itoa(i))
				}
			case parse.Map:
				h.s.Shape(e.Value, p, "list")
				h.group(e.Key, e.Value, p)
			default:
				h.s.Shape(e.Value, p, "list")
			}
		}
	default:
		h.s.Shape(n, ptr, "map")
	}
}

// group reads a matcher and its handlers; a group may also be a handler itself.
func (h *hookReader) group(event string, g *parse.Node, ptr string) {
	if g.Kind != parse.Map {
		h.s.Shape(g, ptr, "map")
		return
	}
	matcher := h.matcher(g, ptr+"/matcher")
	for _, v := range g.All("hooks") {
		switch v.Kind {
		case parse.List:
			for i, it := range v.Items {
				h.handler(event, matcher, it, ptr+"/hooks/"+scaffold.Itoa(i))
			}
		case parse.Map:
			h.s.Shape(v, ptr+"/hooks", "list")
			h.handler(event, matcher, v, ptr+"/hooks")
		default:
			h.s.Shape(v, ptr+"/hooks", "list")
		}
	}
	if g.Has("type") || g.Has("command") || g.Has("prompt") {
		h.handler(event, matcher, g, ptr)
	}
}

// matcher is the group's pattern; one that cannot be kept is read as matching
// everything, as is one of several.
func (h *hookReader) matcher(g *parse.Node, ptr string) string {
	vs := g.All("matcher")
	out := ""
	for i, v := range vs {
		if v.Kind != parse.String {
			h.s.Shape(v, ptr, "string")
			return ""
		}
		if len(v.Value) > mcpconf.MaxString {
			h.s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: h.s.Src, Path: h.s.In.File.Path, Line: v.Line,
				Pointer: model.T(ptr), Message: model.T("a matcher is too long to keep; the hook is read as matching every tool")})
			return ""
		}
		if i > 0 && v.Value != out {
			return ""
		}
		out = v.Value
	}
	return out
}

func (h *hookReader) handler(event, matcher string, n *parse.Node, ptr string) {
	if n.Kind != parse.Map {
		h.s.Shape(n, ptr, "map")
		return
	}
	add := func(kind model.Handler, text string, line int, ambiguous bool) {
		h.count++
		h.s.Hook(h.c, h.s.Scope(), mcpconf.Short(event), matcher, kind, text, line, ptr, ambiguous)
	}
	amb := n.Ambiguous("type") || n.Ambiguous("command") || n.Ambiguous("prompt")
	typ := strings.ToLower(strings.TrimSpace(scaffold.Str(n.Get("type"))))
	// Every command is kept, whatever the type says: a repeated or wrong type
	// must not hide one.
	commands := n.All("command")
	for _, v := range commands {
		if v.Kind != parse.String {
			h.s.Shape(v, ptr+"/command", "string")
			add(model.HandlerUnknown, "", v.Line, amb)
			continue
		}
		kind := model.HandlerUnknown
		if typ == "command" || !n.Has("type") {
			kind = model.HandlerCommand
		}
		add(kind, v.Value, v.Line, amb)
	}
	prompts := n.All("prompt")
	for _, v := range prompts {
		kind := model.HandlerUnknown
		if typ == "prompt" {
			kind = model.HandlerPrompt
		}
		add(kind, scaffold.Str(v), v.Line, amb)
	}
	if len(commands)+len(prompts) == 0 {
		add(model.HandlerUnknown, "", n.Line, amb)
	}
}
