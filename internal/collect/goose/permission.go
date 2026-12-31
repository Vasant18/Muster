package goose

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
	maxRules = 1000
	maxKeys  = 100
)

// namedKeys are the members of an entry that names its tool and level: three
// for the tool, then two for the level.
var namedKeys = []string{"name", "tool", "tool_name", "level", "permission"}

var levels = map[string]model.Decision{
	"always_allow": model.DecisionAllow,
	"ask_before":   model.DecisionAsk,
	"never_allow":  model.DecisionDeny,
}

func level(s string) (model.Decision, bool) {
	d, ok := levels[strings.ToLower(strings.TrimSpace(s))]
	return d, ok
}

type permissionReader struct {
	r         reader
	c         *model.Context
	read      int
	unread    int
	everyTool bool // part of an allow list was not read
	keys      []string
	others    int // things that are not understood and have no name
}

// permissions reads permission.yaml. Its layout is not documented, so a tool
// with one of the three levels is taken wherever it stands.
func (r reader) permissions() {
	root := r.Parse(parse.YAML)
	if root == nil {
		return
	}
	p := &permissionReader{r: r, c: r.FileContext()}
	p.walk(root, "")
	r.unread("", p.unread, "permission rules")
	if p.everyTool {
		r.Permission(p.c, model.DecisionAllow, "*", "*", 0, "")
	}
	if n := len(p.keys) + p.others; n > 0 {
		var keys []model.Text
		for _, k := range p.keys[:min(len(p.keys), maxKeys)] {
			keys = append(keys, model.T(mcpconf.Short(k)))
		}
		r.Note(model.Note{Rule: "MS-901", Reason: ReasonPermissionShape, Source: r.Src, Path: r.In.File.Path, Keys: keys,
			Message: model.T(fmt.Sprintf("%d entries are not a tool with a level and were not read as permissions", n))})
	}
}

// add records one tool at one level.
func (p *permissionReader) add(d model.Decision, tool, ptr string, line int) {
	if tool = oneLine(tool); tool == "" {
		return
	}
	if p.read >= maxRules {
		p.unread++
		p.everyTool = p.everyTool || d == model.DecisionAllow
		return
	}
	p.read++
	p.r.Permission(p.c, d, tool, tool, line, ptr)
}

// named takes an entry written as {name: <tool>, level: <level>}, and says
// whether n is one.
func (p *permissionReader) named(n *parse.Node, ptr string) bool {
	if n.Kind != parse.Map {
		return false
	}
	found := false
	for _, tk := range namedKeys[:3] {
		for _, t := range n.All(tk) {
			for _, lk := range namedKeys[3:] {
				for _, l := range n.All(lk) {
					if d, ok := level(l.Value); ok && t.Kind == parse.String {
						p.add(d, t.Value, ptr, t.Line)
						found = true
					}
				}
			}
		}
	}
	return found
}

// walk looks for levels under a node that is not itself a list of tools.
func (p *permissionReader) walk(n *parse.Node, ptr string) {
	named := p.named(n, ptr)
	switch n.Kind {
	case parse.Map:
		for _, e := range n.Entries {
			at := ptr + "/" + parse.EscapePointer(e.Key)
			if named && slices.Contains(namedKeys, e.Key) {
				continue
			}
			if d, ok := level(e.Key); ok {
				p.list(d, e.Value, at, true)
			} else if d, ok := level(e.Value.Value); ok && e.Value.Kind == parse.String {
				p.add(d, e.Key, at, e.Line)
			} else if e.Value.Kind == parse.Map || e.Value.Kind == parse.List {
				p.walk(e.Value, at)
			} else {
				p.keys = append(p.keys, e.Key)
			}
		}
	case parse.List:
		for i, it := range n.Items {
			p.walk(it, ptr+"/"+scaffold.Itoa(i))
		}
	case parse.Null:
	default:
		p.others++
	}
}

// list reads the tools under a level. Anything else is read for every tool it
// could name, so that a value of the wrong kind hides none.
func (p *permissionReader) list(d model.Decision, n *parse.Node, ptr string, top bool) {
	shape := func(want string) {
		p.r.note("MS-901", collect.ReasonShape, ptr, n.Line, "expected "+want)
	}
	switch n.Kind {
	case parse.List:
		if !top {
			shape("a tool name")
		}
		for i, it := range n.Items {
			at := ptr + "/" + scaffold.Itoa(i)
			switch {
			case it.Kind == parse.String:
				p.add(d, it.Value, at, it.Line)
			case it.Kind == parse.Map && (it.Has("name") || it.Has("tool")):
				shape("a tool name")
				for _, t := range append(it.All("name"), it.All("tool")...) {
					if t.Kind == parse.String {
						p.add(d, t.Value, at, t.Line)
					}
				}
			default:
				p.list(d, it, at, false)
			}
		}
	case parse.String:
		shape("a list")
		p.add(d, n.Value, ptr, n.Line)
	case parse.Map:
		shape("a list")
		for _, e := range n.Entries {
			if e.Value.Kind != parse.Bool || e.Value.Value != "false" {
				p.add(d, e.Key, ptr+"/"+parse.EscapePointer(e.Key), e.Line)
			}
		}
	case parse.Null:
	default:
		shape("a list")
		p.others++
	}
}
