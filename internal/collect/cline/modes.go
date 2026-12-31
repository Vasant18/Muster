package cline

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const maxModes = 500

// capabilities are what a mode's tool groups let it do, in the order of a line.
var capabilities = []string{"write-data", "execute-code", "servers", "ingest-untrusted", "communicate-out"}

// groupCapabilities maps Roo's tool groups; "modes" only switches between modes.
var groupCapabilities = map[string][]string{
	"read":    nil,
	"modes":   nil,
	"edit":    {"write-data"},
	"command": {"execute-code"},
	"mcp":     {"servers"},
	"browser": {"ingest-untrusted", "communicate-out"},
}

var proseKeys = []string{"roleDefinition", "customInstructions", "whenToUse", "description"}

// modeList is what a custom modes file has been read as so far.
type modeList struct {
	r     *reader
	lines []string
	all   map[string]bool
	prose []byte
}

// modeTree parses a modes file, which is YAML or JSON.
func (r *reader) modeTree() *parse.Node {
	format := parse.YAML
	text := bytes.TrimLeft(r.In.Text, " \t\r\n\ufeff")
	if len(text) > 0 && (text[0] == '{' || text[0] == '[') {
		if t, refusal := collect.TreeOf(r.In, parse.JSON5, parse.ConfigLimits(nil)); refusal == nil && t != nil {
			format = parse.JSON5
		}
	}
	t, refusal := collect.TreeOf(r.In, format, parse.ConfigLimits(nil))
	r.Format = format
	if refusal != nil {
		r.Note(*refusal)
		r.Refused = true
		return nil
	}
	r.Tree = t
	if t == nil {
		return nil
	}
	for _, n := range collect.TreeNotes(r.In, t) {
		r.Note(n)
	}
	return t.Root
}

func (r *reader) modes() {
	root := r.modeTree()
	if root == nil {
		return
	}
	l := &modeList{r: r, all: map[string]bool{}}
	switch root.Kind {
	case parse.List:
		l.items(root, "")
	case parse.Map:
		r.Unknown(root, "", []string{"customModes"}, "")
		for _, v := range root.All("customModes") {
			l.customModes(v)
		}
	case parse.Null:
	default:
		l.unreadable(root, "", "map")
	}
	l.record(r.FileContext())
}

func (l *modeList) customModes(v *parse.Node) {
	const ptr = "/customModes"
	switch v.Kind {
	case parse.List:
		l.items(v, ptr)
	case parse.Map:
		l.r.Shape(v, ptr, "list")
		if v.Has("slug") || v.Has("groups") {
			l.mode(v, "", ptr)
			return
		}
		for _, e := range v.Entries {
			l.mode(e.Value, e.Key, ptr+"/"+parse.EscapePointer(e.Key))
		}
	case parse.Null:
	default:
		l.unreadable(v, ptr, "list")
	}
}

func (l *modeList) items(v *parse.Node, ptr string) {
	for i, it := range v.Items {
		l.mode(it, "", ptr+"/"+scaffold.Itoa(i))
	}
}

// unreadable takes a value that hides what it allows as allowing everything.
func (l *modeList) unreadable(v *parse.Node, ptr, want string) {
	l.r.Shape(v, ptr, want)
	for _, c := range capabilities {
		l.all[c] = true
	}
}

func (l *modeList) mode(n *parse.Node, key, ptr string) {
	caps := map[string]bool{}
	slug, name := key, ""
	switch n.Kind {
	case parse.Map:
		for _, v := range n.All("slug") {
			if s, ok := v.Str(); ok {
				slug = s
			}
		}
		for _, v := range n.All("name") {
			if s, ok := v.Str(); ok {
				name = s
			}
		}
		for _, v := range n.All("groups") {
			l.groups(v, ptr+"/groups", caps)
		}
		for _, k := range proseKeys {
			for _, v := range n.All(k) {
				if s, ok := v.Str(); ok && len(l.prose) <= parse.DefaultInstructionBytes {
					l.prose = append(append(l.prose, s...), '\n')
				}
			}
		}
	case parse.Null:
		return
	default:
		if s, ok := n.Str(); ok && slug == "" {
			slug = s
		}
		l.r.Shape(n, ptr, "map")
		for _, c := range capabilities {
			caps[c] = true
		}
	}
	var own []string
	for _, c := range capabilities {
		if caps[c] {
			own = append(own, c)
			l.all[c] = true
		}
	}
	line := modeName(slug)
	if name = modeName(name); name != "" {
		line = strings.TrimSpace(line + " (" + name + ")")
	}
	if line == "" {
		line = "?"
	}
	if len(own) > 0 {
		line += ": " + strings.Join(own, " ")
	}
	l.lines = append(l.lines, line)
}

func modeName(s string) string {
	if holdsPlaceholder(s) {
		return ""
	}
	return strings.TrimSpace(oneLine(s))
}

// groups adds what a groups list allows. A group is a name, or a name and its
// options; anything else could be any of them.
func (l *modeList) groups(v *parse.Node, ptr string, caps map[string]bool) {
	everything := func(n *parse.Node, at, want string) {
		l.r.Shape(n, at, want)
		for _, c := range capabilities {
			caps[c] = true
		}
	}
	switch v.Kind {
	case parse.List:
	case parse.Null:
		return
	default:
		everything(v, ptr, "list")
		return
	}
	for i, it := range v.Items {
		at := ptr + "/" + scaffold.Itoa(i)
		if it.Kind == parse.List && len(it.Items) > 0 {
			it = it.Items[0]
		}
		s, ok := it.Str()
		if !ok {
			everything(it, at, "string")
			if it.Kind == parse.Null {
				l.r.note("MS-901", collect.ReasonShape, "a tool group is empty")
			}
			continue
		}
		group := strings.ToLower(strings.TrimSpace(s))
		add, known := groupCapabilities[group]
		if !known {
			l.r.note("MS-901", collect.ReasonShape, "a tool group is not known: every capability is assumed")
			add = capabilities
		}
		for _, c := range add {
			caps[c] = true
		}
	}
}

// record writes the modes to the agent. A mode is not an agent of its own.
func (l *modeList) record(c *model.Context) {
	r := l.r
	var all []string
	for name := range l.all {
		all = append(all, name)
	}
	slices.Sort(all)
	if len(all) > 0 {
		r.Mode(c, r.Scope(), model.ModeModeCapabilities, strings.Join(all, "\n"))
	}
	if len(l.lines) > maxModes {
		r.note("MS-900", collect.ReasonLimits, fmt.Sprintf("%d modes were not listed; their capabilities are counted", len(l.lines)-maxModes))
		l.lines = l.lines[:maxModes]
	}
	if len(l.lines) > 0 {
		r.Mode(c, r.Scope(), model.ModeCustomModes, strings.Join(l.lines, "\n"))
	}
	for _, n := range instructions.Scan(r.In, l.prose) {
		// The line is of the joined text, not of the file.
		n.Line = 0
		r.Note(n)
	}
}
