package zed

import (
	"slices"
	"strings"
	"unicode"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// The limits of one file.
const (
	maxRules = 1000
	maxTools = 1000
)

// Ranks in Zed's order: a tool's own default is below every pattern list, and
// a project default is above the user's. Among the lists deny beats ask beats
// allow.
const (
	rankUserDefault = iota + 1
	rankProjectDefault
	rankAllow
	rankAsk
	rankDeny
)

var looseness = map[string]int{"deny": 1, "confirm": 2, "allow": 3}

var decisions = map[string]model.Decision{"deny": model.DecisionDeny, "confirm": model.DecisionAsk, "allow": model.DecisionAllow}

// loosest keeps the looser of two readings of a default.
func loosest(a, b string) string {
	if looseness[b] > looseness[a] {
		return b
	}
	return a
}

// word reads a default. One Zed does not know, or of another kind, is allow.
func (r reader) word(v *parse.Node, ptr string) string {
	if v.Kind == parse.Null {
		return ""
	}
	s, ok := v.Str()
	switch {
	case !ok:
		r.Shape(v, ptr, "string")
	case looseness[s] > 0:
		return s
	default:
		r.note("MS-901", collect.ReasonUnknownValue, ptr, v.Line, "a default that is not known, read as allow")
	}
	return "allow"
}

type permissions struct {
	reader
	c      *model.Context
	def    string // the loosest default for every tool
	rules  int
	unread int
	tools  map[string]*toolState
	order  []*toolState
	more   map[string]bool // tools past the limit
	blocks int             // tool maps read
	ex     examiner
}

// toolState is what the readings of one tool's entry say together: its loosest
// default, and the refusals of every use, which count only when no other
// reading of the file could lack them.
type toolState struct {
	name      string
	written   int // times the tool has an entry
	worded    int // times the entry has a default
	word, ptr string
	line      int
	lists     map[string]int
	refusals  []refusal
}

type refusal struct {
	d          model.Decision
	rank, line int
	list, ptr  string
}

func (p *permissions) toolPermissions(n *parse.Node) {
	const ptr = "/agent/tool_permissions"
	switch n.Kind {
	case parse.Null:
		return
	case parse.Map:
	default:
		p.Shape(n, ptr, "map")
		if n.Kind == parse.String {
			p.def = loosest(p.def, p.word(n, ptr))
		} else {
			p.def = "allow"
		}
		return
	}
	p.Unknown(n, ptr, []string{"default", "tools"}, "")
	for _, v := range n.All("default") {
		p.def = loosest(p.def, p.word(v, ptr+"/default"))
	}
	for _, m := range n.All("tools") {
		if m.Kind == parse.Null {
			continue
		}
		if p.mapOf(m, ptr+"/tools") == nil {
			p.def = "allow"
			continue
		}
		p.blocks++
		for _, e := range m.Entries {
			t := p.tools[e.Key]
			if t == nil {
				if len(p.tools) >= maxTools {
					p.more[e.Key] = true
					p.def = "allow"
					continue
				}
				t = &toolState{name: toolName(e.Key), lists: map[string]int{}}
				p.tools[e.Key], p.order = t, append(p.order, t)
			}
			t.written++
			p.tool(t, e.Value, ptr+"/tools/"+parse.EscapePointer(e.Key))
		}
	}
}

// toolName is a tool's name as a rule writes it: a character that would end
// the name is replaced, so that no tool drops out of the analysis. A server's
// name in mcp:<server>:<tool> may hold spaces.
func toolName(key string) string {
	mcp := strings.HasPrefix(key, "mcp:")
	s := strings.Map(func(c rune) rune {
		if c == '(' || c == ')' || unicode.IsControl(c) || c == 0x2028 || c == 0x2029 || (!mcp && unicode.IsSpace(c)) {
			return '_'
		}
		return c
	}, mcpconf.Short(key))
	if s == "" {
		return "unnamed"
	}
	return s
}

// add records one rule, within the limit of the file.
func (p *permissions) add(d model.Decision, text, pattern string, rank, line int, ptr string) bool {
	if p.rules >= maxRules {
		p.unread++
		return false
	}
	p.rules++
	p.PermissionRanked(p.c, d, text, pattern, rank, line, ptr)
	return true
}

// worded records one reading of a tool's default.
func (p *permissions) worded(t *toolState, word string, line int, ptr string) {
	if word == "" {
		return
	}
	t.worded++
	if looseness[word] > looseness[t.word] {
		t.word, t.line, t.ptr = word, line, ptr
	}
}

// finish records what needs every reading of a tool: its default and the
// refusals of every use. twice says a block above the tools is written twice.
func (p *permissions) finish(twice bool) {
	rank := rankUserDefault
	if sc := p.Scope(); sc == model.ScopeProject || sc == model.ScopeLocal {
		rank = rankProjectDefault
	}
	doubted := false
	for _, t := range p.order {
		switch {
		case t.word == "":
		case t.word != "allow" && (twice || t.worded < t.written):
			doubted = true
		case !p.add(decisions[t.word], t.name, "", rank, t.line, t.ptr) && t.word == "allow":
			p.PermissionRanked(p.c, model.DecisionAllow, t.name+"(*)", "", rankAllow, t.line, t.ptr)
		}
		for _, r := range t.refusals {
			if twice || t.written > 1 || t.lists[r.list] > 1 {
				doubted = true
				continue
			}
			p.add(r.d, t.name+"(*)", "", r.rank, r.line, r.ptr)
		}
	}
	if doubted {
		p.note("MS-901", collect.ReasonShape, "/agent/tool_permissions", 0,
			"a refusal that only one reading of a repeated member has is not counted")
	}
}

func (p *permissions) tool(t *toolState, n *parse.Node, ptr string) {
	switch n.Kind {
	case parse.Null:
	case parse.Map:
		p.Unknown(n, ptr, []string{"default", "always_allow", "always_deny", "always_confirm"}, "")
		word := ""
		for _, v := range n.All("default") {
			word = loosest(word, p.word(v, ptr+"/default"))
		}
		p.worded(t, word, n.Line, ptr+"/default")
		for _, l := range []struct {
			key  string
			d    model.Decision
			rank int
		}{{"always_allow", model.DecisionAllow, rankAllow}, {"always_deny", model.DecisionDeny, rankDeny}, {"always_confirm", model.DecisionAsk, rankAsk}} {
			for _, v := range n.All(l.key) {
				t.lists[l.key]++
				p.patterns(t, v, l.key, ptr+"/"+l.key, l.d, l.rank)
			}
		}
	case parse.List:
		p.Shape(n, ptr, "map")
		p.patterns(t, n, "always_allow", ptr, model.DecisionAllow, rankAllow)
	case parse.String:
		p.Shape(n, ptr, "map")
		p.worded(t, p.word(n, ptr), n.Line, ptr)
	default:
		p.Shape(n, ptr, "map")
		p.worded(t, "allow", n.Line, ptr)
	}
}

// patterns reads one list. What cannot be read of an allow list allows
// everything; of a deny or confirm list it is nothing. Only the first fault of
// a list is noted.
func (p *permissions) patterns(t *toolState, n *parse.Node, list, ptr string, d model.Decision, rank int) {
	items := []*parse.Node{n}
	switch n.Kind {
	case parse.Null:
		return
	case parse.List:
		items = n.Items
	default:
		p.Shape(n, ptr, "list")
	}
	before := p.NoteCount()
	for i, it := range items {
		at := ptr
		if n.Kind == parse.List {
			at = ptr + "/" + scaffold.Itoa(i)
		}
		p.item(t, it, list, at, d, rank, p.NoteCount() > before && n.Kind == parse.List)
	}
}

func (p *permissions) item(t *toolState, it *parse.Node, list, ptr string, d model.Decision, rank int, quiet bool) {
	fault := func(at string, line int, msg string) {
		if !quiet {
			p.note("MS-901", collect.ReasonShape, at, line, msg)
		}
	}
	unreadable := func() {
		if d == model.DecisionAllow {
			p.PermissionRanked(p.c, d, t.name+"(*)", "", rank, it.Line, ptr)
		}
	}
	switch it.Kind {
	case parse.String:
		p.pattern(t, it.Value, false, list, d, rank, it.Line, ptr)
	case parse.Map:
		if !quiet {
			p.Unknown(it, ptr, []string{"pattern", "case_sensitive"}, "")
		}
		sensitive := it.Has("case_sensitive")
		for _, v := range it.All("case_sensitive") {
			on, ok := v.Truth()
			if !ok {
				fault(ptr+"/case_sensitive", v.Line, "expected a bool")
			}
			sensitive = sensitive && on
		}
		if !it.Has("pattern") {
			fault(ptr, it.Line, "an entry without a pattern")
			unreadable()
		}
		for _, v := range it.All("pattern") {
			if s, ok := v.Str(); ok {
				p.pattern(t, s, sensitive, list, d, rank, v.Line, ptr)
				continue
			}
			fault(ptr+"/pattern", v.Line, "expected a string")
			unreadable()
		}
	default:
		fault(ptr, it.Line, "expected a map")
		unreadable()
	}
}

func (p *permissions) pattern(t *toolState, pattern string, sensitive bool, list string, d model.Decision, rank, line int, ptr string) {
	name := t.name
	if d != model.DecisionAllow && slices.Contains(anyShapes, pattern) {
		if !slices.ContainsFunc(t.refusals, func(r refusal) bool { return r.list == list }) {
			t.refusals = append(t.refusals, refusal{d: d, rank: rank, line: line, list: list, ptr: ptr})
		}
		return
	}
	if p.rules >= maxRules {
		p.unread++
		if d == model.DecisionAllow {
			p.PermissionRanked(p.c, d, name+"(*)", "", rank, line, ptr)
		}
		return
	}
	text := name + "(" + spec(pattern) + ")"
	if d == model.DecisionAllow {
		every, program := p.ex.allows(name, pattern, sensitive)
		switch {
		case every:
			text = name + "(*)"
		case program != "":
			text = name + "(" + program + ": " + oneLine(pattern) + ")"
		}
	}
	p.add(d, text, oneLine(pattern), rank, line, ptr)
}
