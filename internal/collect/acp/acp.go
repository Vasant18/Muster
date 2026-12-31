// Package acp reads the agent_servers member with which Zed and JetBrains start
// outside agents over the Agent Client Protocol. Each name is an agent of its
// own, not a server; its command is read and never run or looked up.
package acp

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	MaxAgents   = 500
	MaxArgs     = 100
	maxLaunches = 8
	maxShown    = 32 // words of a command line shown
)

// ToolPrefix starts the tool name of an outside agent.
const ToolPrefix = "acp:"

var known = []string{"command", "args", "env", "type", "name"}

type reading struct {
	n    *parse.Node
	ptr  string
	line int
}

// Read records an agent for every name under agent_servers of the editor's
// file, and returns their IDs.
func Read(s *scaffold.Sink, editor string, root *parse.Node) []model.ID {
	var order []string
	names := map[string][]reading{}
	unread := map[string]bool{}
	add := func(name string, r reading) {
		if _, ok := names[name]; !ok {
			if len(order) >= MaxAgents {
				unread[name] = true
				return
			}
			order = append(order, name)
		}
		names[name] = append(names[name], r)
	}
	const base = "/agent_servers"
	for _, m := range root.All("agent_servers") {
		switch m.Kind {
		case parse.Null:
		case parse.Map:
			for _, e := range m.Entries {
				add(e.Key, reading{e.Value, base + "/" + parse.EscapePointer(e.Key), e.Line})
			}
		case parse.List:
			s.Shape(m, base, "map")
			for i, it := range m.Items {
				name := scaffold.Str(it.Get("name"))
				if name == "" {
					name = scaffold.Itoa(i)
				}
				add(name, reading{it, base + "/" + scaffold.Itoa(i), it.Line})
			}
		default:
			s.Shape(m, base, "map")
		}
	}
	if len(unread) > 0 {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
			Pointer: model.T(base), Message: model.T(fmt.Sprintf("%d outside agents were not read", len(unread)))})
	}
	ids := make([]model.ID, 0, len(order))
	for _, name := range order {
		ids = append(ids, agent(s, editor, name, names[name]))
	}
	return ids
}

// maxTool is the longest name kept in a tool name as written.
const maxTool = 64

// toolName is the tool of an outside agent. It is shown as written wherever a
// tool is, so it holds only plain characters; a name that had to be changed
// keeps a digest, so that two names do not become one agent.
func toolName(name string) string {
	plain := strings.Map(func(c rune) rune {
		if c < 128 && (unicode.IsLetter(c) || unicode.IsDigit(c) || c == '-' || c == '_' || c == '.') {
			return c
		}
		return '_'
	}, name)
	if plain == name && len(plain) <= maxTool {
		return ToolPrefix + plain
	}
	sum := sha256.Sum256([]byte(name))
	return ToolPrefix + plain[:min(len(plain), maxTool)] + "-" + hex.EncodeToString(sum[:4])
}

// oneLine is a word from a file made safe to put on one line.
func oneLine(v string) string {
	return strings.TrimSpace(strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || c == 0x2028 || c == 0x2029 {
			return ' '
		}
		return c
	}, mcpconf.Short(v)))
}

// clean is a name as it is shown.
func clean(v string) string {
	if v = oneLine(v); v == "" {
		return "unnamed"
	}
	return v
}

// Launch is one way an entry can start its agent, one line of the acp_launch
// mode.
type Launch struct {
	Command string    `json:"command"`
	Args    []string  `json:"args,omitempty"`
	Package string    `json:"package,omitempty"`
	Pin     model.Pin `json:"pin"`
}

type outside struct {
	sub    *scaffold.Sink
	creds  map[model.ID]bool
	lines  []string
	shown  []string
	types  []string
	seen   map[string]bool
	cut    bool // more launches than are kept
	unkept int  // arguments past the limit
}

// agent records one name with every reading of its entry. The editor is part of
// the agent's ID, so two editors' entries are not one agent by name alone.
func agent(s *scaffold.Sink, editor, raw string, readings []reading) model.ID {
	name := clean(raw)
	sub := scaffold.NewFor(s.In, s.In.File.User.Raw(), toolName(raw), "ACP agent "+name, model.CodingAgent, editor)
	sub.Format = s.Format
	c := sub.FileContext()
	o := &outside{sub: sub, creds: map[model.ID]bool{}, seen: map[string]bool{}}
	for _, r := range readings {
		if r.n.Kind != parse.Map {
			sub.Shape(r.n, r.ptr, "map")
			continue
		}
		o.entry(name, r)
	}
	if o.cut {
		sub.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonVariants, Source: sub.Src, Path: s.In.File.Path, Line: readings[0].line,
			Pointer: model.T(readings[0].ptr)})
	}
	if o.unkept > 0 {
		sub.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: sub.Src, Path: s.In.File.Path, Line: readings[0].line,
			Pointer: model.T(readings[0].ptr), Message: model.T(fmt.Sprintf("%d arguments were not recorded", o.unkept))})
	}
	for _, m := range []struct {
		mode   string
		values []string
	}{{model.ModeACPCommand, o.shown}, {model.ModeACPLaunch, o.lines}, {model.ModeACPType, o.types}} {
		if len(m.values) > 0 {
			slices.Sort(m.values)
			sub.Mode(c, sub.Scope(), m.mode, strings.Join(slices.Compact(m.values), "\n"))
		}
	}
	res := sub.Result()
	for _, r := range res.Records {
		// The file's Source is the editor's.
		if r.RecordKind() != model.KindSource {
			s.Add(r)
		}
	}
	for _, n := range res.Notes {
		s.Note(n)
	}
	return sub.Agent.ID
}

func (o *outside) add(cs ...*model.Credential) {
	for _, c := range cs {
		if !o.creds[c.ID] {
			o.creds[c.ID] = true
			o.sub.Add(c)
		}
	}
}

// command is one value of command, with the args and env an older layout nests
// inside it.
type command struct {
	text, ptr string
	args      []argList
}

type argList struct {
	words []string
	ptr   string
}

func (o *outside) args(n *parse.Node, ptr string) []argList {
	var out []argList
	seen := map[string]bool{}
	for _, a := range n.All("args") {
		l := argList{ptr: ptr + "/args"}
		word := func(v *parse.Node, at string) {
			switch v.Kind {
			case parse.String, parse.Number, parse.Bool:
				l.words = append(l.words, v.Value)
			default:
				o.sub.Shape(v, at, "string")
			}
		}
		switch a.Kind {
		case parse.Null:
			continue
		case parse.List:
			noted := o.sub.NoteCount()
			for i, it := range a.Items {
				if o.sub.NoteCount() == noted || (it.Kind != parse.Map && it.Kind != parse.List && it.Kind != parse.Null) {
					word(it, l.ptr+"/"+scaffold.Itoa(i))
				}
			}
		default:
			o.sub.Shape(a, l.ptr, "list")
			word(a, l.ptr)
		}
		// A secret in any list counts, kept as a launch or not.
		o.secrets(a.Line, l)
		if key := strings.Join(l.words, "\x00"); !seen[key] {
			seen[key] = true
			out = append(out, l)
		}
	}
	return out
}

func (o *outside) secrets(line int, a argList) {
	for i, w := range a.words {
		if p, ok := mcpconf.FindPlaceholder(w); ok {
			key := "args[" + scaffold.Itoa(i) + "]"
			if i > 0 && strings.HasPrefix(a.words[i-1], "-") {
				key = mcpconf.Short(a.words[i-1])
			} else if k, _, ok := strings.Cut(w, "="); ok && strings.HasPrefix(k, "-") {
				key = mcpconf.Short(k)
			}
			o.add(mcpconf.Cred(o.sub.Ctx, model.PlaceConfigLiteral, a.ptr+"/"+scaffold.Itoa(i), key, p, line))
		}
	}
}

func (o *outside) env(n *parse.Node, ptr string) {
	for _, v := range n.All("env") {
		if v.Kind != parse.Map {
			o.sub.Shape(v, ptr+"/env", "map")
			continue
		}
		o.add(mcpconf.MapCreds(o.sub.Ctx, v, ptr+"/env", model.PlaceEnvLiteral, model.PlaceEnvReference)...)
		for _, e := range v.Entries {
			if e.Value.Kind == parse.Map || e.Value.Kind == parse.List {
				o.sub.Shape(e.Value, ptr+"/env/"+parse.EscapePointer(e.Key), "string")
			}
		}
	}
}

func (o *outside) entry(name string, r reading) {
	sub := o.sub
	sub.Unknown(r.n, r.ptr, known, "")
	o.env(r.n, r.ptr)
	for _, t := range r.n.All("type") {
		if s, ok := t.Str(); ok {
			o.types = append(o.types, name+" "+clean(s))
		} else {
			sub.Shape(t, r.ptr+"/type", "string")
		}
	}
	top := o.args(r.n, r.ptr)
	var commands []command
	for _, v := range r.n.All("command") {
		ptr := r.ptr + "/command"
		switch {
		case v.Kind == parse.Null:
		case v.Kind == parse.String:
			commands = append(commands, command{text: v.Value, ptr: ptr})
		case v.Kind == parse.Map && v.Has("path"):
			o.env(v, ptr)
			nested := o.args(v, ptr)
			for _, p := range v.All("path") {
				if s, ok := p.Str(); ok {
					commands = append(commands, command{text: s, ptr: ptr + "/path", args: nested})
				} else {
					sub.Shape(p, ptr+"/path", "string")
				}
			}
		default:
			sub.Shape(v, ptr, "string")
		}
	}
	type start struct {
		text   string
		nested *argList
	}
	seen := map[start]bool{}
	for _, c := range commands {
		if strings.TrimSpace(c.text) == "" {
			continue
		}
		if p, ok := mcpconf.FindPlaceholder(c.text); ok {
			o.add(mcpconf.Cred(sub.Ctx, model.PlaceConfigLiteral, c.ptr, "command", p, r.line))
		}
		k := start{text: c.text}
		if len(c.args) > 0 {
			k.nested = &c.args[0]
		}
		if seen[k] {
			continue
		}
		if len(seen) >= maxLaunches {
			o.cut = true
			continue
		}
		seen[k] = true
		sets := append(slices.Clone(c.args), top...)
		if len(sets) == 0 {
			sets = []argList{{}}
		}
		for _, a := range sets {
			o.launch(name, c.text, a)
		}
	}
}

func (o *outside) launch(name, cmd string, a argList) {
	if o.cut && len(o.lines) >= maxLaunches {
		return
	}
	l := mcpconf.Launcher(cmd, a.words)
	words := a.words
	if len(words) > MaxArgs {
		o.unkept = max(o.unkept, len(words)-MaxArgs)
		words = words[:MaxArgs]
	}
	out := Launch{Command: mcpconf.Short(cmd), Package: mcpconf.Short(l.Package), Pin: l.Pin}
	for _, w := range words {
		out.Args = append(out.Args, mcpconf.Short(w))
	}
	b, err := json.Marshal(out)
	if err != nil || o.seen[string(b)] {
		return
	}
	if len(o.lines) >= maxLaunches {
		o.cut = true
		return
	}
	o.seen[string(b)] = true
	o.lines = append(o.lines, string(b))
	shown := name + " " + oneLine(cmd)
	for i, w := range out.Args {
		if i == maxShown {
			shown += fmt.Sprintf(" +%d more", len(out.Args)-i)
			break
		}
		shown += " " + oneLine(w)
	}
	o.shown = append(o.shown, shown)
}
