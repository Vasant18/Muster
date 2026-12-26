package services

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/parse"
)

// leaves are the scalar values under n, in order.
func leaves(n *parse.Node) []string {
	var out []string
	n.Walk(func(_ string, n *parse.Node) bool {
		switch n.Kind {
		case parse.String, parse.Number, parse.Bool:
			out = append(out, n.Value)
		}
		return true
	})
	return out
}

// scalars reads a value that should be one string; another kind is noted and
// still read.
func (f *file) scalars(n *parse.Node, ptr string) []string {
	if n == nil || n.Kind == parse.Null {
		return nil
	}
	if n.Kind != parse.String {
		f.shape(n.Line, ptr, "string")
	}
	return leaves(n)
}

// argv reads a list of words.
func (f *file) argv(n *parse.Node, ptr string) []string {
	if n == nil || n.Kind == parse.Null {
		return nil
	}
	ok := n.Kind == parse.List
	for _, v := range n.Items {
		ok = ok && (v.Kind == parse.String || v.Kind == parse.Number || v.Kind == parse.Bool)
	}
	if !ok {
		f.shape(n.Line, ptr, "list")
	}
	return leaves(n)
}

// envMap reads variables written as a map.
func (f *file) envMap(n *parse.Node, ptr string) []envVar {
	if n == nil || n.Kind == parse.Null {
		return nil
	}
	if n.Kind != parse.Map {
		f.shape(n.Line, ptr, "map")
		return nil
	}
	var out []envVar
	for _, e := range n.Entries {
		at := ptr + "/" + parse.EscapePointer(e.Key)
		switch e.Value.Kind {
		case parse.Null:
			out = append(out, envVar{e.Key, "", false, at, e.Line})
		case parse.String, parse.Number, parse.Bool:
			out = append(out, envVar{e.Key, e.Value.Value, true, at, e.Line})
		default:
			f.shape(e.Line, at, "string")
			for _, v := range leaves(e.Value) {
				out = append(out, envVar{e.Key, v, true, at, e.Line})
			}
		}
	}
	return out
}

// envList reads compose's "environment", a map or a list of "NAME=value".
func (f *file) envList(n *parse.Node, ptr string) []envVar {
	if n == nil || n.Kind == parse.Null {
		return nil
	}
	items := n.Items
	switch n.Kind {
	case parse.Map:
		return f.envMap(n, ptr)
	case parse.List:
	default:
		f.shape(n.Line, ptr, "list")
		items = []*parse.Node{n}
	}
	var out []envVar
	for i, v := range items {
		at := ptr
		if n.Kind == parse.List {
			at += "/" + strconv.Itoa(i)
		}
		switch v.Kind {
		case parse.String:
			k, val, set := strings.Cut(v.Value, "=")
			out = append(out, envVar{k, val, set, at, v.Line})
		case parse.Map:
			f.shape(v.Line, at, "string")
			out = append(out, f.envMap(v, at)...)
		default:
			f.shape(v.Line, at, "string")
		}
	}
	return out
}

var defaultRe = regexp.MustCompile(`\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}$]*)\}`)

func (f *file) compose() {
	f.format = parse.YAML
	t, refusal := collect.TreeOf(f.in, parse.YAML, parse.ConfigLimits(nil))
	if refusal != nil {
		f.res.Notes = append(f.res.Notes, *refusal)
		f.refused = true
		return
	}
	f.tree = t
	f.res.Notes = append(f.res.Notes, collect.TreeNotes(f.in, t)...)
	if t.Root.Kind != parse.Map {
		f.shape(t.Root.Line, "", "map")
		return
	}
	if n := t.Root.Get("include"); n != nil {
		f.note("", collect.ReasonLimits, n.Line, "/include", "included compose files are not followed")
	}
	for _, m := range t.Root.All("services") {
		switch m.Kind {
		case parse.Map:
			for _, e := range m.Entries {
				f.composeService(e.Key, "/services/"+parse.EscapePointer(e.Key), e.Value)
			}
		case parse.List:
			f.shape(m.Line, "/services", "map")
			for i, v := range m.Items {
				f.composeService(strconv.Itoa(i), "/services/"+strconv.Itoa(i), v)
			}
		case parse.Null:
		default:
			f.shape(m.Line, "/services", "map")
		}
	}
}

func (f *file) composeService(label, ptr string, n *parse.Node) {
	if n.Kind == parse.Null {
		return
	}
	if n.Kind != parse.Map {
		f.shape(n.Line, ptr, "map")
		return
	}
	if e := n.Get("extends"); e != nil {
		f.note("", collect.ReasonLimits, e.Line, ptr+"/extends", "a service that extends another is read without it")
	}

	var hits []hit
	var cmdLine []string
	for _, e := range n.All("entrypoint") {
		cmdLine = append(cmdLine, f.composeWords(e, ptr+"/entrypoint")...)
	}
	var command []string
	for _, c := range n.All("command") {
		command = append(command, f.composeWords(c, ptr+"/command")...)
	}
	run, variable := f.command(append(cmdLine, command...))
	if len(run) == 0 && len(cmdLine) > 0 {
		run, variable = f.command(command)
	}

	for _, img := range n.All("image") {
		for _, ref := range f.scalars(img, ptr+"/image") {
			ref = defaultRe.ReplaceAllString(ref, "$1")
			// A ":?message" in the tag must not move where the tag starts.
			slash := strings.LastIndexByte(ref, '/') + 1
			if i := strings.IndexByte(ref[slash:], ':'); i >= 0 {
				ref = ref[:slash+i]
			}
			if f.in.Catalog == nil {
				continue
			}
			if a, ok := f.in.Catalog.MatchImage(ref); ok {
				hits = append(hits, hit{a.Tool, a.Kind, append(cmdLine, command...)})
			} else if strings.Contains(ref, "$") {
				f.note("MS-901", collect.ReasonUnknownValue, img.Line, ptr+"/image", "the image is a variable")
			}
		}
	}
	hits = append(hits, run...)
	if len(hits) == 0 {
		if variable {
			f.note("MS-901", collect.ReasonUnknownValue, n.Line, ptr+"/command", "the program is a variable")
		}
		return
	}

	user := f.in.File.User.Raw()
	project := collect.FileProject(f.in.File, user)
	root := f.in.File.Path.Raw() + "#" + label
	var vars []envVar
	for _, e := range n.All("environment") {
		vars = append(vars, f.envList(e, ptr+"/environment")...)
	}
	vars = f.capVars(vars)
	if e := n.Get("env_file"); e != nil {
		f.note("", collect.ReasonLimits, e.Line, ptr+"/env_file", "variables from an environment file are not read")
	}
	done := map[*service]bool{}
	for _, h := range hits {
		s := f.service(h, label, root, "", project)
		if s == nil {
			continue
		}
		f.flags(s, h.args, n.Line, ptr+"/command")
		if !done[s] {
			done[s] = true
			f.env(s, vars)
			f.sweep(s, ptr, n)
		}
	}
}

// composeWords reads "command" or "entrypoint", a string or a list.
func (f *file) composeWords(n *parse.Node, ptr string) []string {
	if n.Kind != parse.String {
		return f.argv(n, ptr)
	}
	var out []string
	for _, c := range parse.ShellWords(n.Value, false) {
		out = append(out, c...)
	}
	return out
}
