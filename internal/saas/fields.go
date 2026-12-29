package saas

import (
	"slices"
	"sort"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// A field is one thing the importer reads, the header names that can hold it
// and whether the file must have a column for it.
type field struct {
	name     string
	aliases  []string
	required bool
}

func f(name string, required bool, aliases ...string) field {
	return field{name: name, required: required, aliases: aliases}
}

// binding says which columns of one file hold which field.
type binding struct {
	file    File
	t       *table
	cols    map[string][]string // field -> normalised names of the matching columns
	names   map[string]string   // normalised name -> name as written
	unknown []string            // columns no field reads, as written
	err     error
}

const maxFoundNames = 20

// bind matches the table's columns to the kind's fields. operator maps a field
// to a header the alias table lacks; used records which of them matched.
func bind(file File, t *table, spec []field, operator map[string]string, used map[string]bool) (*binding, error) {
	b := &binding{file: file, t: t, cols: map[string][]string{}, names: map[string]string{}}
	have := map[string]bool{}
	for _, c := range t.columns {
		if c.norm != "" {
			have[c.norm] = true
			b.names[c.norm] = c.name
		}
	}
	matched := map[string]bool{}
	for _, fd := range spec {
		aliases := slices.Clone(fd.aliases)
		if h, ok := operator[fd.name]; ok {
			aliases = append(aliases, h)
		}
		for _, a := range aliases {
			n := norm(a)
			if have[n] && !slices.Contains(b.cols[fd.name], n) {
				b.cols[fd.name] = append(b.cols[fd.name], n)
				matched[n] = true
				if h, ok := operator[fd.name]; ok && norm(h) == n {
					used[fd.name] = true
				}
			}
		}
		if fd.required && len(b.cols[fd.name]) == 0 {
			var found []string
			for _, c := range t.columns {
				if len(found) == maxFoundNames {
					found = append(found, "...")
					break
				}
				found = append(found, quote(c.name))
			}
			return nil, refuse(file, 0, "no column or member for %s (accepted: %s); found: %s; name the right one with --column %s=HEADER",
				fd.name, strings.Join(fd.aliases, ", "), strings.Join(found, ", "), fd.name)
		}
	}
	for _, c := range t.columns {
		if !matched[c.norm] {
			name := c.name
			if name == "" {
				name = "(blank header)"
			}
			b.unknown = append(b.unknown, name)
		}
	}
	sort.Strings(b.unknown)
	return b, nil
}

// get returns the node a row holds for a field. When two columns accepted for
// the field both hold a value and the values differ, the set is refused.
func (b *binding) get(rw row, name string) *parse.Node {
	var pick *parse.Node
	var pickName string
	for _, n := range b.cols[name] {
		c := rw.cells[n]
		if c == nil || blank(c) {
			continue
		}
		if pick == nil {
			pick, pickName = c, b.names[n]
			continue
		}
		if !sameScalar(pick, c) && b.err == nil {
			b.err = refuse(b.file, rw.line, "line %d: %s and %s hold different values for %s", rw.line, quote(pickName), quote(b.names[n]), name)
		}
	}
	if pick == nil {
		for _, n := range b.cols[name] {
			if c := rw.cells[n]; c != nil {
				return c
			}
		}
	}
	return pick
}

func blank(n *parse.Node) bool {
	switch n.Kind {
	case parse.Null:
		return true
	case parse.String:
		return strings.TrimSpace(n.Value) == ""
	}
	return false
}

func sameScalar(a, b *parse.Node) bool {
	if a.Kind == parse.List || a.Kind == parse.Map || b.Kind == parse.List || b.Kind == parse.Map {
		return parse.Equal(a, b)
	}
	return strings.EqualFold(strings.TrimSpace(a.Value), strings.TrimSpace(b.Value))
}

// unreadable collects the names of fields whose value could not be read.
type unreadable []string

func (u *unreadable) add(name string) {
	if !slices.Contains(*u, name) && len(*u) < MaxUnreadable {
		*u = append(*u, name)
	}
}

// str reads a text field. A list or map where text belongs is unreadable.
func (b *binding) str(rw row, name string, un *unreadable) string {
	n := b.get(rw, name)
	if n == nil {
		return ""
	}
	switch n.Kind {
	case parse.String, parse.Number, parse.Bool:
		return strings.TrimSpace(n.Value)
	case parse.Null:
		return ""
	}
	un.add(name)
	return ""
}

// list reads a list of names written as one text (split at seps) or as a JSON
// list. Anything else is unreadable and gives no names.
func (b *binding) list(rw row, name, seps string, un *unreadable) []string {
	n := b.get(rw, name)
	if n == nil {
		return nil
	}
	var out []string
	switch n.Kind {
	case parse.String:
		out = strings.FieldsFunc(n.Value, func(r rune) bool { return strings.ContainsRune(seps, r) })
	case parse.List:
		for _, it := range n.Items {
			if it.Kind != parse.String {
				un.add(name)
				continue
			}
			if s := strings.TrimSpace(it.Value); s != "" {
				out = append(out, s)
			}
		}
	case parse.Null:
	default:
		un.add(name)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// tri reads a yes or no field. A value that is neither is unknown and
// unreadable; an absent column is unknown and not unreadable.
func (b *binding) tri(rw row, name string, un *unreadable) Tristate {
	n := b.get(rw, name)
	if n == nil || blank(n) {
		return Unknown
	}
	switch n.Kind {
	case parse.Bool:
		if n.Value == "true" {
			return Yes
		}
		return No
	case parse.String:
		switch strings.ToLower(strings.TrimSpace(n.Value)) {
		case "true", "yes", "1":
			return Yes
		case "false", "no", "0":
			return No
		}
	}
	un.add(name)
	return Unknown
}

func (b *binding) has(name string) bool { return len(b.cols[name]) > 0 }
