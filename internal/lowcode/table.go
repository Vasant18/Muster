package lowcode

import (
	"bytes"
	"encoding/csv"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/parse"
)

// Refusal categories; each starts the reason of a refusal.
const (
	catTooLarge    = "too-large"
	catEncoding    = "encoding"
	catMalformed   = "malformed"
	catMissing     = "missing-field"
	catDuplicate   = "duplicate-header"
	catNotExport   = "not-an-export"
	catCredentials = "credentials-file"
	catAccount     = "account-mismatch"
	catUnsafe      = "unsafe-path"
	catOlder       = "older-than-imported"
)

func refuse(f File, line int, cat, format string, a ...any) error {
	return &RefusedError{File: f.Name, Line: line, Reason: cat + ": " + fmt.Sprintf(format, a...)}
}

// quote makes a file-supplied string safe to put in a message.
func quote(s string) string {
	const max = 80
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return strconv.QuoteToASCII(s)
}

// norm compares names without case, spaces, underscore and hyphen.
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r == ' ' || r == '_' || r == '-' || r == '\t' {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func head(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

// foreign names a file that is clearly not an export.
func foreign(data []byte) string {
	t := bytes.TrimLeft(data, " \t\r\n")
	lower := strings.ToLower(string(head(t, 16)))
	switch {
	case strings.HasPrefix(lower, "<"):
		return "HTML or XML"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")), bytes.HasPrefix(data, []byte{0x1f, 0x8b}),
		bytes.HasPrefix(data, []byte("7z\xbc\xaf")), bytes.HasPrefix(data, []byte("Rar!")),
		len(data) > 262 && string(data[257:262]) == "ustar":
		return "an archive"
	}
	return ""
}

var bom = []byte{0xEF, 0xBB, 0xBF}

// text checks a file's bytes before any parser sees them and returns them
// without a byte order mark.
func text(f File) ([]byte, error) {
	data := f.Data
	switch {
	case len(data) > MaxFileBytes:
		return nil, refuse(f, 0, catTooLarge, "the file is %d bytes; the limit is %d", len(data), MaxFileBytes)
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) || bytes.IndexByte(head(data, 4096), 0) >= 0:
		if what := foreign(data); what != "" {
			return nil, refuse(f, 0, catNotExport, "the file is %s, not an export", what)
		}
		return nil, refuse(f, 0, catEncoding, "the file is UTF-16 or binary; export it as UTF-8 (Export-Csv -Encoding utf8, Set-Content -Encoding utf8, sf --result-format)")
	}
	data = bytes.TrimPrefix(data, bom)
	if what := foreign(data); what != "" {
		return nil, refuse(f, 0, catNotExport, "the file is %s, not an export", what)
	}
	if !utf8.Valid(data) {
		return nil, refuse(f, 0, catEncoding, "the file is not valid UTF-8; export it as UTF-8")
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, refuse(f, 0, catMalformed, "the file is empty")
	}
	return data, nil
}

// A doc is one JSON document of a file and the line it starts on.
type doc struct {
	root *parse.Node
	base int // add base-1 to a line of the tree
}

func (d doc) at(n *parse.Node) int {
	if n == nil || n.Line == 0 {
		return 0
	}
	return n.Line + d.base - 1
}

// jsonDocs reads every JSON document of a file: one, or several one after
// another when a shell loop wrote them.
func jsonDocs(f File, data []byte, maxDocs int) ([]doc, int, error) {
	lim := parse.Limits{MaxBytes: MaxFileBytes, MaxDepth: MaxNesting, MaxNodes: MaxJSONNodes, MaxString: MaxFileBytes}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	type span struct{ from, to int }
	var spans []span
	for {
		from := int(dec.InputOffset())
		_, err := dec.ReadValue()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 1 + bytes.Count(data[:min(int(dec.InputOffset()), len(data))], []byte{'\n'})
			return nil, 0, refuse(f, line, catMalformed, "not JSON, or cut short, near line %d", line)
		}
		spans = append(spans, span{from, int(dec.InputOffset())})
		if len(spans) > maxDocs {
			return nil, 0, refuse(f, 0, catTooLarge, "more than %d JSON documents; the limit is %d", maxDocs, maxDocs)
		}
	}
	if len(spans) == 0 {
		return nil, 0, refuse(f, 0, catMalformed, "the file has no JSON value")
	}
	var out []doc
	nodes := 0
	for _, sp := range spans {
		chunk := data[sp.from:sp.to]
		res := parse.Parse(parse.JSON, chunk, lim)
		if res.Refusal != nil {
			switch res.Refusal.Reason {
			case parse.RefuseBudget:
				return nil, 0, refuse(f, 0, catTooLarge, "the JSON has more than %d values; the limit is %d", MaxJSONNodes, MaxJSONNodes)
			case parse.RefuseDepth:
				return nil, 0, refuse(f, res.Refusal.Line, catTooLarge, "the JSON is nested deeper than %d levels", MaxNesting)
			}
			return nil, 0, refuse(f, res.Refusal.Line, catMalformed, "malformed JSON near line %d", res.Refusal.Line)
		}
		nodes += res.Tree.Stats.Nodes
		if nodes > MaxJSONNodes {
			return nil, 0, refuse(f, 0, catTooLarge, "the JSON has more than %d values; the limit is %d", MaxJSONNodes, MaxJSONNodes)
		}
		base := 1 + bytes.Count(data[:sp.from], []byte{'\n'})
		out = append(out, doc{root: res.Tree.Root, base: base})
	}
	return out, nodes, nil
}

// A table is one file read into rows: the header (or the members that appear
// in a JSON file) and the cells.
type table struct {
	json    bool
	columns []column
	rows    []row
	next    bool // the file says more results exist
	formula int  // cells that start like a spreadsheet formula
}

type column struct {
	name string // as written
	norm string
}

type row struct {
	line  int
	cells map[string]*parse.Node // by normalised name
	dup   map[string]bool        // names that the row holds twice with different values
}

func readTable(f File, data []byte, next func(root *parse.Node) bool) (*table, error) {
	trim := bytes.TrimLeft(data, " \t\r\n")
	if trim[0] == '{' || trim[0] == '[' {
		return readJSONTable(f, data, next)
	}
	return readCSVTable(f, data)
}

func readCSVTable(f File, data []byte) (*table, error) {
	if bytes.HasPrefix(data, []byte("#TYPE")) {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return nil, refuse(f, 1, catMalformed, "the file has no header row")
		}
		data = data[i:] // the line stays blank so later line numbers hold
	}
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	t := &table{}
	var header []column
	seen := map[string]string{}
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.Line
			}
			return nil, refuse(f, line, catMalformed, "malformed CSV at line %d", line)
		}
		line, _ := r.FieldPos(0)
		if header == nil {
			for _, h := range rec {
				c := column{name: h, norm: norm(h)}
				if c.norm != "" {
					if first, dup := seen[c.norm]; dup {
						return nil, refuse(f, line, catDuplicate, "the header has %s twice (%s and %s)", quote(first), quote(first), quote(h))
					}
					seen[c.norm] = h
				}
				header = append(header, c)
			}
			t.columns = header
			continue
		}
		if len(t.rows) >= MaxRows {
			return nil, refuse(f, line, catTooLarge, "more than %d rows; the limit is %d", MaxRows, MaxRows)
		}
		if len(rec) > len(header) {
			return nil, refuse(f, line, catMalformed, "line %d has %d cells and the header has %d", line, len(rec), len(header))
		}
		rw := row{line: line, cells: make(map[string]*parse.Node, len(rec))}
		for i, v := range rec {
			if len(v) > MaxString {
				return nil, refuse(f, line, catTooLarge, "a cell on line %d is %d bytes; the limit is %d", line, len(v), MaxString)
			}
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				t.formula++
			}
			if header[i].norm != "" {
				rw.cells[header[i].norm] = &parse.Node{Kind: parse.String, Value: v, Line: line}
			}
		}
		t.rows = append(t.rows, rw)
	}
	if header == nil {
		return nil, refuse(f, 0, catMalformed, "the file has no header row")
	}
	return t, nil
}

func readJSONTable(f File, data []byte, next func(root *parse.Node) bool) (*table, error) {
	docs, _, err := jsonDocs(f, data, MaxRows)
	if err != nil {
		return nil, err
	}
	t := &table{json: true}
	var items []*parse.Node
	for _, d := range docs {
		got, err := rowsOf(f, d.root)
		if err != nil {
			return nil, err
		}
		if next != nil && next(d.root) {
			t.next = true
		}
		for _, it := range got {
			if it.Line > 0 {
				it.Line += d.base - 1
			}
		}
		items = append(items, got...)
		if len(items) > MaxRows {
			return nil, refuse(f, 0, catTooLarge, "more than %d rows; the limit is %d", MaxRows, MaxRows)
		}
	}
	cols := map[string]bool{}
	for _, it := range items {
		if it.Kind != parse.Map {
			return nil, refuse(f, it.Line, catMalformed, "the element near line %d is not an object", it.Line)
		}
		rw := row{line: it.Line, cells: make(map[string]*parse.Node, len(it.Entries))}
		put := func(name string, v *parse.Node) {
			k := norm(name)
			if old, again := rw.cells[k]; again && !parse.Equal(old, v) {
				if rw.dup == nil {
					rw.dup = map[string]bool{}
				}
				rw.dup[k] = true
			}
			rw.cells[k] = v
			if !cols[k] {
				cols[k] = true
				t.columns = append(t.columns, column{name: name, norm: k})
			}
		}
		for _, e := range it.Entries {
			put(e.Key, e.Value)
			// Salesforce JSON nests related records; one level is read as Parent.Field.
			if e.Value.Kind == parse.Map && !strings.EqualFold(e.Key, "attributes") {
				for _, sub := range e.Value.Entries {
					if !strings.EqualFold(sub.Key, "attributes") {
						put(e.Key+"."+sub.Key, sub.Value)
					}
				}
			}
		}
		t.rows = append(t.rows, rw)
	}
	return t, nil
}

var wrapperKeys = []string{"value", "data", "items", "records", "users", "results", "members", "agents", "zaps", "servers", "connections"}
var wrapperMeta = []string{"nextcursor", "next", "cursor", "done", "totalsize", "total", "total_count", "count", "status", "warnings", "kind", "etag", "hasmore", "has_more"}

// rowsOf finds the list of rows in a JSON root.
func rowsOf(f File, root *parse.Node) ([]*parse.Node, error) {
	switch root.Kind {
	case parse.List:
		var out []*parse.Node
		for _, it := range root.Items {
			if inner := wrapped(it); inner != nil {
				out = append(out, inner.Items...)
				continue
			}
			out = append(out, it)
		}
		return out, nil
	case parse.Map:
		for _, e := range root.Entries {
			if strings.EqualFold(e.Key, "error") || strings.EqualFold(e.Key, "errors") {
				return nil, refuse(f, root.Line, catNotExport, "the file is an error response, not an export")
			}
		}
		if inner := wrapped(root); inner != nil {
			return inner.Items, nil
		}
		return []*parse.Node{root}, nil
	}
	return nil, refuse(f, root.Line, catMalformed, "the JSON is neither a list nor an object")
}

// wrapped returns the list inside a wrapper object, or nil. An object that
// holds other members of its own is a row, not a wrapper: a hostile row must
// not hide behind a list it carries.
func wrapped(n *parse.Node) *parse.Node {
	if n.Kind != parse.Map {
		return nil
	}
	var list *parse.Node
	for _, e := range n.Entries {
		k := strings.ToLower(e.Key)
		switch {
		case slices.Contains(wrapperKeys, k) && e.Value.Kind == parse.List && list == nil:
			list = e.Value
		case k == "result" && e.Value.Kind == parse.Map && list == nil:
			if inner := wrapped(e.Value); inner != nil {
				list = inner
			} else {
				return nil
			}
		case slices.Contains(wrapperMeta, k):
		default:
			return nil
		}
	}
	return list
}

// A field is one thing the importer reads from a table, the header names that
// can hold it and whether the file must have a column for it.
type field struct {
	name     string
	aliases  []string
	required bool
}

func fd(name string, required bool, aliases ...string) field {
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
	for _, f := range spec {
		aliases := slices.Clone(f.aliases)
		if h, ok := operator[f.name]; ok {
			aliases = append(aliases, h)
		}
		for _, a := range aliases {
			n := norm(a)
			if have[n] && !slices.Contains(b.cols[f.name], n) {
				b.cols[f.name] = append(b.cols[f.name], n)
				matched[n] = true
				if h, ok := operator[f.name]; ok && norm(h) == n {
					used[f.name] = true
				}
			}
		}
		if f.required && len(b.cols[f.name]) == 0 {
			var found []string
			for _, c := range t.columns {
				if len(found) == maxFoundNames {
					found = append(found, "...")
					break
				}
				found = append(found, quote(c.name))
			}
			return nil, refuse(file, 0, catMissing, "no column or member for %s (accepted: %s); found: %s; name the right one with --column %s=HEADER",
				f.name, strings.Join(f.aliases, ", "), strings.Join(found, ", "), f.name)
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
// the field both hold a value and the values differ, the set is refused. A
// member the row holds twice with different values is unreadable.
func (b *binding) get(rw row, name string, un *unreadable) *parse.Node {
	var pick *parse.Node
	var pickName string
	for _, n := range b.cols[name] {
		if rw.dup[n] {
			un.add(name)
			return nil
		}
		c := rw.cells[n]
		if c == nil || blank(c) {
			continue
		}
		if pick == nil {
			pick, pickName = c, b.names[n]
			continue
		}
		if !sameScalar(pick, c) && b.err == nil {
			b.err = refuse(b.file, rw.line, catDuplicate, "line %d: %s and %s hold different values for %s", rw.line, quote(pickName), quote(b.names[n]), name)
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
	n := b.get(rw, name, un)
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

// tri reads a yes or no field. A value that is neither is unknown and
// unreadable; an absent column is unknown and not unreadable.
func (b *binding) tri(rw row, name string, un *unreadable) Tristate {
	n := b.get(rw, name, un)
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

// list reads a list of names written as one text (split at seps) or as a JSON list.
func (b *binding) list(rw row, name, seps string, un *unreadable) []string {
	n := b.get(rw, name, un)
	if n == nil {
		return nil
	}
	var out []string
	switch n.Kind {
	case parse.String:
		out = strings.FieldsFunc(n.Value, func(r rune) bool { return strings.ContainsRune(seps, r) })
		for i := range out {
			out[i] = strings.TrimSpace(out[i])
		}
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
	out = slices.DeleteFunc(out, func(s string) bool { return s == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

func (b *binding) has(name string) bool { return len(b.cols[name]) > 0 }
