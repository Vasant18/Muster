package saas

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/parse"
)

// A table is one file read into rows: the header (or the members that appear
// in a JSON file) and the cells. Cells are parse nodes so a JSON file can hold
// lists and maps in them.
type table struct {
	json    bool
	columns []column
	rows    []row
	next    bool     // the file says more results exist
	total   int      // the number of results the file says exist in all, or 0
	links   []string // the self links of the response wrappers
	formula int      // cells that start like a spreadsheet formula
}

type column struct {
	name string // as written
	norm string
}

type row struct {
	line  int
	cells map[string]*parse.Node // by normalised name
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

func refuse(f File, line int, format string, a ...any) error {
	return &RefusedError{File: f.Name, Line: line, Reason: sprintf(format, a...)}
}

var wrapperKeys = []string{"value", "data", "items", "installations", "approved_apps"}

func readTable(f File) (*table, error) {
	data := f.Data
	if what := foreign(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})); what != "" {
		return nil, refuse(f, 0, "the file is %s, not an export", what)
	}
	switch {
	case len(data) > MaxFileBytes:
		return nil, refuse(f, 0, "the file is %d bytes; the limit is %d", len(data), MaxFileBytes)
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) || bytes.IndexByte(head(data, 4096), 0) >= 0:
		return nil, refuse(f, 0, "the file is UTF-16 or binary; export it as UTF-8 (Export-Csv -Encoding utf8, Set-Content -Encoding utf8)")
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	if !utf8.Valid(data) {
		return nil, refuse(f, 0, "the file is not valid UTF-8; export it as UTF-8")
	}
	trim := bytes.TrimLeft(data, " \t\r\n")
	if len(trim) == 0 {
		return nil, refuse(f, 0, "the file is empty")
	}
	if trim[0] == '{' || trim[0] == '[' {
		return readJSONTable(f, data)
	}
	return readCSVTable(f, data)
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

func readCSVTable(f File, data []byte) (*table, error) {
	if bytes.HasPrefix(data, []byte("#TYPE")) {
		i := bytes.IndexByte(data, '\n')
		if i < 0 {
			return nil, refuse(f, 1, "the file has no header row")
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
			return nil, refuse(f, line, "malformed CSV at line %d", line)
		}
		line, _ := r.FieldPos(0)
		if header == nil {
			for _, h := range rec {
				c := column{name: h, norm: norm(h)}
				if c.norm != "" {
					if first, dup := seen[c.norm]; dup {
						return nil, refuse(f, line, "the header has %s twice (%s and %s)", quote(first), quote(first), quote(h))
					}
					seen[c.norm] = h
				}
				header = append(header, c)
			}
			t.columns = header
			continue
		}
		if len(t.rows) >= MaxRows {
			return nil, refuse(f, line, "more than %d rows; the limit is %d", MaxRows, MaxRows)
		}
		if len(rec) > len(header) {
			return nil, refuse(f, line, "line %d has %d cells and the header has %d", line, len(rec), len(header))
		}
		rw := row{line: line, cells: make(map[string]*parse.Node, len(rec))}
		for i, v := range rec {
			if len(v) > MaxString {
				return nil, refuse(f, line, "a cell on line %d is %d bytes; the limit is %d", line, len(v), MaxString)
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
		return nil, refuse(f, 0, "the file has no header row")
	}
	return t, nil
}

func readJSONTable(f File, data []byte) (*table, error) {
	res := parse.Parse(parse.JSON, data, parse.Limits{MaxBytes: MaxFileBytes, MaxNodes: MaxJSONNodes, MaxString: MaxString})
	if res.Refusal != nil {
		switch res.Refusal.Reason {
		case parse.RefuseBudget:
			return nil, refuse(f, 0, "the JSON has more than %d values; the limit is %d", MaxJSONNodes, MaxJSONNodes)
		case parse.RefuseDepth:
			return nil, refuse(f, res.Refusal.Line, "the JSON is nested too deeply")
		}
		hint := ""
		if f.Kind == GitHubInstallations || f.Kind == GitHubAudit {
			hint = "; several pages written end to end are not JSON, export them with gh api --paginate --slurp"
		}
		return nil, refuse(f, res.Refusal.Line, "malformed JSON at line %d%s", res.Refusal.Line, hint)
	}
	for _, n := range res.Tree.Notes {
		switch n.Reason {
		case parse.NoteCut:
			return nil, refuse(f, n.Line, "a string on line %d is over %d bytes", n.Line, MaxString)
		case parse.NoteDuplicateKey:
			return nil, refuse(f, n.Line, "a member appears twice on line %d", n.Line)
		}
	}
	root := res.Tree.Root
	t := &table{json: true}
	items, err := rowsOf(f, root, t)
	if err != nil {
		return nil, err
	}
	if len(items) > MaxRows {
		return nil, refuse(f, 0, "%d rows; the limit is %d", len(items), MaxRows)
	}
	cols := map[string]bool{}
	for _, it := range items {
		if it.Kind != parse.Map {
			return nil, refuse(f, it.Line, "the element on line %d is not an object", it.Line)
		}
		rw := row{line: it.Line, cells: make(map[string]*parse.Node, len(it.Entries))}
		for _, e := range entriesOf(f.Kind, it) {
			k := norm(e.Key)
			if _, dup := rw.cells[k]; dup {
				continue // a member of properties never replaces one of the resource itself
			}
			rw.cells[k] = e.Value
			if !cols[k] {
				cols[k] = true
				t.columns = append(t.columns, column{name: e.Key, norm: k})
			}
		}
		t.rows = append(t.rows, rw)
	}
	return t, nil
}

// entriesOf lists the members of a row. The inventory API of the Power
// Platform nests most of an agent's fields in properties.
func entriesOf(k Kind, it *parse.Node) []parse.Entry {
	if k != CopilotInventory {
		return it.Entries
	}
	out := slices.Clone(it.Entries)
	for _, e := range it.Entries {
		if strings.EqualFold(e.Key, "properties") && e.Value.Kind == parse.Map {
			out = append(out, e.Value.Entries...)
		}
	}
	return out
}

// rowsOf finds the list of rows in a JSON root and the next-page marker.
func rowsOf(f File, root *parse.Node, t *table) ([]*parse.Node, error) {
	switch root.Kind {
	case parse.List:
		var out []*parse.Node
		pages, lastPages := 0, 0
		for _, it := range root.Items {
			if inner := wrapped(it); inner != nil {
				if err := vendorError(f, it); err != nil {
					return nil, err
				}
				out = append(out, inner.Items...)
				pages++
				if !t.markers(it) {
					lastPages++
				}
				continue
			}
			if it.Kind == parse.Map {
				if err := vendorError(f, it); err != nil {
					return nil, err
				}
			}
			out = append(out, it)
		}
		if pages > 0 && lastPages == 0 {
			t.next = true
		}
		return out, nil
	case parse.Map:
		if inner := wrapped(root); inner != nil {
			if err := vendorError(f, root); err != nil {
				return nil, err
			}
			if t.markers(root) {
				t.next = true
			}
			return inner.Items, nil
		}
		for _, e := range root.Entries {
			if strings.EqualFold(e.Key, "error") {
				return nil, refuse(f, root.Line, "the file is a vendor error response, not an export")
			}
		}
		if err := vendorError(f, root); err != nil {
			return nil, err
		}
		return []*parse.Node{root}, nil
	}
	return nil, refuse(f, root.Line, "the JSON is neither a list nor an object")
}

// vendorError refuses a response a vendor gave for a failed call: Slack's
// ok false, Okta's errorCode, GitHub's message with documentation_url.
func vendorError(f File, n *parse.Node) error {
	var message, doc bool
	for _, e := range n.Entries {
		switch strings.ToLower(e.Key) {
		case "ok":
			if e.Value.Kind == parse.Bool && e.Value.Value == "false" {
				return refuse(f, n.Line, "the file is a vendor error response (ok is false), not an export")
			}
		case "errorcode":
			return refuse(f, n.Line, "the file is a vendor error response (errorCode), not an export")
		case "message":
			message = true
		case "documentation_url":
			doc = true
		}
	}
	if message && doc {
		return refuse(f, n.Line, "the file is a vendor error response (message and documentation_url), not an export")
	}
	return nil
}

// markers reads the members of one response page that say more results exist
// (it returns true) or how many there are in all (t.total).
func (t *table) markers(page *parse.Node) bool {
	more := false
	for _, e := range page.Entries {
		v := e.Value
		switch strings.ToLower(e.Key) {
		case "@odata.nextlink", "skiptoken", "nextpagetoken":
			more = more || v.Kind == parse.String && strings.TrimSpace(v.Value) != ""
		case "resulttruncated":
			more = more || v.Kind == parse.Bool && v.Value == "true" || v.Kind == parse.Number && v.Value != "0" ||
				v.Kind == parse.String && strings.EqualFold(strings.TrimSpace(v.Value), "true")
		case "response_metadata":
			for _, m := range v.Entries {
				if strings.EqualFold(m.Key, "next_cursor") && m.Value.Kind == parse.String && strings.TrimSpace(m.Value.Value) != "" {
					more = true
				}
			}
		case "_links":
			for _, m := range v.Entries {
				if strings.EqualFold(m.Key, "next") && m.Value.Kind != parse.Null {
					more = true
				}
			}
			if self := at(v, "self", "href"); self != nil && self.Kind == parse.String {
				t.links = append(t.links, self.Value)
			}
		case "total_count":
			if n, err := strconv.Atoi(v.Value); err == nil && v.Kind == parse.Number && n > t.total {
				t.total = n
			}
		}
	}
	return more
}

// wrapped returns the list inside a wrapper object (value, data, items,
// installations), or nil. An object that holds other members of its own is a
// row, not a wrapper: a hostile row must not hide behind a list it carries.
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
		case strings.HasPrefix(k, "@odata."), slices.Contains(wrapperMeta, k):
		default:
			return nil
		}
	}
	return list
}

var wrapperMeta = []string{"kind", "etag", "nextpagetoken", "count", "totalcount", "total_count", "totalrecords", "resulttruncated",
	"skiptoken", "ok", "response_metadata", "_links", "metadata"}
