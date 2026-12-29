package cloud

import (
	"bytes"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/parse"
)

type node = *parse.Node

// fileData is one input file after the checks that need no knowledge of its
// kind: the JSON documents it holds, which of their members the reader
// consumed, and how its pages chain.
type fileData struct {
	idx   int
	file  File
	sum   string
	docs  []node
	nodes int // JSON values built so far, in documents and in text embedded in them

	seen    map[node]bool // maps whose members were looked up
	used    map[node]bool // values that were read
	rows    int
	elems   int // elements whose required members were looked for
	withReq int // of those, the ones that had them

	chains map[string]*chain
	cut    int // strings over MaxString that were dropped
	lost   int // unreadable field names beyond MaxUnreadable
}

type chain struct{ marked, last int }

func (f *fileData) name() string { return f.file.Name }

func refuse(f *fileData, code, format string, a ...any) error {
	name := ""
	if f != nil {
		name = f.name()
	}
	return &RefusedError{File: name, Code: code, Reason: fmt.Sprintf(format, a...)}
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

func head(b []byte, n int) []byte {
	if len(b) < n {
		return b
	}
	return b[:n]
}

// foreign names a file that is clearly not an export.
func foreign(data []byte) string {
	t := bytes.TrimLeft(data, " \t\r\n")
	switch {
	case bytes.HasPrefix(t, []byte("<")):
		return "HTML or XML"
	case bytes.HasPrefix(data, []byte("PK\x03\x04")), bytes.HasPrefix(data, []byte{0x1f, 0x8b}),
		bytes.HasPrefix(data, []byte("7z\xbc\xaf")), bytes.HasPrefix(data, []byte("Rar!")),
		bytes.HasPrefix(data, []byte("BZh")), bytes.HasPrefix(data, []byte("\xfd7zXZ")),
		len(data) > 262 && string(data[257:262]) == "ustar":
		return "an archive"
	}
	return ""
}

// decode checks one file and reads every JSON document in it. The documents
// are bounded: the file, the count of documents and of values, the depth and
// the length of a string all have limits, and a file over one is refused.
func decode(f File) (*fileData, error) {
	fd := &fileData{file: f, seen: map[node]bool{}, used: map[node]bool{}, chains: map[string]*chain{}}
	data := bytes.TrimPrefix(f.Data, []byte{0xEF, 0xBB, 0xBF})
	if what := foreign(data); what != "" {
		return nil, refuse(fd, CodeNotExport, "the file is %s, not an export", what)
	}
	switch {
	case len(f.Data) > MaxFileBytes:
		return nil, refuse(fd, CodeTooLarge, "the file is %d bytes; the limit is %d", len(f.Data), MaxFileBytes)
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}) || bytes.HasPrefix(data, []byte{0xFE, 0xFF}) || bytes.IndexByte(head(data, 4096), 0) >= 0:
		return nil, refuse(fd, CodeEncoding, "the file is UTF-16 or binary; export it as UTF-8")
	case !utf8.Valid(data):
		return nil, refuse(fd, CodeEncoding, "the file is not valid UTF-8")
	case len(bytes.TrimSpace(data)) == 0:
		return nil, refuse(fd, CodeMalformed, "the file is empty")
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	nodes := 0
	for {
		v, err := dec.ReadValue()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 1 + bytes.Count(data[:min(int(dec.InputOffset()), len(data))], []byte{'\n'})
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, refuse(fd, CodeMalformed, "the file is cut short (line %d)", line)
			}
			return nil, refuse(fd, CodeMalformed, "not JSON at line %d", line)
		}
		if len(fd.docs) >= MaxDocuments {
			return nil, refuse(fd, CodeTooLarge, "more than %d documents; the limit is %d", MaxDocuments, MaxDocuments)
		}
		res := parse.Parse(parse.JSON, v, parse.Limits{MaxBytes: len(v) + 1, MaxNodes: MaxJSONNodes - nodes + 1, MaxString: MaxString})
		if res.Refusal != nil {
			switch res.Refusal.Reason {
			case parse.RefuseBudget:
				return nil, refuse(fd, CodeTooLarge, "the JSON has more than %d values; the limit is %d", MaxJSONNodes, MaxJSONNodes)
			case parse.RefuseDepth:
				return nil, refuse(fd, CodeTooLarge, "the JSON is nested too deeply")
			}
			return nil, refuse(fd, CodeMalformed, "not JSON at line %d", res.Refusal.Line)
		}
		for _, n := range res.Tree.Notes {
			switch n.Reason {
			case parse.NoteDuplicateKey:
				return nil, refuse(fd, CodeMalformed, "a member appears twice on line %d", n.Line)
			case parse.NoteCut:
				fd.cut++
			}
		}
		nodes += res.Tree.Stats.Nodes
		fd.nodes = nodes
		fd.docs = append(fd.docs, res.Tree.Root)
	}
	if len(fd.docs) == 0 {
		return nil, refuse(fd, CodeMalformed, "the file has no JSON document")
	}
	return fd, nil
}

// get returns a member of a map, or nil when it is absent, null or n is not a
// map. Looking a member up marks it read.
func (f *fileData) get(n node, key string) node {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	f.seen[n] = true
	c := n.Get(key)
	if c == nil {
		return nil
	}
	f.used[c] = true
	if c.Kind == parse.Null {
		return nil
	}
	return c
}

// path follows members one after another.
func (f *fileData) path(n node, keys ...string) node {
	for _, k := range keys {
		if n = f.get(n, k); n == nil {
			return nil
		}
	}
	return n
}

// items returns the elements of a list, all marked read.
func (f *fileData) items(n node) []node {
	if n == nil || n.Kind != parse.List {
		return nil
	}
	for _, it := range n.Items {
		f.used[it] = true
	}
	return n.Items
}

// entries returns the members of a map, all marked read.
func (f *fileData) entries(n node) []parse.Entry {
	if n == nil || n.Kind != parse.Map {
		return nil
	}
	for _, e := range n.Entries {
		f.used[e.Value] = true
	}
	return n.Entries
}

// unknown lists the names of members that were present and never read, sorted
// and cut to the limits, with how many names did not fit.
func (f *fileData) unknown() (names []string, extra int) {
	set := map[string]bool{}
	for m := range f.seen {
		for _, e := range m.Entries {
			if !f.used[e.Value] {
				set[e.Key] = true
			}
		}
	}
	all := make([]string, 0, len(set))
	for k := range set {
		if len(k) > MaxUnknownLen {
			k = cutUTF8(k, MaxUnknownLen)
		}
		all = append(all, k)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) > MaxUnknown {
		extra = len(all) - MaxUnknown
		all = all[:MaxUnknown]
	}
	return all, extra
}

func cutUTF8(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// page records one page of a list and whether it says more pages follow. Pages
// are grouped by key: a chain is open when some page is marked and none ends it.
func (f *fileData) page(key string, marked bool) {
	c := f.chains[key]
	if c == nil {
		c = &chain{}
		f.chains[key] = c
	}
	if marked {
		c.marked++
	} else {
		c.last++
	}
}

func (f *fileData) open() bool {
	for _, c := range f.chains {
		if c.marked > 0 && c.last == 0 {
			return true
		}
	}
	return false
}

// cur reads the members of one row and remembers the ones that held the wrong
// kind of value. Such a member is not read, and its name goes on the row.
type cur struct {
	f   *fileData
	bad []string
}

func (f *fileData) cur() *cur { return &cur{f: f} }

func (c *cur) flag(key string) {
	if slices.Contains(c.bad, key) {
		return
	}
	if len(c.bad) >= MaxUnreadable {
		c.f.lost++
		return
	}
	c.bad = append(c.bad, key)
}

func (c *cur) where() Where { return Where{File: c.f.idx, Unreadable: c.bad} }

// str reads a string member: "" when it is absent, wrong or over the limit.
func (c *cur) str(n node, key string) string {
	v := c.f.get(n, key)
	if v == nil {
		return ""
	}
	if v.Kind != parse.String || v.Cut {
		c.flag(key)
		return ""
	}
	return v.Value
}

// strs reads a list of strings; an item of another kind is dropped and flagged.
func (c *cur) strs(n node, key string) []string {
	v := c.f.get(n, key)
	if v == nil {
		return nil
	}
	if v.Kind != parse.List {
		c.flag(key)
		return nil
	}
	var out []string
	for _, it := range c.f.items(v) {
		if it.Kind != parse.String || it.Cut {
			c.flag(key)
			continue
		}
		out = append(out, it.Value)
	}
	return out
}

// boolean reads a bool member; ok is false when it is absent or wrong.
func (c *cur) boolean(n node, key string) (val, ok bool) {
	v := c.f.get(n, key)
	if v == nil {
		return false, false
	}
	if v.Kind != parse.Bool {
		c.flag(key)
		return false, false
	}
	return v.Value == "true", true
}

// obj returns a map member; a member of another kind is flagged.
func (c *cur) obj(n node, key string) node {
	v := c.f.get(n, key)
	if v == nil {
		return nil
	}
	if v.Kind != parse.Map {
		c.flag(key)
		return nil
	}
	return v
}

// list returns the elements of a list member; a member of another kind is flagged.
func (c *cur) list(n node, key string) []node {
	v := c.f.get(n, key)
	if v == nil {
		return nil
	}
	if v.Kind != parse.List {
		c.flag(key)
		return nil
	}
	return c.f.items(v)
}

// strMap reads a map of strings in file order; a value of another kind is flagged.
func (c *cur) strMap(n node, key string) []pair {
	v := c.f.get(n, key)
	if v == nil {
		return nil
	}
	if v.Kind != parse.Map {
		c.flag(key)
		return nil
	}
	var out []pair
	for _, e := range c.f.entries(v) {
		switch {
		case e.Value.Kind == parse.String && !e.Value.Cut:
			out = append(out, pair{e.Key, e.Value.Value})
		case e.Value.Kind == parse.Null:
		default:
			c.flag(key)
		}
	}
	return out
}

type pair struct{ k, v string }

// kindOf says what a node is, for messages that name no file content.
func kindOf(n node) string {
	if n == nil {
		return "nothing"
	}
	return n.Kind.String()
}

// errorShape reports whether a document is a vendor's error answer.
func (f *fileData) errorShape(n node) bool {
	if n == nil || n.Kind != parse.Map {
		return false
	}
	for _, e := range n.Entries {
		switch strings.ToLower(e.Key) {
		case "error", "__type":
			if e.Value.Kind == parse.Map || e.Value.Kind == parse.String {
				return true
			}
		}
	}
	if k, s := n.Get("kind"), n.Get("status"); k != nil && s != nil && k.Value == "Status" && s.Value == "Failure" {
		return true
	}
	return false
}

// envelope reads {"of": ..., "response": ...}.
func (f *fileData) envelope(doc node) (string, node, error) {
	if doc == nil || doc.Kind != parse.Map {
		return "", nil, refuse(f, CodeEnvelope, "a document is not an envelope: it is %s", kindOf(doc))
	}
	of, resp := f.get(doc, "of"), f.get(doc, "response")
	if of == nil || of.Kind != parse.String || of.Value == "" || of.Cut || resp == nil {
		return "", nil, refuse(f, CodeEnvelope, `a document has no "of" text or no "response"`)
	}
	return of.Value, resp, nil
}

// embedded reads JSON that a member holds as text (an IAM policy, a CloudTrail
// event). The text counts against the file's value budget; one that does not
// parse, or that would break the budget, gives nil.
func (f *fileData) embedded(text string) node {
	left := MaxJSONNodes - f.nodes
	if left <= 0 || len(text) == 0 {
		return nil
	}
	res := parse.Parse(parse.JSON, []byte(text), parse.Limits{MaxBytes: len(text) + 1, MaxNodes: left, MaxString: MaxString})
	if res.Refusal != nil {
		return nil
	}
	for _, n := range res.Tree.Notes {
		if n.Reason == parse.NoteDuplicateKey || n.Reason == parse.NoteCut {
			return nil
		}
	}
	f.nodes += res.Tree.Stats.Nodes
	return res.Tree.Root
}
