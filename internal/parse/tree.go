// Package parse turns the bytes of a configuration file into one bounded tree.
// Every reader (JSON, JSON5 and JSONC, YAML, TOML, .env, CSV, Markdown front
// matter) produces the same Tree type, so collectors never see a library type,
// and every reader enforces the same limits before or while it parses.
//
// The input is hostile. A reader never panics on bad input, never expands an
// alias without counting it, and never stops a census: a file it cannot read
// comes back as a nil Tree and a note that becomes an MS-900 or MS-902 finding.
package parse

import (
	"sort"
	"strconv"
	"strings"
)

// Kind is the kind of a node.
type Kind uint8

const (
	Null Kind = iota
	Bool
	Number
	String
	List
	Map
)

var kindNames = [...]string{"null", "bool", "number", "string", "list", "map"}

func (k Kind) String() string {
	if int(k) < len(kindNames) {
		return kindNames[k]
	}
	return "kind(" + strconv.Itoa(int(k)) + ")"
}

// Format names the syntax a tree was read from.
type Format string

const (
	JSON        Format = "json"
	JSON5       Format = "json5"
	JSONC       Format = "jsonc"
	YAML        Format = "yaml"
	TOML        Format = "toml"
	Env         Format = "env"
	CSV         Format = "csv"
	FrontMatter Format = "front-matter"
)

// Node is one value. Line and Col are 1-based; 0 when the format does not give
// a position (TOML).
//
// Value holds the text of a scalar: a string's content, a number exactly as it
// was written, "true" or "false" for a bool, empty for null. Strings are
// hostile: collectors wrap them in model.Text before they reach a record.
type Node struct {
	Kind    Kind
	Line    int
	Col     int
	Value   string
	Entries []Entry // Map: in file order; a repeated key appears once per occurrence
	Items   []*Node // List
	Cut     bool    // String: cut at Limits.MaxString
}

// Entry is one key of a map and its value.
type Entry struct {
	Key   string
	Line  int
	Col   int
	Value *Node
}

// Tree is a parsed file.
type Tree struct {
	Format Format
	Root   *Node
	Notes  []Note
	Stats  Stats
}

// Stats counts what the reader built, for limits and for tests.
type Stats struct {
	Nodes   int // after alias expansion
	Depth   int // deepest nesting seen
	Aliases int // aliases expanded
}

// Note is something a reader saw that a collector or a reader of the report
// should know, but that did not stop the parse.
type Note struct {
	Reason  string // see the Reason constants
	Line    int
	Col     int
	Pointer string // JSON Pointer of the node, escaped per RFC 6901; hostile keys inside
}

// Reasons for tree notes.
const (
	NoteDuplicateKey  = "duplicate-key"  // a map key appears twice: Map.All gives every value
	NoteInvalidUTF8   = "invalid-utf8"   // bytes that were not UTF-8 were replaced with U+FFFD
	NoteBOM           = "bom"            // a byte order mark was removed
	NoteComments      = "comments"       // the file has comments (JSON5, JSONC)
	NoteCut           = "cut"            // a string was longer than MaxString and was cut
	NoteAlias         = "alias"          // YAML aliases were expanded
	NoteMergeKey      = "merge-key"      // a YAML merge key (<<) was applied
	NoteMoreDocuments = "more-documents" // a YAML stream had more than one document; only the first was read
	NoteComplexKey    = "complex-key"    // a YAML key was not a scalar; its key text is empty
	NoteRaggedRow     = "ragged-row"     // a CSV row has a different number of fields than the header
	NoteBadLine       = "bad-line"       // a .env line that is not KEY=VALUE
	NoteNoFrontMatter = "no-front-matter"
	NoteMoreNotes     = "more-notes" // the note cap was reached; later notes of this kind are dropped
)

// maxDuplicateNotes caps the duplicate-key notes of one file.
const maxDuplicateNotes = 100

// Reasons for refusals (model.Note.Reason on an MS-900 or MS-902 note).
const (
	RefuseTooLarge = "too-large" // over MaxBytes: not parsed (MS-902)
	RefuseDepth    = "depth"
	RefuseBudget   = "budget" // MaxNodes
	RefuseAliases  = "aliases"
	RefuseCycle    = "cycle" // a YAML alias inside its own anchor
	RefuseTime     = "time"
	RefuseSyntax   = "syntax"
	RefuseInternal = "internal" // a bug: a recovered panic
)

// Get returns the value of key in a map, or nil. When the key is repeated it
// returns the last value, which is what most JSON readers keep; use All and
// Ambiguous to see every one.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != Map {
		return nil
	}
	for i := len(n.Entries) - 1; i >= 0; i-- {
		if n.Entries[i].Key == key {
			return n.Entries[i].Value
		}
	}
	return nil
}

// All returns every value of key in a map, in file order.
func (n *Node) All(key string) []*Node {
	if n == nil || n.Kind != Map {
		return nil
	}
	var out []*Node
	for _, e := range n.Entries {
		if e.Key == key {
			out = append(out, e.Value)
		}
	}
	return out
}

// Ambiguous reports whether key appears more than once in the map.
func (n *Node) Ambiguous(key string) bool { return len(n.All(key)) > 1 }

// Has reports whether key is present.
func (n *Node) Has(key string) bool { return n.Get(key) != nil }

// Keys returns the distinct keys of a map in file order.
func (n *Node) Keys() []string {
	if n == nil || n.Kind != Map {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range n.Entries {
		if !seen[e.Key] {
			seen[e.Key] = true
			out = append(out, e.Key)
		}
	}
	return out
}

// Str returns the value of a string node, and whether it is one.
func (n *Node) Str() (string, bool) {
	if n == nil || n.Kind != String {
		return "", false
	}
	return n.Value, true
}

// Truth returns the value of a bool node, and whether it is one.
func (n *Node) Truth() (bool, bool) {
	if n == nil || n.Kind != Bool {
		return false, false
	}
	return n.Value == "true", true
}

// At follows a JSON Pointer (RFC 6901) from n. A list index is a decimal
// number. It returns nil when any step is missing.
func (n *Node) At(pointer string) *Node {
	if pointer == "" {
		return n
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil
	}
	cur := n
	for _, raw := range strings.Split(pointer[1:], "/") {
		tok := unescapePointer(raw)
		switch {
		case cur == nil:
			return nil
		case cur.Kind == Map:
			cur = cur.Get(tok)
		case cur.Kind == List:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(cur.Items) || strconv.Itoa(i) != tok {
				return nil
			}
			cur = cur.Items[i]
		default:
			return nil
		}
	}
	return cur
}

// Walk calls fn for n and every node below it, depth first in file order, with
// the JSON Pointer of each node. It stops descending when fn returns false.
func (n *Node) Walk(fn func(pointer string, node *Node) bool) {
	walk(n, "", fn)
}

func walk(n *Node, ptr string, fn func(string, *Node) bool) {
	if n == nil || !fn(ptr, n) {
		return
	}
	switch n.Kind {
	case Map:
		for _, e := range n.Entries {
			walk(e.Value, ptr+"/"+EscapePointer(e.Key), fn)
		}
	case List:
		for i, it := range n.Items {
			walk(it, ptr+"/"+strconv.Itoa(i), fn)
		}
	}
}

// EscapePointer escapes one JSON Pointer token (~ as ~0, / as ~1).
func EscapePointer(tok string) string {
	if !strings.ContainsAny(tok, "~/") {
		return tok
	}
	return strings.ReplaceAll(strings.ReplaceAll(tok, "~", "~0"), "/", "~1")
}

func unescapePointer(tok string) string {
	if !strings.Contains(tok, "~") {
		return tok
	}
	return strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
}

// Equal reports whether two nodes hold the same data, ignoring positions, the
// order of map keys and the Cut flag's position. Repeated keys must repeat the
// same way. It is the test of "equivalent input gives the same tree".
func Equal(a, b *Node) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.Kind != b.Kind {
		return false
	}
	switch a.Kind {
	case Null:
		return true
	case Bool, String:
		return a.Value == b.Value && a.Cut == b.Cut
	case Number:
		return sameNumber(a.Value, b.Value)
	case List:
		if len(a.Items) != len(b.Items) {
			return false
		}
		for i := range a.Items {
			if !Equal(a.Items[i], b.Items[i]) {
				return false
			}
		}
		return true
	case Map:
		if len(a.Entries) != len(b.Entries) {
			return false
		}
		ea, eb := sortedEntries(a.Entries), sortedEntries(b.Entries)
		for i := range ea {
			if ea[i].Key != eb[i].Key || !Equal(ea[i].Value, eb[i].Value) {
				return false
			}
		}
		return true
	}
	return false
}

// sortedEntries orders entries by key, keeping file order among repeats.
func sortedEntries(es []Entry) []Entry {
	out := append([]Entry(nil), es...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// sameNumber compares two number texts by value when both are plain decimals,
// and by text otherwise (hex, Infinity).
func sameNumber(a, b string) bool {
	if a == b {
		return true
	}
	fa, ea := strconv.ParseFloat(a, 64)
	fb, eb := strconv.ParseFloat(b, 64)
	return ea == nil && eb == nil && fa == fb
}
