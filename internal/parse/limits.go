package parse

import (
	"bytes"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

// Limits bound what a reader will do with one file. A zero field takes the
// default; Clock nil means the time limit is not checked (tests that need it
// pass a clock).
type Limits struct {
	MaxBytes   int           // file size; over it the file is not parsed (MS-902 too-large)
	MaxDepth   int           // nesting of maps and lists
	MaxNodes   int           // nodes built, counting every node an alias expands to
	MaxAliases int           // YAML aliases expanded
	MaxString  int           // bytes of one string; longer ones are cut and noted
	MaxTime    time.Duration // checked between tokens
	Clock      clock.Clock
}

// Default limits (decisions.md, "One bounded tree").
const (
	DefaultConfigBytes      = 2 << 20
	DefaultWorkflowBytes    = 8 << 20
	DefaultInstructionBytes = 64 << 10
	DefaultDepth            = 64
	DefaultNodes            = 200_000
	DefaultAliases          = 1_000
	DefaultString           = 1 << 20
	DefaultTime             = 2 * time.Second
)

// ConfigLimits are the limits for agent configuration files.
func ConfigLimits(c clock.Clock) Limits {
	return Limits{MaxBytes: DefaultConfigBytes, Clock: c}.withDefaults()
}

// WorkflowLimits are the limits for CI workflow files.
func WorkflowLimits(c clock.Clock) Limits {
	return Limits{MaxBytes: DefaultWorkflowBytes, Clock: c}.withDefaults()
}

// InstructionLimits are the limits for instruction files and skill front
// matter: only the first 64 KiB is read for scanning.
func InstructionLimits(c clock.Clock) Limits {
	return Limits{MaxBytes: DefaultInstructionBytes, Clock: c}.withDefaults()
}

func (l Limits) withDefaults() Limits {
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultConfigBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultDepth
	}
	if l.MaxNodes <= 0 {
		l.MaxNodes = DefaultNodes
	}
	if l.MaxAliases <= 0 {
		l.MaxAliases = DefaultAliases
	}
	if l.MaxString <= 0 {
		l.MaxString = DefaultString
	}
	if l.MaxTime <= 0 {
		l.MaxTime = DefaultTime
	}
	return l
}

// Result is what a reader returns: a tree, or a refusal. Refusal is an
// MS-900 note (or MS-902 for a file too large to read); the caller fills in
// the source and path. Notes inside the tree did not stop the parse.
type Result struct {
	Tree    *Tree
	Refusal *model.Note
}

// Parse reads data in format f within lim. It never panics: a bug in a reader
// comes back as a refusal with reason "internal".
func Parse(f Format, data []byte, lim Limits) (res Result) {
	lim = lim.withDefaults()
	defer func() {
		if r := recover(); r != nil {
			res = Result{Refusal: refusal("MS-900", RefuseInternal, 0, "the reader failed on this file")}
		}
	}()
	if len(data) > lim.MaxBytes {
		return Result{Refusal: refusal("MS-902", RefuseTooLarge, 0,
			"the file is "+strconv.Itoa(len(data))+" bytes; the limit is "+strconv.Itoa(lim.MaxBytes))}
	}
	clean, notes := prepare(data)
	b := newBudget(lim)
	var root *Node
	var more []Note
	switch f {
	case JSON:
		root, more = readJSON(clean, b)
	case JSON5, JSONC:
		root, more = readJSON5(clean, b)
	case YAML:
		root, more = readYAML(clean, b)
	case TOML:
		root, more = readTOML(clean, b)
	case Env:
		root, more = readEnv(clean, b)
	case CSV:
		root, more = readCSV(clean, b)
	case FrontMatter:
		root, more = readFrontMatter(clean, b)
	default:
		return Result{Refusal: refusal("MS-900", RefuseSyntax, 0, "unknown format "+strconv.Quote(string(f)))}
	}
	if b.fail != nil {
		return Result{Refusal: b.fail}
	}
	if root == nil {
		return Result{Refusal: refusal("MS-900", RefuseSyntax, 0, "the file is empty or has no value")}
	}
	notes = append(notes, more...)
	notes = append(notes, b.notes...)
	notes = append(notes, duplicateNotes(root)...)
	return Result{Tree: &Tree{Format: f, Root: root, Notes: notes, Stats: b.stats()}}
}

func refusal(rule, reason string, line int, msg string) *model.Note {
	return &model.Note{Rule: rule, Reason: reason, Line: line, Message: model.T(msg)}
}

var bom = []byte{0xEF, 0xBB, 0xBF}

// prepare removes a byte order mark and replaces bytes that are not UTF-8 with
// U+FFFD, noting both. Every reader then sees valid UTF-8; line numbers do not
// move because newlines are untouched.
func prepare(data []byte) ([]byte, []Note) {
	var notes []Note
	if bytes.HasPrefix(data, bom) {
		data = data[len(bom):]
		notes = append(notes, Note{Reason: NoteBOM, Line: 1, Col: 1})
	}
	if utf8.Valid(data) {
		return data, notes
	}
	first := -1
	var out bytes.Buffer
	out.Grow(len(data) + 16)
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size <= 1 {
			if first < 0 {
				first = i
			}
			out.WriteRune(utf8.RuneError)
			i++
			continue
		}
		out.Write(data[i : i+size])
		i += size
	}
	line, col := position(data, first)
	notes = append(notes, Note{Reason: NoteInvalidUTF8, Line: line, Col: col})
	return out.Bytes(), notes
}

// position gives the 1-based line and column of a byte offset.
func position(data []byte, off int) (int, int) {
	if off < 0 {
		return 0, 0
	}
	if off > len(data) {
		off = len(data)
	}
	line := 1 + bytes.Count(data[:off], []byte{'\n'})
	col := off + 1
	if i := bytes.LastIndexByte(data[:off], '\n'); i >= 0 {
		col = off - i
	}
	return line, col
}

// lineCursor gives line and column for offsets that mostly grow, counting
// only the bytes since the last call. A step back starts again from the top.
type lineCursor struct {
	off, line, start int // line is 0 until first used
}

func (c *lineCursor) at(data []byte, off int) (int, int) {
	if off < 0 {
		return 0, 0
	}
	if off > len(data) {
		off = len(data)
	}
	if c.line == 0 || off < c.off {
		*c = lineCursor{line: 1}
	}
	for i := c.off; i < off; i++ {
		if data[i] == '\n' {
			c.line++
			c.start = i + 1
		}
	}
	c.off = off
	return c.line, off - c.start + 1
}

// budget counts nodes, depth, aliases and time for one file. The first limit
// hit stops the reader; fail holds the refusal.
type budget struct {
	lim     Limits
	start   time.Time
	nodes   int
	depth   int
	maxSeen int
	aliases int
	ticks   int
	notes   []Note
	cut     bool
	fail    *model.Note
}

func newBudget(lim Limits) *budget {
	b := &budget{lim: lim}
	if lim.Clock != nil {
		b.start = lim.Clock.Now()
	}
	return b
}

func (b *budget) stats() Stats { return Stats{Nodes: b.nodes, Depth: b.maxSeen, Aliases: b.aliases} }

func (b *budget) stop(reason string, line int, msg string) bool {
	if b.fail == nil {
		b.fail = refusal("MS-900", reason, line, msg)
	}
	return false
}

// node counts one node and checks the node and time limits.
func (b *budget) node(line int) bool {
	if b.fail != nil {
		return false
	}
	b.nodes++
	if b.nodes > b.lim.MaxNodes {
		return b.stop(RefuseBudget, line, "more than "+strconv.Itoa(b.lim.MaxNodes)+" values")
	}
	return b.tick(line)
}

// tick checks the time limit every 64 calls.
func (b *budget) tick(line int) bool {
	if b.fail != nil {
		return false
	}
	b.ticks++
	if b.lim.Clock == nil || b.ticks%64 != 0 {
		return true
	}
	if b.lim.Clock.Now().Sub(b.start) > b.lim.MaxTime {
		return b.stop(RefuseTime, line, "reading took longer than "+b.lim.MaxTime.String())
	}
	return true
}

// enter goes one level deeper.
func (b *budget) enter(line int) bool {
	if b.fail != nil {
		return false
	}
	b.depth++
	if b.depth > b.maxSeen {
		b.maxSeen = b.depth
	}
	if b.depth > b.lim.MaxDepth {
		return b.stop(RefuseDepth, line, "nested deeper than "+strconv.Itoa(b.lim.MaxDepth))
	}
	return true
}

func (b *budget) leave() { b.depth-- }

// alias counts one expanded alias.
func (b *budget) alias(line int) bool {
	if b.fail != nil {
		return false
	}
	b.aliases++
	if b.aliases > b.lim.MaxAliases {
		return b.stop(RefuseAliases, line, "more than "+strconv.Itoa(b.lim.MaxAliases)+" aliases")
	}
	return true
}

// str cuts s to MaxString (at a rune boundary) and notes it once per file.
func (b *budget) str(s string, line, col int) (string, bool) {
	if len(s) <= b.lim.MaxString {
		return s, false
	}
	cut := b.lim.MaxString
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if !b.cut {
		b.cut = true
		b.notes = append(b.notes, Note{Reason: NoteCut, Line: line, Col: col})
	}
	return s[:cut], true
}

// structure refuses a file with more structure characters than MaxNodes,
// before a library that builds its whole tree first (yaml.v3, go-toml) can
// spend memory on it. Each structure character starts at most two nodes, so
// this bounds the library's tree (about 120 MiB at the default limit); it
// may refuse a file of many short values a little below the node limit.
func (b *budget) structure(count, line int) bool {
	if count > b.lim.MaxNodes {
		return b.stop(RefuseBudget, line, "more than "+strconv.Itoa(b.lim.MaxNodes)+" values")
	}
	return true
}

// scalar builds a counted scalar node. A number's text is cut like a string.
func (b *budget) scalar(k Kind, v string, line, col int) *Node {
	if !b.node(line) {
		return nil
	}
	n := &Node{Kind: k, Line: line, Col: col, Value: v}
	if k == String || k == Number {
		n.Value, n.Cut = b.str(v, line, col)
	}
	return n
}
