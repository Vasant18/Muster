// Package procs reads the process list an operator gives to `muster collect`.
// Muster never reads the process table itself: this package turns bytes into
// records and matches them to the agents of one bundle, nothing else. Every
// string in the list is hostile and leaves this package only inside a
// model.Text that no output prints; the reports name a line number and an
// agent, never a process.
package procs

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/safeout"
)

// Kind is the bundle file kind of a process list, and Path its path there.
const (
	Kind = "process-list/list"
	Path = "process-list"
)

// The limits of one list. A line past a limit is counted, never read.
const (
	MaxBytes     = 4 << 20
	MaxLines     = 20_000
	MaxLineBytes = 8 << 10
	MaxEntries   = 10_000
	MaxArgs      = 256
	MaxUserBytes = 64
	maxPID       = 1<<32 - 1
)

// Placeholders `muster collect` writes in place of a line it could not keep, so
// that line numbers stay those of the operator's list.
const (
	longLine    = "#long"
	unreadLine  = "#text"
	jsonKeyPID  = "pid"
	jsonKeyUser = "user"
	jsonKeyExe  = "exe"
	jsonKeyArgs = "args"
	jsonKeyCmd  = "cmdline"
)

// Windows PowerShell writes a byte order mark at the start of a UTF-8 file.
var bom = []byte("\xef\xbb\xbf")

// Entry is one process of the list.
type Entry struct {
	Line int
	PID  uint32
	User model.Text
	Exe  model.Text // the executable's path when the list gives it
	Args []model.Text
}

// Counts says what was left out of a list and why. Each number is a count of
// lines or records, and each non-zero one becomes a note.
type Counts struct {
	CutBytes     int // bytes after the size or line limit
	CutLines     int // lines in those bytes
	LongLines    int // lines over the line length limit
	Unreadable   int // lines that are not a record, or hold text that cannot be shown
	OverEntries  int // records after the entry limit
	DuplicatePID int // records not used because their pid appears again
	ArgsCut      int // records with more arguments than are kept
	UnknownKeys  int // JSON records with a key this format does not define
}

// List is a parsed list.
type List struct {
	Entries []Entry
	Counts  Counts
}

// Cut returns the first lines of text that fit the byte and line limits, and
// how many bytes and lines it left out. It cuts at the end of a line.
func Cut(text []byte) (kept []byte, left, leftLines int) {
	end, lines := 0, 0
	for end < len(text) && lines < MaxLines {
		i := bytes.IndexByte(text[end:], '\n')
		next := len(text)
		if i >= 0 {
			next = end + i + 1
		}
		if next > MaxBytes {
			break
		}
		end, lines = next, lines+1
	}
	rest := text[end:]
	leftLines = bytes.Count(rest, []byte{'\n'})
	if len(rest) > 0 && rest[len(rest)-1] != '\n' {
		leftLines++
	}
	return text[:end], len(rest), leftLines
}

// Parse reads a list. It never fails: a line it cannot read is counted.
func Parse(text []byte) List {
	var l List
	text = bytes.TrimPrefix(text, bom)
	text, l.Counts.CutBytes, l.Counts.CutLines = Cut(text)
	seen := map[uint32]int{} // pid to index in l.Entries
	conflict := map[uint32]bool{}
	for no, rest := 1, text; len(rest) > 0; no++ {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(bytes.TrimLeft(line, " \t")) == 0 {
			continue
		}
		switch {
		case string(line) == longLine || len(line) > MaxLineBytes:
			l.Counts.LongLines++
			continue
		case string(line) == unreadLine || unsafeText(line):
			l.Counts.Unreadable++
			continue
		}
		var e Entry
		var ok bool
		var lc Counts // counted only when the line is a record
		if line[0] == '{' {
			e, ok = jsonRecord(line, &lc)
		} else {
			e, ok = textRecord(line, &lc)
		}
		if !ok {
			l.Counts.Unreadable++
			continue
		}
		l.Counts.ArgsCut += lc.ArgsCut
		l.Counts.UnknownKeys += lc.UnknownKeys
		e.Line = no
		if i, dup := seen[e.PID]; dup {
			l.Counts.DuplicatePID++
			if !sameEntry(l.Entries[i], e) {
				conflict[e.PID] = true
			}
			continue
		}
		if len(l.Entries) == MaxEntries {
			l.Counts.OverEntries++
			continue
		}
		seen[e.PID] = len(l.Entries)
		l.Entries = append(l.Entries, e)
	}
	if len(conflict) > 0 {
		// A pid named twice with different content cannot be trusted either way.
		n := len(l.Entries)
		l.Entries = slices.DeleteFunc(l.Entries, func(e Entry) bool { return conflict[e.PID] })
		l.Counts.DuplicatePID += n - len(l.Entries)
	}
	return l
}

func sameEntry(a, b Entry) bool {
	if a.PID != b.PID || !a.User.Equal(b.User) || !a.Exe.Equal(b.Exe) || len(a.Args) != len(b.Args) {
		return false
	}
	for i := range a.Args {
		if !a.Args[i].Equal(b.Args[i]) {
			return false
		}
	}
	return true
}

// unsafeText reports a line with bytes that are not UTF-8 or runes that a
// reader cannot see. A tab is the one control character a line may hold.
func unsafeText(b []byte) bool {
	return !utf8.Valid(b) || strings.IndexFunc(string(b), unsafeRune) >= 0
}

// U+FFFD is what a decoder writes for a byte it could not read.
func unsafeRune(r rune) bool { return r == utf8.RuneError || r != '\t' && safeout.Invisible(r) }

func textRecord(line []byte, c *Counts) (Entry, bool) {
	s := string(line)
	pid, rest, ok := cutField(s)
	if !ok {
		return Entry{}, false
	}
	user, rest, ok := cutField(rest)
	if !ok || len(user) > MaxUserBytes {
		return Entry{}, false
	}
	n, ok := pidOf(pid)
	if !ok {
		return Entry{}, false
	}
	args := strings.FieldsFunc(rest, func(r rune) bool { return r == ' ' || r == '\t' })
	if len(args) == 0 {
		return Entry{}, false
	}
	return Entry{PID: n, User: model.T(user), Args: texts(args, c)}, true
}

// cutField splits the first word off s; the rest starts at the next word.
func cutField(s string) (field, rest string, ok bool) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i <= 0 {
		return "", "", false
	}
	return s[:i], strings.TrimLeft(s[i:], " \t"), true
}

func pidOf(s string) (uint32, bool) {
	if s == "" || len(s) > 10 || s[0] == '0' || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return uint32(n), err == nil && n >= 1 && n <= maxPID
}

func texts(args []string, c *Counts) []model.Text {
	if len(args) > MaxArgs {
		args = args[:MaxArgs]
		c.ArgsCut++
	}
	return model.Texts(args...)
}

var jsonKnown = map[string]bool{jsonKeyPID: true, jsonKeyUser: true, jsonKeyExe: true, jsonKeyArgs: true, jsonKeyCmd: true}

func jsonRecord(line []byte, c *Counts) (Entry, bool) {
	res := parse.Parse(parse.JSON, line, parse.Limits{MaxBytes: MaxLineBytes, MaxDepth: 4, MaxNodes: 2*MaxArgs + 32, MaxString: MaxLineBytes})
	root := res.Tree
	if root == nil || root.Root == nil || root.Root.Kind != parse.Map {
		return Entry{}, false
	}
	for _, n := range root.Notes {
		if n.Reason != parse.NoteComments {
			return Entry{}, false // a repeated key or invalid text: which value counts is not known
		}
	}
	var e Entry
	var have struct{ pid, args, cmd bool }
	unknown := false
	for _, kv := range root.Root.Entries {
		v := kv.Value
		if v.Kind == parse.Null && kv.Key != jsonKeyPID && jsonKnown[kv.Key] {
			continue // PowerShell writes null for what it does not know
		}
		switch kv.Key {
		case jsonKeyPID:
			n, ok := uint32(0), v.Kind == parse.Number
			if ok {
				n, ok = pidOf(v.Value)
			}
			if !ok {
				return Entry{}, false
			}
			e.PID, have.pid = n, true
		case jsonKeyUser:
			if v.Kind != parse.String || v.Value == "" || len(v.Value) > MaxUserBytes || unsafeText([]byte(v.Value)) {
				return Entry{}, false
			}
			e.User = model.T(v.Value)
		case jsonKeyExe:
			if v.Kind != parse.String || v.Value == "" || unsafeText([]byte(v.Value)) {
				return Entry{}, false
			}
			e.Exe = model.T(v.Value)
		case jsonKeyArgs:
			if v.Kind != parse.List {
				return Entry{}, false
			}
			args := make([]string, 0, len(v.Items))
			for _, it := range v.Items {
				if it.Kind != parse.String || unsafeText([]byte(it.Value)) {
					return Entry{}, false
				}
				args = append(args, it.Value)
			}
			e.Args, have.args = texts(args, c), true
		case jsonKeyCmd:
			if v.Kind != parse.String || unsafeText([]byte(v.Value)) {
				return Entry{}, false
			}
			e.Args, have.cmd = texts(commandWords(v.Value), c), true
		default:
			unknown = true
		}
	}
	if !have.pid || (have.args && have.cmd) || (e.Exe.IsZero() && len(e.Args) == 0) {
		return Entry{}, false
	}
	if unknown {
		c.UnknownKeys++
	}
	return e, true
}

// commandWords splits a Windows command line: white space separates words and
// a double quote groups, with no escapes. The quotes are not kept.
func commandWords(s string) []string {
	var out []string
	var b strings.Builder
	in, started := false, false
	flush := func() {
		if started {
			out = append(out, b.String())
			b.Reset()
			started = false
		}
	}
	for _, r := range s {
		switch {
		case r == '"':
			in, started = !in, true
		case (r == ' ' || r == '\t') && !in:
			flush()
		default:
			b.WriteRune(r)
			started = true
		}
	}
	flush()
	return out
}

// Prepared is a list made ready for a bundle.
type Prepared struct {
	Text            []byte
	Left, LeftLines int    // bytes and lines not kept after the size or line limit
	Seen            Counts // lines replaced by a placeholder
}

// Prepare keeps the first lines of raw that fit the limits, ends each with a
// line feed, and writes a placeholder over a line that is too long or that
// holds text a reader cannot see, so that the line numbers stay the
// operator's. The result is what redaction then reads.
func Prepare(raw []byte) Prepared {
	kept, left, lines := Cut(bytes.TrimPrefix(raw, bom))
	p := Prepared{Left: left, LeftLines: lines}
	var out bytes.Buffer
	for rest := kept; len(rest) > 0; {
		var line []byte
		line, rest, _ = bytes.Cut(rest, []byte{'\n'})
		line = bytes.TrimSuffix(line, []byte{'\r'})
		switch {
		case len(line) > MaxLineBytes:
			p.Seen.LongLines++
			line = []byte(longLine)
		case unsafeText(line):
			p.Seen.Unreadable++
			line = []byte(unreadLine)
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	p.Text = out.Bytes()
	return p
}
