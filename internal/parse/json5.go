package parse

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// readJSON5 reads JSON5, which also covers JSONC (JSON with comments and
// trailing commas, as VS Code and Zed write it). It accepts comments, trailing
// commas, identifier keys, single-quoted strings, hexadecimal numbers, leading
// and trailing decimal points, signs, Infinity, NaN and line continuations.
// Accepting more than a stricter tool would is deliberate: a file Muster can
// read is a file it can report.
func readJSON5(data []byte, b *budget) (*Node, []Note) {
	l := &lexer{src: data, b: b, line: 1}
	l.space()
	if l.failed() {
		return nil, nil
	}
	if l.pos >= len(l.src) {
		return nil, nil
	}
	n := l.value()
	if n == nil || l.failed() {
		return nil, nil
	}
	l.space()
	if !l.failed() && l.pos < len(l.src) {
		l.fail("more than one value in the file")
		return nil, nil
	}
	if l.failed() {
		return nil, nil
	}
	var notes []Note
	if l.comments {
		notes = append(notes, Note{Reason: NoteComments, Line: l.commentLine, Col: l.commentCol})
	}
	return n, notes
}

type lexer struct {
	src         []byte
	pos         int
	line        int
	lineStart   int
	b           *budget
	comments    bool
	commentLine int
	commentCol  int
}

func (l *lexer) failed() bool { return l.b.fail != nil }

func (l *lexer) col() int { return l.pos - l.lineStart + 1 }

func (l *lexer) fail(msg string) {
	l.b.stop(RefuseSyntax, l.line, msg)
}

// advance moves over one rune, keeping the line count.
func (l *lexer) advance() rune {
	r, size := utf8.DecodeRune(l.src[l.pos:])
	l.pos += size
	switch r {
	case '\n', 0x2028, 0x2029:
		l.newline()
	case '\r':
		if l.pos < len(l.src) && l.src[l.pos] == '\n' {
			l.pos++
		}
		l.newline()
	}
	return r
}

func (l *lexer) newline() {
	l.line++
	l.lineStart = l.pos
}

func (l *lexer) peek() rune {
	if l.pos >= len(l.src) {
		return -1
	}
	r, _ := utf8.DecodeRune(l.src[l.pos:])
	return r
}

func (l *lexer) peekAt(off int) byte {
	if l.pos+off >= len(l.src) {
		return 0
	}
	return l.src[l.pos+off]
}

// space skips white space and comments.
func (l *lexer) space() {
	for l.pos < len(l.src) {
		if !l.b.tick(l.line) {
			return
		}
		r := l.peek()
		switch {
		case r == '/' && l.peekAt(1) == '/':
			l.noteComment()
			for l.pos < len(l.src) {
				if c := l.peek(); c == '\n' || c == '\r' || c == 0x2028 || c == 0x2029 {
					break
				}
				l.advance()
			}
		case r == '/' && l.peekAt(1) == '*':
			l.noteComment()
			l.pos += 2
			closed := false
			for l.pos < len(l.src) {
				if l.src[l.pos] == '*' && l.peekAt(1) == '/' {
					l.pos += 2
					closed = true
					break
				}
				l.advance()
			}
			if !closed {
				l.fail("a comment is not closed")
				return
			}
		case r == '\t' || r == '\n' || r == '\v' || r == '\f' || r == '\r' || r == ' ' ||
			r == 0xA0 || r == 0xFEFF || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Zs, r):
			l.advance()
		default:
			return
		}
	}
}

func (l *lexer) noteComment() {
	if !l.comments {
		l.comments = true
		l.commentLine, l.commentCol = l.line, l.col()
	}
}

func (l *lexer) value() *Node {
	l.space()
	if l.failed() {
		return nil
	}
	line, col := l.line, l.col()
	switch r := l.peek(); {
	case r == '{':
		return l.object(line, col)
	case r == '[':
		return l.array(line, col)
	case r == '"' || r == '\'':
		s, ok := l.str()
		if !ok {
			return nil
		}
		return l.b.scalar(String, s, line, col)
	case r == '-' || r == '+' || r == '.' || (r >= '0' && r <= '9'):
		num, ok := l.number()
		if !ok {
			return nil
		}
		return l.b.scalar(Number, num, line, col)
	case r == -1:
		l.fail("the file ends where a value was expected")
		return nil
	default:
		word := l.ident()
		switch word {
		case "true", "false":
			return l.b.scalar(Bool, word, line, col)
		case "null":
			return l.b.scalar(Null, "", line, col)
		case "Infinity", "NaN":
			return l.b.scalar(Number, word, line, col)
		}
		l.fail("unexpected text where a value was expected")
		return nil
	}
}

func (l *lexer) object(line, col int) *Node {
	if !l.b.enter(line) || !l.b.node(line) {
		return nil
	}
	defer l.b.leave()
	l.advance() // {
	m := &Node{Kind: Map, Line: line, Col: col}
	for {
		l.space()
		if l.failed() {
			return nil
		}
		if l.peek() == '}' {
			l.advance()
			return m
		}
		kl, kc := l.line, l.col()
		var key string
		switch r := l.peek(); {
		case r == '"' || r == '\'':
			s, ok := l.str()
			if !ok {
				return nil
			}
			key = s
		default:
			key = l.ident()
			if key == "" {
				l.fail("an object key is missing")
				return nil
			}
		}
		key, _ = l.b.str(key, kl, kc)
		l.space()
		if l.failed() {
			return nil
		}
		if l.peek() != ':' {
			l.fail("a colon is missing after an object key")
			return nil
		}
		l.advance()
		v := l.value()
		if v == nil {
			return nil
		}
		m.Entries = append(m.Entries, Entry{Key: key, Line: kl, Col: kc, Value: v})
		l.space()
		if l.failed() {
			return nil
		}
		switch l.peek() {
		case ',':
			l.advance()
		case '}':
		default:
			l.fail("a comma or a closing brace is missing")
			return nil
		}
	}
}

func (l *lexer) array(line, col int) *Node {
	if !l.b.enter(line) || !l.b.node(line) {
		return nil
	}
	defer l.b.leave()
	l.advance() // [
	a := &Node{Kind: List, Line: line, Col: col}
	for {
		l.space()
		if l.failed() {
			return nil
		}
		if l.peek() == ']' {
			l.advance()
			return a
		}
		v := l.value()
		if v == nil {
			return nil
		}
		a.Items = append(a.Items, v)
		l.space()
		if l.failed() {
			return nil
		}
		switch l.peek() {
		case ',':
			l.advance()
		case ']':
		default:
			l.fail("a comma or a closing bracket is missing")
			return nil
		}
	}
}

// str reads a double- or single-quoted string with JSON5 escapes. Its length
// is bounded by the file, and the budget cuts it afterwards.
func (l *lexer) str() (string, bool) {
	quote := l.advance()
	var sb strings.Builder
	for {
		if l.pos >= len(l.src) {
			l.fail("a string is not closed")
			return "", false
		}
		r := l.peek()
		switch {
		case r == quote:
			l.advance()
			return sb.String(), true
		case r == '\n' || r == '\r':
			l.fail("a line break inside a string")
			return "", false
		case r == '\\':
			l.advance()
			if !l.escape(&sb) {
				return "", false
			}
		default:
			l.advance()
			sb.WriteRune(r)
		}
	}
}

func (l *lexer) escape(sb *strings.Builder) bool {
	if l.pos >= len(l.src) {
		l.fail("a string ends in an escape")
		return false
	}
	r := l.peek()
	switch r {
	case '\n', '\r', 0x2028, 0x2029: // line continuation
		l.advance()
		return true
	case 'b':
		sb.WriteByte('\b')
	case 'f':
		sb.WriteByte('\f')
	case 'n':
		sb.WriteByte('\n')
	case 'r':
		sb.WriteByte('\r')
	case 't':
		sb.WriteByte('\t')
	case 'v':
		sb.WriteByte('\v')
	case '0':
		if c := l.peekAt(1); c >= '0' && c <= '9' {
			l.fail("an octal escape in a string")
			return false
		}
		sb.WriteByte(0)
	case 'x':
		l.advance()
		v, ok := l.hex(2)
		if !ok {
			return false
		}
		sb.WriteRune(rune(v))
		return true
	case 'u':
		l.advance()
		v, ok := l.hex(4)
		if !ok {
			return false
		}
		if v >= 0xD800 && v <= 0xDBFF && l.peekAt(0) == '\\' && l.peekAt(1) == 'u' {
			if lo, ok := l.hexAt(l.pos+2, 4); ok && lo >= 0xDC00 && lo <= 0xDFFF {
				l.pos += 6
				sb.WriteRune(rune((v-0xD800)<<10 + (lo - 0xDC00) + 0x10000))
				return true
			}
		}
		sb.WriteRune(rune(v)) // a lone surrogate becomes U+FFFD
		return true
	default:
		if r >= '1' && r <= '9' {
			l.fail("a digit escape in a string")
			return false
		}
		sb.WriteRune(r) // \' \" \\ \/ and any other character stand for themselves
	}
	l.advance()
	return true
}

func (l *lexer) hex(n int) (int, bool) {
	v, ok := l.hexAt(l.pos, n)
	if !ok {
		l.fail("a bad hexadecimal escape")
		return 0, false
	}
	l.pos += n
	return v, true
}

// hexAt reads n hexadecimal digits at off without moving or failing.
func (l *lexer) hexAt(off, n int) (int, bool) {
	if off+n > len(l.src) {
		return 0, false
	}
	for _, c := range l.src[off : off+n] {
		if !isHex(c) {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(string(l.src[off:off+n]), 16, 32)
	return int(v), err == nil
}

// number reads a JSON5 number and returns its text as written.
func (l *lexer) number() (string, bool) {
	start := l.pos
	if c := l.peek(); c == '+' || c == '-' {
		l.advance()
	}
	switch {
	case strings.HasPrefix(string(l.src[l.pos:min(l.pos+8, len(l.src))]), "Infinity"):
		l.pos += 8
		return string(l.src[start:l.pos]), true
	case strings.HasPrefix(string(l.src[l.pos:min(l.pos+3, len(l.src))]), "NaN"):
		l.pos += 3
		return string(l.src[start:l.pos]), true
	case l.peek() == '0' && (l.peekAt(1) == 'x' || l.peekAt(1) == 'X'):
		l.pos += 2
		digits := l.pos
		for isHex(l.peekAt(0)) {
			l.pos++
		}
		if l.pos == digits {
			l.fail("a hexadecimal number has no digits")
			return "", false
		}
		return string(l.src[start:l.pos]), true
	}
	intStart := l.pos
	intDigits := l.digits()
	if intDigits > 1 && l.src[intStart] == '0' {
		l.fail("a number has a leading zero")
		return "", false
	}
	frac := 0
	if l.peek() == '.' {
		l.pos++
		frac = l.digits()
	}
	if intDigits == 0 && frac == 0 {
		l.fail("a number has no digits")
		return "", false
	}
	if c := l.peek(); c == 'e' || c == 'E' {
		l.pos++
		if c := l.peek(); c == '+' || c == '-' {
			l.pos++
		}
		if l.digits() == 0 {
			l.fail("an exponent has no digits")
			return "", false
		}
	}
	if isIdentPart(l.peek()) {
		l.fail("a number runs into a word")
		return "", false
	}
	return string(l.src[start:l.pos]), true
}

func (l *lexer) digits() int {
	n := 0
	for c := l.peekAt(0); c >= '0' && c <= '9'; c = l.peekAt(0) {
		l.pos++
		n++
	}
	return n
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// ident reads an ECMAScript identifier name (letters, digits, $, _, joiners,
// combining marks), with \uXXXX escapes. It returns "" when there is none.
func (l *lexer) ident() string {
	var sb strings.Builder
	first := true
	for l.pos < len(l.src) {
		r := l.peek()
		if r == '\\' && l.peekAt(1) == 'u' {
			v, ok := l.hexAt(l.pos+2, 4)
			if !ok || !(isIdentStart(rune(v)) || !first && isIdentPart(rune(v))) {
				break
			}
			l.pos += 6
			sb.WriteRune(rune(v))
			first = false
			continue
		}
		if !(isIdentStart(r) || !first && isIdentPart(r)) {
			break
		}
		l.advance()
		sb.WriteRune(r)
		first = false
	}
	return sb.String()
}

func isIdentStart(r rune) bool {
	return r == '$' || r == '_' || unicode.IsLetter(r) || unicode.Is(unicode.Nl, r)
}

func isIdentPart(r rune) bool {
	return isIdentStart(r) || unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) ||
		unicode.Is(unicode.Pc, r) || r == 0x200C || r == 0x200D
}
