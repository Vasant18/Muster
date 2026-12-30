// Package safeout turns evidence text into output, one function per output
// format. It is the only package that renderers use to write a model.Text;
// each function is written for exactly one format and is not safe in another.
package safeout

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// invisible reports runes that a reader cannot see or that reorder text:
// controls, format characters (bidi, zero-width, tag characters), separators
// other than the ASCII space, unassigned and private-use code points, and
// default-ignorable runes such as variation selectors and Hangul fillers,
// which can hide data in plain sight.
func invisible(r rune) bool {
	// the last two are printable but draw nothing: braille blank, null notehead
	return !unicode.IsPrint(r) || r == 0x2800 || r == 0x1d159 ||
		unicode.Is(unicode.Variation_Selector, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)
}

// escapeVisible writes s with every invisible rune and every invalid UTF-8
// byte replaced by \xNN (bytes and ASCII) or \u{NNNN}, and "\" doubled, so the
// output is unambiguous. keepNewline leaves "\n" as is.
func escapeVisible(b *strings.Builder, s string, keepNewline bool) {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			hexByte(b, s[i])
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n' && keepNewline:
			b.WriteByte('\n')
		case invisible(r):
			if r < 0x80 {
				hexByte(b, byte(r))
			} else {
				b.WriteString(`\u{`)
				h := strconv.FormatInt(int64(r), 16)
				for range 4 - len(h) {
					b.WriteByte('0')
				}
				b.WriteString(h)
				b.WriteByte('}')
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
}

func hexByte(b *strings.Builder, c byte) {
	const digits = "0123456789abcdef"
	b.WriteString(`\x`)
	b.WriteByte(digits[c>>4])
	b.WriteByte(digits[c&15])
}

// Term is for a terminal, on one line: controls (escape sequences included),
// bidi, zero-width and other invisible characters become \xNN or \u{NNNN}.
func Term(t model.Text) string {
	var b strings.Builder
	escapeVisible(&b, t.Raw(), false)
	return b.String()
}

// TermLines is Term with "\n" kept, for multi-line terminal output. A "\r" is
// still escaped, so a line cannot overwrite the one before it.
func TermLines(t model.Text) string {
	var b strings.Builder
	escapeVisible(&b, t.Raw(), true)
	return b.String()
}

// ShellComment is for the text after "# " in a shell script: the terminal
// rules with line breaks turned into spaces, so the comment cannot end.
func ShellComment(t model.Text) string {
	return Term(model.T(oneLine(t.Raw())))
}

func oneLine(s string) string {
	return strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ").Replace(s)
}

// ShellWord returns t when it is a safe shell word: 1 to 256 of
// [A-Za-z0-9._@:/=-], not starting with "-" (it would read as a flag).
// Otherwise ok is false and the caller leaves the item out with a comment.
func ShellWord(t model.Text) (word string, ok bool) {
	s := t.Raw()
	if s == "" || len(s) > 256 || s[0] == '-' {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("._@:/=-", c) >= 0) {
			return "", false
		}
	}
	return s, true
}

// TOMLString is a TOML basic string, quotes included. Every rune that is not
// printable becomes \uNNNN or \UNNNNNNNN; invalid UTF-8 becomes \uFFFD.
func TOMLString(t model.Text) string {
	s := t.Raw()
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			b.WriteString(`\uFFFD`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case invisible(r):
			if r > 0xFFFF {
				b.WriteString(`\U`)
				b.WriteString(pad(strconv.FormatInt(int64(r), 16), 8))
			} else {
				b.WriteString(`\u`)
				b.WriteString(pad(strconv.FormatInt(int64(r), 16), 4))
			}
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
	return b.String()
}

func pad(h string, n int) string {
	return strings.Repeat("0", n-len(h)) + strings.ToUpper(h)
}

// JSON rewrites encoded JSON so that no invisible character is left raw. Those
// can only sit inside strings, where the \uNNNN form means the same.
func JSON(data []byte) []byte {
	out := make([]byte, 0, len(data))
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r >= 0x7f && invisible(r) {
			for _, u := range utf16.Encode([]rune{r}) {
				out = fmt.Appendf(out, `\u%04x`, u)
			}
		} else {
			out = append(out, data[i:i+size]...)
		}
		i += size
	}
	return out
}

// Invisible reports whether r is a rune that a reader cannot see or that
// reorders text, for code that must refuse such text on input.
func Invisible(r rune) bool { return invisible(r) }
