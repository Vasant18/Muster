package safeout

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// Join is the parts one after another, for a value built from several pieces
// before it is escaped once. The result is still evidence.
func Join(sep string, parts ...model.Text) model.Text {
	raw := make([]string, len(parts))
	for i, p := range parts {
		raw[i] = p.Raw()
	}
	return model.T(strings.Join(raw, sep))
}

// Clip is t cut to at most max runes (each invalid byte counts as one), with
// the note " [truncated, N more characters]" after it, and N. A text that
// fits comes back as it is, with 0.
func Clip(t model.Text, max int) (model.Text, int) {
	s := t.Raw()
	i, n := 0, 0
	for i < len(s) && n < max {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
		n++
	}
	if i >= len(s) {
		return t, 0
	}
	cut := utf8.RuneCountInString(s[i:])
	return model.T(s[:i] + " [truncated, " + strconv.Itoa(cut) + " more characters]"), cut
}

// CEFHeader is one header field of a CEF line: the terminal rules (so no
// control, bidi or invisible rune and no line break is left), then "\" and
// "|" written with a backslash. A reader that undoes the CEF escapes gets the
// terminal form.
func CEFHeader(t model.Text) string { return cefEscape(Term(t), '|') }

// CEFValue is one extension value of a CEF line: the terminal rules, then "\"
// and "=" written with a backslash, so a value can never start another key.
func CEFValue(t model.Text) string { return cefEscape(Term(t), '=') }

func cefEscape(s string, special byte) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c == '\\' || c == special {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
