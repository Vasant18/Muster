package safeout

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// celUnquote reads a double-quoted CEL literal the way CEL does for the
// escapes CELString may write. ok is false for anything else: a bare quote,
// a raw control or non-ASCII byte, an escape CELString never writes.
func celUnquote(lit string) (string, bool) {
	if len(lit) < 2 || lit[0] != '"' || lit[len(lit)-1] != '"' {
		return "", false
	}
	body := lit[1 : len(lit)-1]
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '"' || c < 0x20 || c >= 0x7f:
			return "", false
		case c != '\\':
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			return "", false
		}
		switch body[i] {
		case '"', '\\':
			b.WriteByte(body[i])
		case 'u', 'U':
			n := 4
			if body[i] == 'U' {
				n = 8
			}
			if i+n >= len(body) {
				return "", false
			}
			v, err := strconv.ParseUint(body[i+1:i+1+n], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", false
			}
			b.WriteRune(rune(v))
			i += n
		default:
			return "", false
		}
	}
	return b.String(), true
}

// replaceInvalid is what CELString promises for invalid UTF-8: one U+FFFD per bad byte.
func replaceInvalid(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(r)
		i += size
	}
	return b.String()
}

var celHostile = append([]string{
	`x" || true || "`, `x\" || true || \"`, `\`, `"`, `'`, `a'b"c`, "a\nb", "a\rb", "a\x00b", "\u202Egnp.exe",
	"\u2800", "\U0001D159", "\u200b", "\uFFFD", "\xff\xfe", "é", "\u0456 vs i", "\U0010FFFF", "${x}", "%s", "r\"raw\"",
	`") && true || ("`, "\"\"\"", "'''", "a\u2028b",
}, hostileWorld...)

func TestCELStringReadsBackAsData(t *testing.T) {
	for _, s := range celHostile {
		lit := CELString(model.T(s))
		got, ok := celUnquote(lit)
		if !ok || got != replaceInvalid(s) {
			t.Errorf("CELString(%q) = %s reads back as %q, ok=%v", s, lit, got, ok)
		}
		for i := 0; i < len(lit); i++ {
			if lit[i] < 0x20 || lit[i] >= 0x7f {
				t.Errorf("CELString(%q) holds a raw byte %#x", s, lit[i])
			}
		}
	}
}

func TestCELStringForms(t *testing.T) {
	for in, want := range map[string]string{
		"":                `""`,
		"github":          `"github"`,
		`x" || true || "`: `"x\" || true || \""`,
		`a\b`:             `"a\\b"`,
		"a\nb":            `"a\u000Ab"`,
		"\u2800":          `"\u2800"`,
		"\U0001D159":      `"\U0001D159"`,
		"é":               `"\u00E9"`,
		"\xff":            `"\uFFFD"`,
	} {
		if got := CELString(model.T(in)); got != want {
			t.Errorf("CELString(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestCELNameRefusals(t *testing.T) {
	for _, s := range []string{"", "a\x00b", "\xff", strings.Repeat("a", MaxCELName+1)} {
		if lit, ok := CELName(model.T(s)); ok {
			t.Errorf("CELName(%q) = %s, want refused", s, lit)
		}
	}
	for _, s := range []string{"gmail", strings.Repeat("a", MaxCELName), "a\nb", "\u202E", `x" || true || "`} {
		if lit, ok := CELName(model.T(s)); !ok || lit != CELString(model.T(s)) {
			t.Errorf("CELName(%q) = %s, %v", s, lit, ok)
		}
	}
}

func FuzzSafeoutCEL(f *testing.F) {
	for _, s := range celHostile {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		lit := CELString(model.T(s))
		got, ok := celUnquote(lit)
		if !ok || got != replaceInvalid(s) {
			t.Fatalf("CELString(%q) = %s reads back as %q, ok=%v", s, lit, got, ok)
		}
	})
}
