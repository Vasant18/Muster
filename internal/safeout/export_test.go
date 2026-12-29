package safeout

import (
	"encoding/csv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

// cefUnescape undoes the CEF escapes: a backslash makes the next byte literal.
func cefUnescape(t *testing.T, s string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			if i == len(s) {
				t.Fatalf("%q ends in a lone backslash", s)
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// cefClean: after the escapes are undone the value is terminal-clean, and
// before that no separator is bare and no line break is left.
func cefClean(t *testing.T, s string, special byte) bool {
	t.Helper()
	if strings.ContainsAny(s, "\r\n") || !termClean(cefUnescape(t, s), false) {
		return false
	}
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case special:
			return false
		}
	}
	return true
}

func TestCEFEscapes(t *testing.T) {
	for _, s := range append(hostileWorld, "a|b=c", `a\|b`, `\`, "|", "=", "k=v k2=v2", "x|y|z|w|v|u|t|") {
		h, v := CEFHeader(model.T(s)), CEFValue(model.T(s))
		if !cefClean(t, h, '|') {
			t.Errorf("CEFHeader(%q) = %q", s, h)
		}
		if !cefClean(t, v, '=') {
			t.Errorf("CEFValue(%q) = %q", s, v)
		}
		if got := termUnescape(cefUnescape(t, h)); got != s {
			t.Errorf("CEFHeader(%q) is lossy: back %q", s, got)
		}
		if got := termUnescape(cefUnescape(t, v)); got != s {
			t.Errorf("CEFValue(%q) is lossy: back %q", s, got)
		}
	}
	if got := CEFHeader(model.T("a|b\\c\nd")); got != `a\|b\\\\c\\x0ad` {
		t.Errorf("header form %q", got)
	}
	if got := CEFValue(model.T("a=b|c\r")); got != `a\=b|c\\x0d` {
		t.Errorf("value form %q", got)
	}
}

func FuzzSafeoutCEF(f *testing.F) {
	seed(f)
	f.Add("a|b=c\\")
	f.Fuzz(func(t *testing.T, s string) {
		h, v := CEFHeader(model.T(s)), CEFValue(model.T(s))
		if !cefClean(t, h, '|') || !cefClean(t, v, '=') {
			t.Fatalf("CEF(%q) = %q, %q", s, h, v)
		}
		if termUnescape(cefUnescape(t, h)) != s || termUnescape(cefUnescape(t, v)) != s {
			t.Fatalf("CEF(%q) is lossy: %q, %q", s, h, v)
		}
	})
}

func TestClip(t *testing.T) {
	got, cut := Clip(model.T("héllo wörld"), 5)
	if got.Raw() != "héllo [truncated, 6 more characters]" || cut != 6 {
		t.Errorf("%q %d", got.Raw(), cut)
	}
	if got, cut := Clip(model.T("héllo"), 5); got.Raw() != "héllo" || cut != 0 {
		t.Errorf("fits: %q %d", got.Raw(), cut)
	}
	if got, cut := Clip(model.T("abc"), 0); got.Raw() != " [truncated, 3 more characters]" || cut != 3 {
		t.Errorf("zero: %q %d", got.Raw(), cut)
	}
	if got, cut := Clip(model.T("abc"), -3); cut != 3 || got.Raw() == "abc" {
		t.Errorf("negative: %q %d", got.Raw(), cut)
	}
	// a cut never splits a rune; an invalid byte counts as one character
	got, cut = Clip(model.T("a\xff\xfeb"), 2)
	if got.Raw() != "a\xff [truncated, 2 more characters]" || cut != 2 {
		t.Errorf("invalid: %q %d", got.Raw(), cut)
	}
	if Join("; ", model.T("a"), model.T("b")).Raw() != "a; b" || Join(",").Raw() != "" {
		t.Error("Join")
	}
}

func FuzzSafeoutClip(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		for _, max := range []int{0, 1, 3, 40} {
			got, cut := Clip(model.T(s), max)
			if cut == 0 && got.Raw() != s || cut > 0 && utf8.RuneCountInString(s) < cut {
				t.Fatalf("Clip(%q, %d) = %q, %d", s, max, got.Raw(), cut)
			}
			if utf8.ValidString(s) && !utf8.ValidString(got.Raw()) {
				t.Fatalf("Clip(%q, %d) split a rune: %q", s, max, got.Raw())
			}
		}
	})
}

func TestCSVGuardLooksPastQuotesAndSpaces(t *testing.T) {
	for _, s := range []string{`"=1+1`, ` "=1+1`, `'=1+1`, `" '+cmd`, `  @SUM(1)`, "\"\t=1", ` '"-1`} {
		if out := CSV(model.T(s)); !strings.HasPrefix(out, "'") {
			t.Errorf("CSV(%q) = %q is not neutralised", s, out)
		}
	}
	for _, s := range []string{"hello", `"quoted" text`, "it's", "a=b", "", " "} {
		if out := CSV(model.T(s)); strings.HasPrefix(out, "'") && !strings.HasPrefix(s, "'") {
			t.Errorf("CSV(%q) = %q was changed", s, out)
		}
	}
	line := CSVLine(model.T(` "=HYPERLINK("x")`))
	rec, err := csv.NewReader(strings.NewReader(line)).Read()
	if err != nil || len(rec) != 1 || !strings.HasPrefix(rec[0], "'") {
		t.Errorf("%q %q %v", line, rec, err)
	}
}
