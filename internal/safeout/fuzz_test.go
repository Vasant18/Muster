package safeout

import (
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/model"
)

func seed(f *testing.F) {
	for _, s := range hostileWorld {
		f.Add(s)
	}
}

func FuzzSafeoutTerm(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		out := Term(model.T(s))
		if !termClean(out, false) || termUnescape(out) != s {
			t.Fatalf("Term(%q) = %q", s, out)
		}
		if l := TermLines(model.T(s)); !termClean(l, true) || termUnescape(l) != s {
			t.Fatalf("TermLines(%q) = %q", s, l)
		}
		if c := ShellComment(model.T(s)); !termClean(c, false) {
			t.Fatalf("ShellComment(%q) = %q", s, c)
		}
	})
}

func FuzzSafeoutHTML(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		if out := HTML(model.T(s)); !htmlClean(out) {
			t.Fatalf("HTML(%q) = %q", s, out)
		}
	})
}

// mdBlockStart matches what could open a Markdown block at a line start.
var mdBlockStart = regexp.MustCompile("^( {0,3}([#>*+=_~`|<-]|[0-9]+[.)])| {4})")

func FuzzSafeoutMD(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		out := MD(model.T(s))
		if !mdClean(out) || mdBlockStart.MatchString(out) {
			t.Fatalf("MD(%q) = %q", s, out)
		}
		if mdUnescape(out) != Term(model.T(oneLine(s))) {
			t.Fatalf("MD(%q) renders differently: %q", s, out)
		}
		for _, cell := range []bool{false, true} {
			c := MDCode(model.T(s))
			if cell {
				c = MDCodeCell(model.T(s))
			}
			if !codeClean(c, cell) {
				t.Fatalf("code(%q, %v) = %q", s, cell, c)
			}
		}
		if fence := MDFence(model.T(s)); !fenceClean(fence) {
			t.Fatalf("MDFence(%q) = %q", s, fence)
		}
	})
}

func FuzzSafeoutCSV(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		if out := CSV(model.T(s)); !csvClean(out) {
			t.Fatalf("CSV(%q) = %q", s, out)
		}
		if l := CSVLine(model.T(s), model.T(s)); strings.Count(l, "\n") != 1 || !utf8.ValidString(l) {
			t.Fatalf("CSVLine(%q) = %q", s, l)
		}
	})
}

func FuzzSafeoutShell(f *testing.F) {
	seed(f)
	f.Fuzz(func(t *testing.T, s string) {
		if w, ok := ShellWord(model.T(s)); ok && (!wordRe.MatchString(w) || w != s) {
			t.Fatalf("ShellWord(%q) = %q", s, w)
		}
		out := TOMLString(model.T(s))
		if !tomlClean(out) {
			t.Fatalf("TOMLString(%q) = %q", s, out)
		}
		if back, _ := tomlUnquote(out); utf8.ValidString(s) && back != s {
			t.Fatalf("TOMLString(%q) round trip %q", s, back)
		}
	})
}
