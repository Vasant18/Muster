package parse

import "strings"

// Directive is one setting of a unit file.
type Directive struct {
	Section, Key, Value string
	Line                int
}

// UnitDirectives splits a unit file into its settings, joining continued lines.
func UnitDirectives(text string) []Directive {
	var out []Directive
	var joined strings.Builder
	section, start := "", 0
	flush := func() {
		l := joined.String()
		joined.Reset()
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = l[1 : len(l)-1]
			return
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out = append(out, Directive{section, strings.TrimSpace(k), strings.TrimSpace(v), start})
		}
	}
	for i, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && (l[0] == '#' || l[0] == ';') {
			continue
		}
		if joined.Len() == 0 {
			start = i + 1
		}
		if more, ok := strings.CutSuffix(l, `\`); ok {
			joined.WriteString(more + " ")
			continue
		}
		joined.WriteString(l)
		flush()
	}
	flush()
	return out
}
