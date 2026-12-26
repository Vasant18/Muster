package parse

import (
	"strings"
	"unicode"
)

// ShellWords splits a line the way a shell would; with ops, shell operators end a
// command.
func ShellWords(s string, ops bool) [][]string {
	var out [][]string
	var cmd []string
	var w strings.Builder
	in, quote, escaped := false, rune(0), false
	end := func() {
		if in {
			cmd = append(cmd, w.String())
			w.Reset()
			in = false
		}
	}
	next := func() {
		end()
		if len(cmd) > 0 {
			out = append(out, cmd)
			cmd = nil
		}
	}
	for _, r := range s {
		switch {
		case escaped:
			w.WriteRune(r)
			in, escaped = true, false
		case r == '\\' && quote != '\'':
			escaped = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				w.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, in = r, true
		case ops && (r == ';' || r == '|' || r == '&' || r == '\n' || r == '(' || r == ')'):
			next()
		case unicode.IsSpace(r):
			end()
		default:
			w.WriteRune(r)
			in = true
		}
	}
	next()
	return out
}
