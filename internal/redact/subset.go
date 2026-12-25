package redact

import (
	"fmt"
	"strconv"
)

// maxRepeat is the smallest RE_DUP_MAX POSIX allows.
const maxRepeat = 255

// CheckPortable reports whether a pattern stays inside the subset that Go
// (leftmost-longest), POSIX grep -E and .NET read the same way: literal
// ASCII, bracket lists of literals and ranges, groups, alternation, and the
// quantifiers * + ? {m} {m,} {m,n} with n at most 255. No escapes, no dot,
// no anchors except a ^ at the start of the pattern or of its first group
// when caret is true, no negated lists, no nested brackets (so no class or
// collating names).
func CheckPortable(p string, caret bool) error {
	depth := 0
	atom := false // the previous item can take a quantifier
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\\':
			return fmt.Errorf("escape at %d", i)
		case c == '.' || c == '$':
			return fmt.Errorf("%q outside a bracket at %d", c, i)
		case c == '^':
			if !caret || !(i == 0 || i == 1 && p[0] == '(') {
				return fmt.Errorf("anchor at %d", i)
			}
			atom = false
		case c == '(':
			if i+1 < len(p) && (p[i+1] == '?' || p[i+1] == ')' || p[i+1] == '|') {
				return fmt.Errorf("empty or special group at %d", i)
			}
			depth++
			atom = false
		case c == ')':
			if depth == 0 || p[i-1] == '|' {
				return fmt.Errorf("unbalanced or empty group at %d", i)
			}
			depth--
			atom = true
		case c == '|':
			if i == 0 || p[i-1] == '|' || i+1 == len(p) {
				return fmt.Errorf("empty alternative at %d", i)
			}
			atom = false
		case c == '*' || c == '+' || c == '?':
			if !atom {
				return fmt.Errorf("quantifier %q without an atom at %d", c, i)
			}
			atom = false
		case c == '{':
			if !atom {
				return fmt.Errorf("repeat without an atom at %d", i)
			}
			end, err := checkRepeat(p, i)
			if err != nil {
				return err
			}
			i = end
			atom = false
		case c == '}' || c == ']':
			return fmt.Errorf("stray %q at %d", c, i)
		case c == '[':
			end, err := checkBracket(p, i)
			if err != nil {
				return err
			}
			i = end
			atom = true
		case c == '\t' || c >= ' ' && c < 0x7f:
			atom = true
		default:
			return fmt.Errorf("byte %#x at %d", c, i)
		}
	}
	if depth != 0 {
		return fmt.Errorf("unclosed group")
	}
	return nil
}

func checkRepeat(p string, i int) (int, error) {
	j := i + 1
	for j < len(p) && p[j] != '}' {
		j++
	}
	if j == len(p) {
		return 0, fmt.Errorf("unclosed repeat at %d", i)
	}
	body := p[i+1 : j]
	lo, hi, comma := body, "", false
	for k := range len(body) {
		if body[k] == ',' {
			lo, hi, comma = body[:k], body[k+1:], true
			break
		}
	}
	m, err := strconv.Atoi(lo)
	if err != nil || m < 0 || m > maxRepeat || lo != strconv.Itoa(m) {
		return 0, fmt.Errorf("bad repeat {%s} at %d", body, i)
	}
	if comma && hi != "" {
		n, err := strconv.Atoi(hi)
		if err != nil || n < m || n > maxRepeat || hi != strconv.Itoa(n) {
			return 0, fmt.Errorf("bad repeat {%s} at %d", body, i)
		}
	}
	if j+1 < len(p) && (p[j+1] == '?' || p[j+1] == '+' || p[j+1] == '*' || p[j+1] == '{') {
		return 0, fmt.Errorf("stacked quantifier at %d", j+1)
	}
	return j, nil
}

func checkBracket(p string, i int) (int, error) {
	j := i + 1
	// GNU grep reads a list opening with ':' as a misspelt class name.
	if j < len(p) && (p[j] == '^' || p[j] == ':' || p[j] == ']') {
		return 0, fmt.Errorf("negated, ':'-first or ']'-first bracket at %d", i)
	}
	for ; j < len(p) && p[j] != ']'; j++ {
		c := p[j]
		switch {
		case c == '[' || c == '\\':
			return 0, fmt.Errorf("%q inside a bracket at %d", c, j)
		case c != '\t' && (c < ' ' || c >= 0x7f):
			return 0, fmt.Errorf("byte %#x inside a bracket at %d", c, j)
		case c == '-':
			last := j+1 < len(p) && p[j+1] == ']'
			if last {
				continue
			}
			lo, hi := p[j-1], p[j+1]
			if j == i+1 || !sameRun(lo, hi) {
				return 0, fmt.Errorf("range %c-%c at %d", lo, hi, j)
			}
			j++
		}
	}
	if j == len(p) {
		return 0, fmt.Errorf("unclosed bracket at %d", i)
	}
	return j, nil
}

// sameRun accepts ranges inside one run of digits, upper or lower letters,
// which every locale orders the same way.
func sameRun(lo, hi byte) bool {
	in := func(a, b byte) bool { return lo >= a && hi <= b && lo <= hi }
	return in('0', '9') || in('A', 'Z') || in('a', 'z')
}
