package zed

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
)

// A pattern of the file is compiled to look at its shape and is run only on the
// short probes below, never on anything collected.
const (
	maxPattern    = 4 << 10
	patternBudget = 64 << 10 // bytes of pattern compiled per file
)

var (
	anyShapes = []string{"", ".*", "^.*", ".*$", "^.*$", ".+", "(?s).*"}
	// Of those, what matches every input, lines and the empty one included.
	everyShapes = []string{"", ".*", "^.*", ".*$", "(?s).*"}
	wholeSpecs  = []string{"", "*", ":*", "**", "* *"}
	textProbes  = []string{"qzvk", "7-9 /="}
	urlProbes   = []string{"https://qzv.example/k", "http://7.test:9/w"}
	// What Rust reads otherwise than Go does, though both accept it.
	rustOnly    = regexp.MustCompile(`\\[<>]|\\b\{|&&\[|~~\[|--\[`)
	leadingWord = regexp.MustCompile(`^(?:\(\?[a-zA-Z-]+\)|\^|\\A|\\b|\\s[*+?]?)*([A-Za-z0-9_/-]+)([?*{]?)`)
)

// spec is a pattern as a rule shows it, never one that reads as "every use".
func spec(pattern string) string {
	s := oneLine(pattern)
	if slices.Contains(wholeSpecs, s) {
		return "pattern " + s
	}
	return s
}

type examiner struct {
	spent, skipped int
}

// allows says whether an allow pattern covers every use of the tool, and which
// interpreter or network tool it lets a command start with. Anything that
// cannot be examined covers everything.
func (x *examiner) allows(name, pattern string, sensitive bool) (every bool, program string) {
	if slices.Contains(anyShapes, pattern) || len(pattern) > maxPattern {
		return true, ""
	}
	if x.spent+len(pattern) > patternBudget {
		x.skipped++
		return true, ""
	}
	x.spent += len(pattern)
	flags := "(?i)"
	if sensitive {
		flags = ""
	}
	re, err := regexp.Compile(flags + pattern)
	if err != nil || rustOnly.MatchString(pattern) {
		return true, ""
	}
	probes := textProbes
	if name == "fetch" {
		probes = urlProbes
	}
	if re.MatchString(probes[0]) && re.MatchString(probes[1]) {
		return true, ""
	}
	if name != "terminal" {
		return false, ""
	}
	if m := leadingWord.FindStringSubmatch(pattern); m != nil {
		word := m[1]
		if m[2] != "" {
			word = word[:len(word)-1]
		}
		word = strings.TrimRight(strings.ToLower(word[strings.LastIndexByte(word, '/')+1:]), "0123456789")
		if collect.RiskyCommand(word) {
			return false, word
		}
	}
	for _, c := range collect.RiskyCommands() {
		if re.MatchString(c + " -c x") {
			return false, c
		}
	}
	return false, ""
}
