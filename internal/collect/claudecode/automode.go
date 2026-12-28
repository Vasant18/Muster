package claudecode

import (
	"slices"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// defaults keeps the classifier's built-in rules in a list that names it.
const defaults = "$defaults"

// autoMode reads what a settings file's autoMode does to the auto mode
// classifier: only what loosens it is kept, one line each. A value of the
// wrong kind reads as the loosest thing the key could say.
func (b *builder) autoMode(t *target, nodes []*parse.Node, key func(string) string) {
	var lines []string
	add := func(s string) {
		if !slices.Contains(lines, s) {
			lines = append(lines, s)
		}
	}
	for _, m := range nodes {
		if m.Kind == parse.Null {
			continue
		}
		if m.Kind != parse.Map {
			b.shape(t, m, "/autoMode", "map")
			add("an unreadable value " + model.AutoModeReplaces)
			continue
		}
		for _, e := range m.Entries {
			k, n := e.Key, e.Value
			ptr := "/autoMode/" + parse.EscapePointer(k)
			switch {
			case n.Kind == parse.Null:
			case k == "classifyAllShell":
				if n.Kind != parse.Bool {
					b.shape(t, n, ptr, "boolean")
				}
			case k == "soft_deny" || k == "hard_deny":
				if keeps, _ := b.prose(t, n, ptr); !keeps {
					add(k + " " + model.AutoModeReplaces)
				}
			case k == "allow" || k == "environment":
				if _, more := b.prose(t, n, ptr); more {
					if k == "allow" {
						add("allow adds exceptions")
					} else {
						add("environment adds trusted destinations")
					}
				}
			default:
				if t == b.targets[0] {
					b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-901", Reason: "unknown-automode-key", Source: b.src,
						Path: b.in.File.Path, Line: n.Line, Pointer: model.T(ptr)})
				}
				add("an unknown key")
			}
		}
	}
	if len(lines) > 0 {
		b.mode(t, key(model.ModeAutoMode), joinPlain(lines))
	}
}

// prose reads one list of classifier rules: whether it keeps the built-in ones
// and whether it holds rules of its own.
func (b *builder) prose(t *target, n *parse.Node, ptr string) (keeps, more bool) {
	if n.Kind != parse.List {
		b.shape(t, n, ptr, "list")
		return false, true
	}
	strs := b.listOfStrings(t, n, ptr)
	for _, s := range strs {
		if s == defaults {
			keeps = true
		} else {
			more = true
		}
	}
	return keeps, more || len(strs) != len(n.Items)
}
