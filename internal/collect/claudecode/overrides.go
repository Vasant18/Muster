package claudecode

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

var overrideValues = []string{"on", "name-only", "user-invocable-only", "off"}

// skillOverrides keeps which skills a settings file turns off and which it
// leaves on. Only a plain "off", with nothing else said of the name, is off.
func (b *builder) skillOverrides(t *target, nodes []*parse.Node, key func(string) string) {
	off := map[string]bool{}
	var names []string
	seen := func(name string, isOff bool) {
		was, ok := off[name]
		if !ok {
			names = append(names, name)
		}
		off[name] = isOff && (was || !ok)
	}
	for _, m := range nodes {
		if m.Kind == parse.Null {
			continue
		}
		if m.Kind != parse.Map {
			b.shape(t, m, "/skillOverrides", "map")
			seen(model.AllSkills, false)
			continue
		}
		for _, e := range m.Entries {
			v, ok := e.Value.Str()
			padded := strings.TrimSpace(e.Key) != e.Key
			if (padded || e.Value.Kind != parse.Null && (!ok || !slices.Contains(overrideValues, v))) && t == b.targets[0] {
				b.res.Notes = append(b.res.Notes, model.Note{Rule: "MS-901", Reason: collect.ReasonUnknownValue, Source: b.src,
					Path: b.in.File.Path, Line: e.Value.Line, Pointer: model.T("/skillOverrides")})
			}
			// A padded name is no skill's, and must not read as one.
			if _, secret := mcpconf.FindPlaceholder(e.Key); secret || padded || strings.Contains(e.Key, "\n") {
				continue
			}
			seen(e.Key, v == "off")
		}
	}
	lists := map[bool][]string{}
	for _, n := range names {
		lists[off[n]] = append(lists[off[n]], n)
	}
	if len(lists[true]) > 0 {
		b.mode(t, key(model.ModeSkillsOff), strings.Join(lists[true], "\n"))
	}
	if len(lists[false]) > 0 {
		b.mode(t, key(model.ModeSkillsOn), strings.Join(lists[false], "\n"))
	}
}
