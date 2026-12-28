package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

// Two readings of a list both count, whichever comes first.
func TestListModesMergeAsAUnion(t *testing.T) {
	for _, name := range []string{model.ModeAdditionalDirs, model.ModeSandboxHosts, model.ModeSandboxOpenings, model.ModeAutoMode,
		model.ModeSkillsOn, model.ModeSubagentTools, model.ModeCITriggers, model.ModeCISecrets, model.ModeCIUses} {
		for _, order := range [][2]string{{"b\nc", "a\nc"}, {"a\nc", "b\nc"}} {
			m := LooserModes(map[string]model.Text{"user." + name: model.T(order[0])}, map[string]model.Text{"user." + name: model.T(order[1])})
			if got := m["user."+name].Raw(); got != "a\nb\nc" {
				t.Errorf("%s %q: %q", name, order, got)
			}
		}
	}
	// A skill is off only where every reading turns it off.
	for _, order := range [][2]string{{"a\nb", "b\nc"}, {"b\nc", "a\nb"}} {
		k := "user." + model.ModeSkillsOff
		m := LooserModes(map[string]model.Text{k: model.T(order[0])}, map[string]model.Text{k: model.T(order[1])})
		if got := m[k].Raw(); got != "b" {
			t.Errorf("off %q: %q", order, got)
		}
	}
}
