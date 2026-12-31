package analysis

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect/acp"
	"github.com/Vasant18/muster/internal/model"
)

// outsideAgent reports whether the agent is one an editor starts over ACP.
func outsideAgent(a *model.Agent) bool { return strings.HasPrefix(a.Tool, acp.ToolPrefix) }

// MS-020 and MS-021 for the package an outside agent is itself started from.
func (w *world) outsideAgentRules() {
	for _, a := range w.agents {
		if !outsideAgent(a) {
			continue
		}
		// A project's entries are keyed to its context, so every key is read.
		for _, k := range slices.Sorted(maps.Keys(a.Modes)) {
			if _, name, _ := parseModeKey(k); name != model.ModeACPLaunch {
				continue
			}
			for _, line := range strings.Split(a.Modes[k].Raw(), "\n") {
				var l acp.Launch
				if json.Unmarshal([]byte(line), &l) != nil {
					continue
				}
				s := &model.McpServer{Command: model.T(l.Command), Args: model.Texts(l.Args...), Package: model.T(l.Package), Pin: l.Pin}
				s.Evidence = a.Evidence
				subject, ev := a.ID, modeEvidence(a, model.ModeACPLaunch)
				if s.Pin == model.PinLatest || s.Pin == model.PinRange || s.Pin == model.PinNone {
					w.emit("MS-020", subject, model.Medium, "stdio", fmt.Sprintf("%s is started from %s with pin %s: the next start may run different code",
						a.Name.Raw(), l.Package, l.Pin), ev, line)
				}
				if why := w.packageRisk(s); why != "" {
					w.emit("MS-021", subject, model.Medium, "", a.Name.Raw()+": "+why, ev, line)
				}
			}
		}
	}
}
