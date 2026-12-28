package analysis

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestACodexFindingIsHeldOnWhatItReported(t *testing.T) {
	world := func(approval, sandbox string) *bld {
		b := &bld{}
		a := b.agent("codex", model.CodingAgent, "alice", map[string]string{model.ModeApproval: approval, model.ModeSandbox: sandbox})
		known(a, b.ctx(a, "", ""))
		return b
	}
	for name, tc := range map[string]struct{ was, drifted, next *bld }{
		"approval, then a stricter sandbox": {world("on-request", "workspace-write"), world("never", "workspace-write"), world("never", "read-only")},
		"sandbox, then a stricter approval": {world("on-request", "read-only"), world("on-request", "workspace-write"), world("untrusted", "workspace-write")},
	} {
		tc.drifted.prev = tc.was
		first := tc.drifted.run()
		was := drifted(first)
		if len(was) != 1 {
			t.Fatalf("%s: %v", name, was)
		}
		second := later(tc.drifted, tc.next, first.Findings)
		if !slices.Contains(drifted(second), was[0]) {
			t.Errorf("%s: closed by another setting", name)
		}
		if third := later(tc.next, tc.next, second.Findings); !slices.Contains(drifted(third), was[0]) {
			t.Errorf("%s: lost once carried", name)
		}
	}
}
