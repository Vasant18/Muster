package analysis

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

var driftIDs = []string{"MS-061", "MS-110", "MS-111", "MS-112"}

func drifted(r Result) []model.ID {
	var out []model.ID
	for _, f := range r.Findings {
		if slices.Contains(driftIDs, f.Rule) {
			out = append(out, f.ID)
		}
	}
	return out
}

// later is the census after cur: compared with cur, and told what was open.
func later(cur, next *bld, open []model.Finding) Result {
	in := next.input()
	in.Previous, in.Open = cur.recs, open
	return Run(in)
}

func TestDriftFindingsAreHeld(t *testing.T) {
	for _, rule := range driftIDs {
		cur := ruleCases[rule][0]()
		first := cur.run()
		was := drifted(first)
		if len(was) == 0 {
			t.Fatalf("%s: no drift finding", rule)
		}
		same := later(cur, cur, first.Findings)
		if got := drifted(same); !slices.Equal(got, was) {
			t.Errorf("%s, nothing changed: %v, want %v", rule, got, was)
		}
		for name, next := range map[string]*bld{"undone": cur.prev, "gone": {}} {
			for _, id := range drifted(later(cur, next, first.Findings)) {
				if slices.Contains(was, id) {
					t.Errorf("%s, %s: %s still open", rule, name, id)
				}
			}
		}
	}
}

func TestOnlyDriftFindingsAreHeld(t *testing.T) {
	cur := ruleCases["MS-110"][0]()
	open := cur.run().Findings
	for i := range open {
		if open[i].Rule == "MS-110" {
			open[i].Rule = "MS-031"
		}
	}
	for _, f := range later(cur, cur, open).Findings {
		if f.Rule == "MS-110" || slices.ContainsFunc(open, func(x model.Finding) bool { return x.ID == f.ID && x.Rule != f.Rule }) {
			t.Errorf("held %s %s", f.Rule, f.ID)
		}
	}
}

func TestDriftAfterASecondMove(t *testing.T) {
	mode := func(v string) func() *bld {
		return func() *bld { b := &bld{}; plain(b, map[string]string{"user.permission_mode": v}); return b }
	}
	pin := func(p model.Pin) func() *bld {
		return func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			b.stdio(c, "notes", "npx", []string{"notes-mcp@1.0.0"}, "notes-mcp@1.0.0", model.PinExact).Pin = p
			return b
		}
	}
	rule := func(d model.Decision) func() *bld {
		return func() *bld {
			b := &bld{}
			_, c := plain(b, nil)
			if d != "" {
				b.perm(c, model.ScopeUser, d, "Bash(git push:*)")
			}
			return b
		}
	}
	for _, x := range []struct {
		name                string
		first, second, next func() *bld
		held                bool
	}{
		{"mode looser still", mode("default"), mode("acceptEdits"), mode("bypassPermissions"), true},
		{"mode partly tightened", mode("default"), mode("bypassPermissions"), mode("acceptEdits"), false},
		{"pin partly tightened", pin(model.PinExact), pin(model.PinLatest), pin(model.PinRange), false},
		{"pin looser still", pin(model.PinExact), pin(model.PinRange), pin(model.PinLatest), true},
		{"rule still allowed", rule(model.DecisionAsk), rule(model.DecisionAllow), rule(model.DecisionAllow), true},
		{"rule asks again", rule(model.DecisionAsk), rule(model.DecisionAllow), rule(model.DecisionAsk), false},
		{"rule removed", rule(model.DecisionAsk), rule(model.DecisionAllow), rule(""), false},
	} {
		cur := x.second()
		cur.prev = x.first()
		first := cur.run()
		was := drifted(first)
		if len(was) != 1 {
			t.Fatalf("%s: %v", x.name, was)
		}
		got := drifted(later(cur, x.next(), first.Findings))
		if slices.Contains(got, was[0]) != x.held {
			t.Errorf("%s: %v, first was %v", x.name, got, was[0])
		}
	}
}
