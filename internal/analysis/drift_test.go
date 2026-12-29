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

type skillAt struct{ dir, version, digest, file string }

func skills(list ...skillAt) *bld {
	b := &bld{}
	a, _ := plain(b, nil)
	for _, x := range list {
		s := b.skill(a, x.dir, "github.com/anthropics/skills/"+x.dir, false, sha(x.digest))
		s.Version = model.T(x.version)
		if x.file != "" {
			s.Evidence = []model.Evidence{{Source: s.Evidence[0].Source, Path: model.T(x.file)}}
		}
	}
	return b
}

func TestSkillDriftAndDeclaredVersion(t *testing.T) {
	for _, x := range []struct {
		name     string
		was, now []skillAt
		fires    int
	}{
		{"same version", []skillAt{{"pdf", "1.0", "1", ""}}, []skillAt{{"pdf", "1.0", "2", ""}}, 1},
		{"no version", []skillAt{{"pdf", "", "1", ""}}, []skillAt{{"pdf", "", "2", ""}}, 1},
		{"new version", []skillAt{{"pdf", "1.0", "1", ""}}, []skillAt{{"pdf", "1.1", "2", ""}}, 0},
		{"version removed", []skillAt{{"pdf", "1.0", "1", ""}}, []skillAt{{"pdf", "", "2", ""}}, 1},
		{"version added", []skillAt{{"pdf", "", "1", ""}}, []skillAt{{"pdf", "1.0", "2", ""}}, 1},
		{"nothing changed", []skillAt{{"pdf", "1.0", "1", ""}}, []skillAt{{"pdf", "1.0", "1", ""}}, 0},
		{"two files in one folder, unchanged", []skillAt{{"pdf", "1.0", "1", ""}, {"pdf", "", "3", "manifest"}},
			[]skillAt{{"pdf", "1.0", "1", ""}, {"pdf", "", "3", "manifest"}}, 0},
		{"two files in one folder, one changed", []skillAt{{"pdf", "1.0", "1", ""}, {"pdf", "", "3", "manifest"}},
			[]skillAt{{"pdf", "1.0", "1", ""}, {"pdf", "", "4", "manifest"}}, 1},
		{"two files in one folder, only the other bumped", []skillAt{{"pdf", "1.0", "1", ""}, {"pdf", "", "3", "manifest"}},
			[]skillAt{{"pdf", "1.1", "2", ""}, {"pdf", "", "4", "manifest"}}, 1},
		{"a file added beside an unchanged one", []skillAt{{"pdf", "", "3", "manifest"}},
			[]skillAt{{"pdf", "", "1", ""}, {"pdf", "", "3", "manifest"}}, 0},
		{"same content under another file name", []skillAt{{"pdf", "", "1", ""}, {"pdf", "", "3", "manifest"}},
			[]skillAt{{"pdf", "", "1", "renamed"}}, 0},
		{"new content under another file name", []skillAt{{"pdf", "1.0", "1", ""}},
			[]skillAt{{"pdf", "1.0", "2", "renamed"}}, 1},
	} {
		cur := skills(x.now...)
		cur.prev = skills(x.was...)
		got := map[model.ID]bool{}
		for _, f := range cur.run().Findings {
			if f.Rule == "MS-061" {
				got[f.Subject] = true
			}
		}
		if len(got) != x.fires {
			t.Errorf("%s: fired for %d skills, want %d", x.name, len(got), x.fires)
		}
	}
}

// Two repositories, or two hosts, can each hold a CLAUDE.md of their own.
func TestInstructionFilesOfTheSameNameAreNotOneFile(t *testing.T) {
	files := func(digests ...string) *bld {
		b := &bld{}
		plain(b, nil)
		for _, d := range digests {
			id := model.SourceID(tenant, sha(d))
			b.add(&model.Source{Common: common(id, model.KindSource, ev("CLAUDE.md", 0, "")), Path: model.T("CLAUDE.md"),
				SHA256: sha(d), Collector: "repo", Format: "instructions", Parse: model.ParseOK})
		}
		return b
	}
	for _, x := range []struct {
		name     string
		was, now []string
		fires    int
	}{
		{"both unchanged", []string{"1", "2"}, []string{"1", "2"}, 0},
		{"one changed", []string{"1", "2"}, []string{"1", "3"}, 1},
		{"a second one appears", []string{"1"}, []string{"1", "2"}, 0},
		{"changed", []string{"1"}, []string{"2"}, 1},
	} {
		cur := files(x.now...)
		cur.prev = files(x.was...)
		if got := len(drifted(cur.run())); got != x.fires {
			t.Errorf("%s: %d findings, want %d", x.name, got, x.fires)
		}
	}
}

// A repository that takes the text another one already holds has still changed.
func TestInstructionDriftIsJudgedForEachHost(t *testing.T) {
	a, bHost := model.HostID(tenant, "a"), model.HostID(tenant, "b")
	id := func(d string) model.ID { return model.SourceID(tenant, sha(d)) }
	files := func(digests ...string) *bld {
		b := &bld{}
		plain(b, nil)
		for _, d := range digests {
			b.add(&model.Source{Common: common(id(d), model.KindSource, ev("CLAUDE.md", 0, "")), Path: model.T("CLAUDE.md"),
				SHA256: sha(d), Collector: "repo", Format: "instructions", Parse: model.ParseOK})
		}
		return b
	}
	cur := files("1")
	cur.prev = files("1", "2")
	cur.hostSources = map[model.ID]map[model.ID]bool{a: {id("1"): true}, bHost: {id("1"): true, id("2"): true}}
	cur.earlier = map[model.ID]map[model.ID]bool{a: {id("1"): true}, bHost: {id("2"): true}}
	if got := len(drifted(cur.run())); got != 1 {
		t.Errorf("%d findings, want 1", got)
	}
}

func TestInstructionDriftStaysWithinItsHost(t *testing.T) {
	id := func(d string) model.ID { return model.SourceID(tenant, sha(d)) }
	a, bHost, c := model.HostID(tenant, "a"), model.HostID(tenant, "b"), model.HostID(tenant, "c")
	files := func(digests ...string) *bld {
		b := &bld{}
		plain(b, nil)
		for _, d := range digests {
			b.add(&model.Source{Common: common(id(d), model.KindSource, ev("CLAUDE.md", 0, "")), Path: model.T("CLAUDE.md"),
				SHA256: sha(d), Collector: "repo", Format: "instructions", Parse: model.ParseOK})
		}
		return b
	}
	set := func(digests ...string) map[model.ID]bool {
		m := map[model.ID]bool{}
		for _, d := range digests {
			m[id(d)] = true
		}
		return m
	}
	// b takes a's text; c has its own, which has nothing to do with either.
	cur := files("1", "3")
	cur.prev = files("1", "2", "3")
	cur.hostSources = map[model.ID]map[model.ID]bool{a: set("1"), bHost: set("1", "2"), c: set("3")}
	cur.earlier = map[model.ID]map[model.ID]bool{a: set("1"), bHost: set("2"), c: set("3")}
	if got := len(drifted(cur.run())); got != 1 {
		t.Errorf("another host's file: %d findings, want 1", got)
	}
	// One host that had two files of a path, and still has both, changed nothing.
	cur = files("1", "2")
	cur.prev = files("1", "2")
	cur.hostSources = map[model.ID]map[model.ID]bool{a: set("1", "2")}
	cur.earlier = map[model.ID]map[model.ID]bool{a: set("1", "2")}
	if got := len(drifted(cur.run())); got != 0 {
		t.Errorf("nothing changed: %d findings", got)
	}
}
