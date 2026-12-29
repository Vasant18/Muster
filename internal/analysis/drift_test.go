package analysis

import (
	"slices"
	"strings"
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

// Each host's own path is compared, whatever other hosts hold.
func TestInstructionDriftIsByHostAndPath(t *testing.T) {
	type tree map[string]string // host/path to text
	listing := func(files tree) (map[model.ID][]InstructionFile, []model.Record) {
		byHost, records := map[model.ID][]model.Record{}, []model.Record{}
		for at, text := range files {
			host, path, _ := strings.Cut(at, "/")
			id := model.SourceID(tenant, sha(text))
			s := &model.Source{Common: common(id, model.KindSource, ev(path, 0, "")), Path: model.T(path),
				SHA256: sha(text), Collector: "repo", Format: "instructions", Parse: model.ParseOK}
			byHost[model.HostID(tenant, host)] = append(byHost[model.HostID(tenant, host)], s)
			if !slices.ContainsFunc(records, func(r model.Record) bool { return r.RecordID() == id }) {
				records = append(records, s)
			}
		}
		out := map[model.ID][]InstructionFile{}
		for h, rs := range byHost {
			out[h] = InstructionFiles(rs)
		}
		return out, records
	}
	for _, x := range []struct {
		name     string
		was, now tree
		fires    int
	}{
		{"nothing changed", tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "2"}, tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "2"}, 0},
		{"one changed", tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "2"}, tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "3"}, 1},
		{"takes another host's text", tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "2"}, tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "1"}, 1},
		{"a second host appears", tree{"a/CLAUDE.md": "1"}, tree{"a/CLAUDE.md": "1", "b/CLAUDE.md": "2"}, 0},
		{"a second path appears", tree{"a/CLAUDE.md": "1"}, tree{"a/CLAUDE.md": "1", "a/AGENTS.md": "2"}, 0},
		{"two files swap their texts", tree{"a/CLAUDE.md": "1", "a/AGENTS.md": "2"}, tree{"a/CLAUDE.md": "2", "a/AGENTS.md": "1"}, 2},
	} {
		build := func(files tree) *bld {
			b := &bld{}
			plain(b, nil)
			_, records := listing(files)
			for _, r := range records {
				b.add(r)
			}
			return b
		}
		cur := build(x.now)
		cur.prev = build(x.was)
		cur.now, _ = listing(x.now)
		cur.then, _ = listing(x.was)
		if got := len(drifted(cur.run())); got != x.fires {
			t.Errorf("%s: %d findings, want %d", x.name, got, x.fires)
		}
	}
}

// An earlier snapshot without the listing counts a source at every path it was
// read from, not only the one the merged record names.
func TestASharedSourceCountsAtEveryPathItWasReadFrom(t *testing.T) {
	id := model.SourceID(tenant, sha("1"))
	s := &model.Source{Common: common(id, model.KindSource, ev("AGENTS.md", 0, "")), Path: model.T("AGENTS.md"),
		SHA256: sha("1"), Collector: "repo", Format: "instructions"}
	s.Evidence = append(s.Evidence, model.Evidence{Source: id, Path: model.T("CLAUDE.md")})
	var got []string
	for _, f := range InstructionFiles([]model.Record{s}) {
		got = append(got, f.Path.Raw())
	}
	if !slices.Equal(got, []string{"AGENTS.md", "CLAUDE.md"}) {
		t.Errorf("paths %q", got)
	}
}
