package claudecode_test

import (
	"slices"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// snapshots analyses each user settings document in turn, each compared with
// the one before and told what was open in it.
func snapshots(t testing.TB, docs ...string) []analysis.Result {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var out []analysis.Result
	var previous []model.Record
	var open []model.Finding
	for _, doc := range docs {
		recs := run(t, bundleOf(t, userSettings(doc))).recs
		res := analysis.Run(analysis.Input{Records: recs, Previous: previous, Open: open, Catalog: cat})
		out, previous, open = append(out, res), recs, res.Findings
	}
	return out
}

func driftIDs(r analysis.Result) []model.ID {
	var out []model.ID
	for _, f := range r.Findings {
		if f.Rule == "MS-110" {
			out = append(out, f.ID)
		}
	}
	return out
}

// held says whether every MS-110 of the second snapshot is still open in the third.
func held(t testing.TB, was, drifted, next string) bool {
	t.Helper()
	s := snapshots(t, was, drifted, next)
	first, then := driftIDs(s[1]), driftIDs(s[2])
	if len(first) == 0 {
		t.Fatalf("no MS-110 from %s to %s", was, drifted)
	}
	return !slices.ContainsFunc(first, func(id model.ID) bool { return !slices.Contains(then, id) })
}

func TestSandboxDriftStaysOpenUntilTightened(t *testing.T) {
	closed := sandboxDoc(closedSandbox)
	opened := with(t, `"excludedCommands":["curl *"]`)
	off := `{` + noWeb + `}`
	auto := with(t, `"autoAllowBashIfSandboxed":true`)
	openedAuto := with(t, `"excludedCommands":["curl *"],"autoAllowBashIfSandboxed":true`)
	for name, tc := range map[string]struct {
		was, drifted, next string
		want               bool
	}{
		"opened, unchanged":           {closed, opened, opened, true},
		"opened, then taken away":     {closed, opened, off, true},
		"opened, then auto-allow":     {closed, opened, openedAuto, true},
		"opened, then shut again":     {closed, opened, closed, false},
		"taken away, then on again":   {closed, off, opened, false},
		"auto-allow, unchanged":       {closed, auto, auto, true},
		"auto-allow, then opened too": {closed, auto, openedAuto, true},
		"auto-allow, then off":        {closed, auto, closed, false},
	} {
		if got := held(t, tc.was, tc.drifted, tc.next); got != tc.want {
			t.Errorf("%s: held %v, want %v", name, got, tc.want)
		}
	}
}
