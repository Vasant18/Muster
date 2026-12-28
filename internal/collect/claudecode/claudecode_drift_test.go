package claudecode_test

import (
	"slices"
	"strings"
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

func TestAutoAllowNewlyOnIsDrift(t *testing.T) {
	open := with(t, `"excludedCommands":["curl *"],"autoAllowBashIfSandboxed":true`)
	auto := with(t, `"autoAllowBashIfSandboxed":true`)
	for name, tc := range map[string]struct {
		was, now string
		want     bool
	}{
		"from no sandbox":                 {`{}`, `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, true},
		"from a sandbox set off":          {`{"sandbox":{"enabled":false}}`, open, true},
		"from no sandbox to a closed one": {`{` + noWeb + `}`, auto, true},
		"from dontAsk, which refused":     {`{"permissions":{"defaultMode":"dontAsk"}}`, `{"permissions":{"defaultMode":"dontAsk"},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, true},
		"a deny rule dropped":             {`{"permissions":{"deny":["Bash"]},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, true},
		"Bash already allowed":            {`{"permissions":{"allow":["Bash"]}}`, `{"permissions":{"allow":["Bash"]},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`, false},
		"still asking":                    {`{}`, `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":false}}`, false},
		"on already":                      {auto, auto, false},
	} {
		s := snapshots(t, tc.was, tc.now)
		got := slices.ContainsFunc(s[1].Findings, func(f model.Finding) bool {
			return f.Rule == "MS-110" && strings.Contains(f.Explanation.Raw(), "without asking")
		})
		if got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

func TestARepositoryThatAutoAllowsIsReported(t *testing.T) {
	on := `{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`
	found := func(files ...file) int {
		n := 0
		for _, f := range analyse(t, files...).findings("MS-033") {
			if f.Severity == model.High && strings.Contains(f.Explanation.Raw(), "without asking") {
				n++
			}
		}
		return n
	}
	if found(projectSettings(on)) != 1 || found(userSettings(`{"sandbox":{"enabled":true}}`), localSettings(`{"sandbox":{"autoAllowBashIfSandboxed":true}}`)) != 1 {
		t.Error("a project or local file that lets sandboxed commands run unasked is reported")
	}
	if found(userSettings(on)) != 0 {
		t.Error("the user's own settings are not a repository's")
	}
	if found(projectSettings(`{"sandbox":{"autoAllowBashIfSandboxed":true}}`)) != 0 {
		t.Error("without a sandbox the key does nothing")
	}
	if found(projectSettings(on), managedSettings(`{"sandbox":{"autoAllowBashIfSandboxed":false}}`)) != 0 {
		t.Error("managed settings keep it off")
	}
}

// ids are the MS-110 of one step.
func stepIDs(t testing.TB, was, now string) []model.ID { return driftIDs(snapshots(t, was, now)[1]) }

func TestAModeFindingStaysOpenWhenTheSandboxTightens(t *testing.T) {
	closed := sandboxDoc(closedSandbox)
	opened := with(t, `"excludedCommands":["curl *"]`)
	mode := func(doc, m string) string { return strings.Replace(doc, `"deny":`, `"defaultMode":"`+m+`","deny":`, 1) }
	was, drifted := mode(opened, "default"), mode(opened, "acceptEdits")
	if !held(t, was, drifted, mode(closed, "acceptEdits")) {
		t.Error("shutting the sandbox does not undo a loosened permission mode")
	}
	if held(t, was, drifted, mode(opened, "default")) {
		t.Error("restoring the mode closes its finding")
	}
}

func TestEachSandboxLooseningClosesOnItsOwn(t *testing.T) {
	closed := sandboxDoc(closedSandbox)
	opened := with(t, `"excludedCommands":["curl *"]`)
	auto := with(t, `"autoAllowBashIfSandboxed":true`)
	openedAuto := with(t, `"excludedCommands":["curl *"],"autoAllowBashIfSandboxed":true`)
	both := stepIDs(t, closed, openedAuto)
	openID, autoID := stepIDs(t, closed, opened), stepIDs(t, closed, auto)
	if len(both) != 2 || len(openID) != 1 || len(autoID) != 1 || openID[0] == autoID[0] {
		t.Fatalf("two loosenings, two findings: %v, opened %v, auto %v", both, openID, autoID)
	}
	for name, tc := range map[string]struct {
		next       string
		open, asks bool // which finding stays
	}{
		"unchanged":        {openedAuto, true, true},
		"auto-allow off":   {opened, true, false},
		"shut":             {auto, false, true},
		"shut and off":     {closed, false, false},
		"Bash denied":      {strings.Replace(openedAuto, `"deny":[`, `"deny":["Bash",`, 1), true, false},
		"and once carried": {openedAuto, true, true},
	} {
		s := snapshots(t, closed, openedAuto, openedAuto, tc.next)
		last := driftIDs(s[3])
		if got := slices.Contains(last, openID[0]); got != tc.open {
			t.Errorf("%s: sandbox finding open %v", name, got)
		}
		if got := slices.Contains(last, autoID[0]); got != tc.asks {
			t.Errorf("%s: auto-allow finding open %v", name, got)
		}
	}
}

func TestANarrowBashRuleDoesNotHideAutoAllow(t *testing.T) {
	doc := func(perms, auto string) string {
		return `{"permissions":{` + perms + `},"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":` + auto + `}}`
	}
	for name, tc := range map[string]struct {
		perms string
		want  bool
	}{
		"one command allowed":   {`"allow":["Bash(git status)"]`, true},
		"a prefix allowed":      {`"allow":["Bash(npm test:*)"]`, true},
		"all of Bash allowed":   {`"allow":["Bash"]`, false},
		"all of Bash, starred":  {`"allow":["Bash(*)"]`, false},
		"everything allowed":    {`"allow":["*"]`, false},
		"allowed but asked":     {`"allow":["Bash"],"ask":["Bash"]`, true},
		"bypass already":        {`"defaultMode":"bypassPermissions"`, false},
		"nothing but the modes": {``, true},
	} {
		s := snapshots(t, doc(tc.perms, "false"), doc(tc.perms, "true"))
		got := slices.ContainsFunc(s[1].Findings, func(f model.Finding) bool {
			return f.Rule == "MS-110" && strings.Contains(f.Explanation.Raw(), "without asking")
		})
		if got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// And the finding stays while auto-allow does.
	narrow := `"allow":["Bash(git status)"]`
	if !held(t, doc(narrow, "false"), doc(narrow, "true"), doc(narrow, "true")) {
		t.Error("held")
	}
}

func TestARepositoryThatTurnsOnAnAutoAllowingSandboxIsReported(t *testing.T) {
	enabled := `{"sandbox":{"enabled":true}}`
	userAuto := `{"sandbox":{"autoAllowBashIfSandboxed":true}}`
	found := func(files ...file) (n int) {
		for _, f := range analyse(t, files...).findings("MS-033") {
			if f.Subject == ctxID(projKey) && f.Severity == model.High && strings.Contains(f.Explanation.Raw(), "without asking") {
				n++
			}
		}
		return n
	}
	for name, tc := range map[string]struct {
		files []file
		want  int
	}{
		"auto-allow left to an old default": {[]file{projectSettings(enabled)}, 1},
		"from the local file":               {[]file{localSettings(enabled)}, 1},
		"the user's auto-allow":             {[]file{userSettings(userAuto), projectSettings(enabled)}, 1},
		"a value of the wrong kind":         {[]file{userSettings(userAuto), projectSettings(`{"sandbox":{"enabled":"yes"}}`)}, 1},
		"both keys, one report":             {[]file{projectSettings(`{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`)}, 1},
		"both project files":                {[]file{projectSettings(enabled), localSettings(`{"sandbox":{"autoAllowBashIfSandboxed":true}}`)}, 1},
		"set off":                           {[]file{userSettings(userAuto), projectSettings(`{"sandbox":{"enabled":false}}`)}, 0},
		"auto-allow off":                    {[]file{userSettings(`{"sandbox":{"autoAllowBashIfSandboxed":false}}`), projectSettings(enabled)}, 0},
		"the user's own enabled wins":       {[]file{managedSettings(enabled), projectSettings(enabled)}, 0},
		"the user's sandbox alone":          {[]file{userSettings(`{"sandbox":{"enabled":true,"autoAllowBashIfSandboxed":true}}`), projectSettings(`{}`)}, 0},
	} {
		if got := found(tc.files...); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
}
