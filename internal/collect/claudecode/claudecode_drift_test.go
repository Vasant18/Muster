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

const (
	autoKept     = `{"permissions":{"defaultMode":"auto"}}`
	autoReplaced = `{"permissions":{"defaultMode":"auto"},"autoMode":{"soft_deny":[]}}`
	autoBoth     = `{"permissions":{"defaultMode":"auto"},"autoMode":{"soft_deny":[],"hard_deny":[]}}`
	autoAdded    = `{"permissions":{"defaultMode":"auto"},"autoMode":{"allow":["deploys"]}}`
)

func userMS030(t testing.TB, r analysis.Result) model.Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == "MS-030" && f.Subject == ctxID("") {
			return f
		}
	}
	t.Fatal("no MS-030")
	return model.Finding{}
}

// accepting analyses a document with an earlier finding accepted.
func accepting(t testing.TB, doc string, acc analysis.Accepted) model.Finding {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	recs := run(t, bundleOf(t, userSettings(doc))).recs
	return userMS030(t, analysis.Run(analysis.Input{Records: recs, Catalog: cat, Accepted: []analysis.Accepted{acc}}))
}

func TestAnAcceptanceDoesNotCoverReplacedClassifierRules(t *testing.T) {
	was := userMS030(t, snapshots(t, autoKept)[0])
	high := model.High
	byID := analysis.Accepted{Finding: was.ID}
	bySubject := analysis.Accepted{Rule: "MS-030", Subject: was.Subject, Severity: &high}
	for name, acc := range map[string]analysis.Accepted{"by ID": byID, "by rule and subject": bySubject} {
		if f := accepting(t, autoKept, acc); f.State != model.StateAccepted {
			t.Errorf("%s: what was accepted stays accepted", name)
		}
		if f := accepting(t, autoReplaced, acc); f.State != model.StateOpen || f.Severity != model.Critical {
			t.Errorf("%s: %s %s", name, f.State, f.Severity.Name())
		}
	}
	if userMS030(t, snapshots(t, autoReplaced)[0]).ID == userMS030(t, snapshots(t, autoBoth)[0]).ID {
		t.Error("replacing another list is another finding")
	}
	if userMS030(t, snapshots(t, autoAdded)[0]).ID != was.ID {
		t.Error("an added exception keeps the finding's identity")
	}
	if f := userMS030(t, snapshots(t, autoReplaced)[0]); f.Points <= was.Points {
		t.Errorf("a critical MS-030 weighs more: %v and %v", f.Points, was.Points)
	}
}

func TestLoosenedAutoModeIsDrift(t *testing.T) {
	for name, tc := range map[string]struct {
		was, now string
		want     bool
	}{
		"rules replaced":         {autoKept, autoReplaced, true},
		"a second list":          {autoReplaced, autoBoth, true},
		"an exception added":     {autoKept, autoAdded, true},
		"nothing":                {autoReplaced, autoReplaced, false},
		"rules restored":         {autoReplaced, autoKept, false},
		"one list restored":      {autoBoth, autoReplaced, false},
		"before auto mode is on": {`{}`, `{"autoMode":{"soft_deny":[]}}`, true},
	} {
		s := snapshots(t, tc.was, tc.now)
		if got := len(driftIDs(s[1])) > 0; got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	for name, tc := range map[string]struct {
		was, drifted, next string
		want               bool
	}{
		"unchanged":          {autoKept, autoReplaced, autoReplaced, true},
		"loosened further":   {autoKept, autoReplaced, autoBoth, true},
		"restored":           {autoKept, autoReplaced, autoKept, false},
		"swapped for adding": {autoKept, autoReplaced, autoAdded, false},
	} {
		if got := held(t, tc.was, tc.drifted, tc.next); got != tc.want {
			t.Errorf("%s: held %v, want %v", name, got, tc.want)
		}
	}
}

// explained is the MS-110 of a result whose explanation holds text.
func explained(r analysis.Result, text string) model.ID {
	for _, f := range r.Findings {
		if f.Rule == "MS-110" && strings.Contains(f.Explanation.Raw(), text) {
			return f.ID
		}
	}
	return ""
}

func TestEachAddedThingIsItsOwnFindingHeldWhileItExists(t *testing.T) {
	sb := func(excluded, domains string) string {
		return with(t, `"excludedCommands":[`+excluded+`],"network":{"allowedDomains":[`+domains+`]}`)
	}
	auto := func(body string) string { return `{"permissions":{"defaultMode":"auto"},"autoMode":{` + body + `}}` }
	for name, tc := range map[string]struct {
		was, first, second    string // the second adds another thing
		onlySecond, onlyFirst string // one of the two removed again
		firstText, secondText string
	}{
		"excluded commands": {sb(``, ``), sb(`"curl *"`, ``), sb(`"curl *","docker *"`, ``), sb(`"docker *"`, ``), sb(`"curl *"`, ``), "curl *", "docker *"},
		"allowed domains":   {sb(``, ``), sb(``, `"a.example"`), sb(``, `"a.example","b.example"`), sb(``, `"b.example"`), sb(``, `"a.example"`), "a.example", "b.example"},
		"two kinds":         {sb(``, ``), sb(`"curl *"`, ``), sb(`"curl *"`, `"a.example"`), sb(``, `"a.example"`), sb(`"curl *"`, ``), "curl *", "a.example"},
		"classifier rules":  {auto(``), auto(`"soft_deny":[]`), auto(`"soft_deny":[],"hard_deny":[]`), auto(`"hard_deny":[]`), auto(`"soft_deny":[]`), "soft_deny", "hard_deny"},
	} {
		s := snapshots(t, tc.was, tc.first, tc.second)
		one, two := explained(s[1], tc.firstText), explained(s[2], tc.secondText)
		if one == "" || two == "" || one == two {
			t.Errorf("%s: each thing added is a finding: %q %q", name, one, two)
			continue
		}
		for next, want := range map[string][2]bool{tc.onlySecond: {false, true}, tc.onlyFirst: {true, false}, tc.was: {false, false}, tc.second: {true, true}} {
			ids := driftIDs(snapshots(t, tc.was, tc.first, tc.second, next, next)[4])
			if got := [2]bool{slices.Contains(ids, one), slices.Contains(ids, two)}; got != want {
				t.Errorf("%s -> %s: open %v, want %v", name, next, got, want)
			}
		}
	}
}

func TestEveryKindOfHoleIsReportedWhenAdded(t *testing.T) {
	base := with(t, `"excludedCommands":["curl *"]`)
	perms := func(add string) string { return strings.Replace(base, `"deny":`, add+`,"deny":`, 1) }
	for name, next := range map[string]string{
		"a socket":            with(t, `"excludedCommands":["curl *"],"network":{"allowUnixSockets":["/s.sock"]}`),
		"a write path":        with(t, `"excludedCommands":["curl *"],"filesystem":{"allowWrite":["~/x"]}`),
		"a proxy":             with(t, `"excludedCommands":["curl *"],"network":{"httpProxyPort":9}`),
		"a weakening switch":  with(t, `"excludedCommands":["curl *"],"enableWeakerNestedSandbox":true`),
		"retries":             with(t, `"excludedCommands":["curl *"],"allowUnsandboxedCommands":true`),
		"not failing closed":  with(t, `"excludedCommands":["curl *"],"failIfUnavailable":false`),
		"hosts not refused":   with(t, `"excludedCommands":["curl *"],"network":{"strictAllowlist":false}`),
		"a fetch rule":        perms(`"allow":["WebFetch(domain:x.example)"]`),
		"a working directory": perms(`"additionalDirectories":["/etc"]`),
	} {
		if got := stepIDs(t, base, next); len(got) != 1 {
			t.Errorf("%s: %d findings", name, len(got))
		}
	}
}
