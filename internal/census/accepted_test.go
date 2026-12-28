package census

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// One laptop whose skill comes from a source not on the allow list: MS-060
// on the skill, the finding these tests accept.
func oneLaptop() []Bundle { return []Bundle{machine("a", base(), t0, "")} }

func acceptFile(t *testing.T, entries ...string) []Acceptance {
	t.Helper()
	acc, err := ParseAccepted([]byte("schema = \"muster.accepted/1.0\"\n\n" + strings.Join(entries, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	return acc
}

func entry(rule, target, created, expires string) string {
	s := "[[accept]]\nrule = \"" + rule + "\"\n" + target + "\nreason = \"reviewed by the platform team\"\nby = \"jo@example.com\"\n"
	if created != "" {
		s += "created = " + created + "\n"
	}
	if expires != "" {
		s += "expires = " + expires + "\n"
	}
	return s
}

func subject(id model.ID) string { return fmt.Sprintf("subject = %q", string(id)) }

func withAccepted(at time.Time, acc []Acceptance) Options {
	o := opts(at)
	o.Accepted = acc
	return o
}

func skillFinding(t *testing.T, s *Snapshot) model.Finding {
	t.Helper()
	fs := findingsOf(s, "MS-060", idsOf("a", base()).skill)
	if len(fs) != 1 {
		t.Fatalf("want one MS-060 on the skill, got %d", len(fs))
	}
	return fs[0]
}

func TestAcceptanceExpiresReopens(t *testing.T) {
	sk := idsOf("a", base()).skill
	acc := acceptFile(t, entry("MS-060", subject(sk), "2026-12-01", "2026-12-17"))

	s := take(t, withAccepted(t0, acc), oneLaptop(), nil)
	f := skillFinding(t, s)
	if f.State != model.StateAccepted || f.Accepted == nil || f.Accepted.Expires != "2026-12-17" {
		t.Fatalf("finding not accepted: %+v", f)
	}
	for _, sc := range s.Scores {
		for _, p := range sc.Parts {
			if p.Finding == f.ID {
				t.Error("an accepted finding still counts in the score")
			}
		}
	}
	// The last day of an acceptance still holds.
	last := time.Date(2026, 12, 17, 23, 0, 0, 0, time.UTC)
	if f := skillFinding(t, take(t, withAccepted(last, acc), oneLaptop(), nil)); f.State != model.StateAccepted {
		t.Errorf("on its expiry date: %s", f.State)
	}
	// The clock moves past expires: the finding opens again and the report says why.
	later := time.Date(2026, 12, 18, 0, 0, 1, 0, time.UTC)
	s2 := take(t, withAccepted(later, acc), oneLaptop(), s)
	if f := skillFinding(t, s2); f.State != model.StateOpen || f.Accepted != nil {
		t.Errorf("expired acceptance still applied: %+v", f)
	}
	ns := noticesOf(s2, NoticeAcceptExpired)
	if len(ns) != 1 || ns[0].Message != "acceptance expired 2026-12-17" || ns[0].Finding != f.ID {
		t.Errorf("expired notice: %+v", ns)
	}
	d := mustCompare(s, s2)
	if len(d.FindingsNew) != 1 || d.FindingsNew[0].ID != f.ID {
		t.Errorf("the reopened finding is not new in the diff: %+v", d.FindingsNew)
	}
	// And the other way: accepting an open finding closes it as accepted.
	d = mustCompare(take(t, opts(t0), oneLaptop(), nil), s)
	if len(d.FindingsClosed) != 1 || d.FindingsClosed[0].Reason != ClosedAccepted {
		t.Errorf("closed by acceptance: %+v", d.FindingsClosed)
	}
}

func TestAcceptanceTooLongRefused(t *testing.T) {
	sk := idsOf("a", base()).skill
	for name, tc := range map[string]struct {
		entry, why string
		max        int
	}{
		"over the maximum":    {entry("MS-060", subject(sk), "2026-12-01", "2027-12-02"), "accept_max_days (365 days)", 0},
		"over a tenant limit": {entry("MS-060", subject(sk), "2026-12-01", "2027-01-15"), "accept_max_days (30 days)", 30},
		"never expires":       {entry("MS-060", subject(sk), "2026-12-01", ""), "expires is missing", 0},
		"created later":       {entry("MS-060", subject(sk), "2030-01-01", "2030-02-01"), "created is in the future", 0},
		"expires first":       {entry("MS-060", subject(sk), "2026-12-01", "2026-11-01"), "before created", 0},
		"no created":          {entry("MS-060", subject(sk), "", "2026-12-20"), "must be dates", 0},
		"not a date":          {entry("MS-060", subject(sk), "\"2026-12-01\"", "\"next year\""), "must be dates", 0},
		"unknown rule":        {entry("MS-999", subject(sk), "2026-12-01", "2026-12-20"), "not a rule", 0},
		"both targets":        {entry("MS-060", subject(sk)+"\nmatch = { tool = \"claude-code\" }", "2026-12-01", "2026-12-20"), "exactly one", 0},
		"no target":           {entry("MS-060", "", "2026-12-01", "2026-12-20"), "exactly one", 0},
		"bad subject":         {entry("MS-060", `subject = "skill notes"`, "2026-12-01", "2026-12-20"), "not a record ID", 0},
		"unknown key":         {entry("MS-060", subject(sk)+"\nforever = true", "2026-12-01", "2026-12-20"), "unknown key", 0},
		"glob in match key":   {entry("MS-060", `match = { tool_glob = "*" }`, "2026-12-01", "2026-12-20"), "unknown match key", 0},
	} {
		t.Run(name, func(t *testing.T) {
			o := withAccepted(t0, acceptFile(t, tc.entry))
			o.Settings.AcceptMaxDays = tc.max
			s := take(t, o, oneLaptop(), nil)
			if f := skillFinding(t, s); f.State != model.StateOpen {
				t.Errorf("a refused acceptance was applied")
			}
			ns := noticesOf(s, NoticeAcceptInvalid)
			if len(ns) != 1 || ns[0].Entry != 1 || !strings.Contains(ns[0].Message, tc.why) {
				t.Errorf("notice %+v, want one saying %q", ns, tc.why)
			}
		})
	}
	// Exactly at the limit is fine.
	o := withAccepted(t0, acceptFile(t, entry("MS-060", subject(sk), "2026-12-01", "2027-12-01")))
	if f := skillFinding(t, take(t, o, oneLaptop(), nil)); f.State != model.StateAccepted {
		t.Error("365 days must be accepted")
	}
}

func TestStaleAcceptanceListed(t *testing.T) {
	sk := idsOf("a", base()).skill
	acc := acceptFile(t,
		entry("MS-060", subject(sk), "2026-12-01", "2026-12-20"),
		entry("MS-060", subject("skl_00000000beef"), "2026-12-01", "2026-12-20"),
		entry("MS-110", subject(sk), "2026-12-01", "2026-12-20"))
	s := take(t, withAccepted(t0, acc), oneLaptop(), nil)
	ns := noticesOf(s, NoticeAcceptStale)
	if len(ns) != 2 || ns[0].Entry != 2 || ns[1].Entry != 3 {
		t.Errorf("stale notices %+v, want entries 2 and 3", ns)
	}
	if len(noticesOf(s, NoticeAcceptInvalid)) != 0 {
		t.Error("a valid entry was refused")
	}
}

func TestAcceptanceMatchExactOnly(t *testing.T) {
	for _, tc := range []struct {
		match string
		ok    bool
	}{
		{`match = { agent_name = "claude-code" }`, true},
		{`match = { tool = "claude-code", agent_name = "claude-code" }`, true},
		{`match = { agent_name = "Claude-code" }`, false},
		{`match = { agent_name = "claude" }`, false},
		{`match = { agent_name = "claude-code " }`, false},
		{`match = { agent_name = "*" }`, false},
		{`match = { agent_name = "claude-*" }`, false},
		{`match = { tool = "claude-code", agent_name = "codex" }`, false},
		{`match = { server_package = "@example/files-mcp@1.2.0" }`, false}, // the subject is a skill, not a server
		{`match = { repo = "" }`, false},
	} {
		s := take(t, withAccepted(t0, acceptFile(t, entry("MS-060", tc.match, "2026-12-01", "2026-12-20"))), oneLaptop(), nil)
		if got := skillFinding(t, s).State == model.StateAccepted; got != tc.ok {
			t.Errorf("%s: accepted %v, want %v", tc.match, got, tc.ok)
		}
	}
	// A server package match accepts the server's finding and only that.
	b := machine("a", spec{mode: "default", pin: model.PinLatest, skill: sha("v1"), pkg: "@example/files-mcp", name: "claude-code"}, t0, "")
	srv := idsOf("a", base()).server
	open := take(t, opts(t0), []Bundle{b}, nil)
	fs := findingsOf(open, "MS-020", srv)
	if len(fs) != 1 {
		t.Fatalf("want MS-020 on the unpinned server, got %d", len(fs))
	}
	s := take(t, withAccepted(t0, acceptFile(t, entry("MS-020", `match = { server_package = "@example/files-mcp@1.2.0" }`, "2026-12-01", "2026-12-20"))), []Bundle{b}, nil)
	if findingsOf(s, "MS-020", srv)[0].State != model.StateAccepted {
		t.Error("server package match not applied")
	}
	for _, f := range s.Findings {
		if f.Rule != "MS-020" && f.State == model.StateAccepted {
			t.Errorf("%s accepted by an MS-020 entry", f.Rule)
		}
	}
}

func TestAcceptedFileRefused(t *testing.T) {
	for _, bad := range []string{
		"",                                  // no schema line
		"schema = \"muster.weights/1.0\"\n", // another file
		"schema = \"muster.accepted/1.0\"\naccept = 3\n",
		"schema = \"muster.accepted/1.0\"\nextra = 1\n",
		"schema = \"muster.accepted/1.0\"\n[[accept]\n", // not TOML
	} {
		if _, err := ParseAccepted([]byte(bad)); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

func TestAcceptanceLastDayCountsDayAfterDoesNot(t *testing.T) {
	sk := idsOf("a", base()).skill
	acc := acceptFile(t, entry("MS-060", subject(sk), "2026-12-01", "2026-12-07"))
	if f := skillFinding(t, take(t, withAccepted(t0, acc), oneLaptop(), nil)); f.State != model.StateAccepted {
		t.Error("an acceptance is valid through its expires date")
	}
	next := t0.Add(24 * time.Hour)
	s := take(t, withAccepted(next, acc), []Bundle{machine("a", base(), next, "")}, nil)
	if f := skillFinding(t, s); f.State != model.StateOpen {
		t.Error("the day after expires the finding must be open again")
	}
	if len(noticesOf(s, NoticeAcceptExpired)) != 1 {
		t.Errorf("the expiry must be listed: %+v", s.Notices)
	}
}

func TestAnAcceptanceCoversNoHigherSeverityThanItNames(t *testing.T) {
	sk := idsOf("a", base()).skill
	now := take(t, opts(t0), oneLaptop(), nil)
	sev := skillFinding(t, now).Severity
	if sev != model.Medium && sev != model.High {
		t.Fatalf("the finding under test is %s", sev.Name())
	}
	accepting := func(severity string) *Snapshot {
		target := subject(sk)
		if severity != "" {
			target += "\nseverity = \"" + severity + "\""
		}
		return take(t, withAccepted(t0, acceptFile(t, entry("MS-060", target, "2026-12-01", "2026-12-17"))), oneLaptop(), nil)
	}
	for severity, want := range map[string]model.FindingState{
		"": model.StateAccepted, "critical": model.StateAccepted, "high": model.StateAccepted, "low": model.StateOpen, "info": model.StateOpen,
	} {
		s := accepting(severity)
		if got := skillFinding(t, s).State; got != want {
			t.Errorf("severity %q: %s, want %s", severity, got, want)
		}
		outgrown := len(noticesOf(s, NoticeAcceptOutgrown))
		if (want == model.StateOpen) != (outgrown == 1) || len(noticesOf(s, NoticeAcceptStale)) != 0 {
			t.Errorf("severity %q: %+v", severity, s.Notices)
		}
	}
	bad := accepting("severe")
	if len(noticesOf(bad, NoticeAcceptInvalid)) != 1 || skillFinding(t, bad).State != model.StateOpen {
		t.Errorf("a severity that is not one: %+v", bad.Notices)
	}
}

// autoLaptop is one Claude Code agent in auto mode whose autoMode replaces the
// named lists of classifier rules.
func autoLaptop(replaced ...string) []Bundle {
	b := machine("a", base(), t0, "")
	for _, r := range b.Records {
		a, ok := r.(*model.Agent)
		if !ok {
			continue
		}
		var lines []string
		for _, l := range replaced {
			lines = append(lines, l+" "+model.AutoModeReplaces)
		}
		a.Modes["user."+model.ModePermission] = model.T("auto")
		delete(a.Modes, model.ModePermission)
		if len(lines) > 0 {
			a.Modes["user."+model.ModeAutoMode] = model.T(strings.Join(lines, "\n"))
		}
	}
	return []Bundle{b}
}

// autoOpts carries the built-in catalogue, which gives the agent its tools.
func autoOpts(t *testing.T) Options {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	o := opts(t0)
	o.Catalog = cat
	return o
}

func autoAccepting(t *testing.T, acc []Acceptance) Options {
	o := autoOpts(t)
	o.Accepted = acc
	return o
}

func ruleFindings(s *Snapshot, rule string) []model.Finding {
	var out []model.Finding
	for _, f := range s.Findings {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

func TestAnAcceptanceCoversWhatItRecorded(t *testing.T) {
	one := take(t, autoOpts(t), autoLaptop("soft_deny"), nil)
	was := ruleFindings(one, "MS-030")
	if len(was) != 1 || was[0].Severity != model.Critical {
		t.Fatalf("MS-030: %+v", was)
	}
	accepting := func(extra string, lists ...string) *Snapshot {
		target := subject(was[0].Subject) + extra
		acc := acceptFile(t, entry("MS-030", target, "2026-12-01", "2026-12-17"))
		return take(t, autoAccepting(t, acc), autoLaptop(lists...), nil)
	}
	recorded := fmt.Sprintf("\nseverity = \"critical\"\nfindings = [%q]", string(was[0].ID))
	if f := ruleFindings(accepting(recorded, "soft_deny"), "MS-030"); f[0].State != model.StateAccepted {
		t.Errorf("what was accepted: %s", f[0].State)
	}
	s := accepting(recorded, "soft_deny", "hard_deny")
	if f := ruleFindings(s, "MS-030"); f[0].State != model.StateOpen {
		t.Errorf("hard_deny was never accepted: %s", f[0].State)
	}
	ns := noticesOf(s, NoticeAcceptOutgrown)
	if len(ns) != 1 || !strings.Contains(ns[0].Message, "differs") || len(noticesOf(s, NoticeAcceptStale)) != 0 {
		t.Errorf("notices: %+v", s.Notices)
	}
	// An entry with no record cannot say which rules it meant, whatever its severity.
	for _, extra := range []string{"", "\nseverity = \"critical\""} {
		s := accepting(extra, "soft_deny")
		if f := ruleFindings(s, "MS-030"); f[0].State != model.StateOpen || len(noticesOf(s, NoticeAcceptOutgrown)) != 1 {
			t.Errorf("%q: %s %+v", extra, f[0].State, s.Notices)
		}
	}
	// A record that is not one is refused.
	for _, bad := range []string{"\nfindings = \"x\"", "\nfindings = [1]", "\nfindings = [\"nope\"]", "\nfindings = []"} {
		s := accepting(bad, "soft_deny")
		if len(noticesOf(s, NoticeAcceptInvalid)) != 1 || ruleFindings(s, "MS-030")[0].State != model.StateOpen {
			t.Errorf("%q: %+v", bad, s.Notices)
		}
	}
}

func TestAnAcceptanceOfALooseningDoesNotCoverTheNextOne(t *testing.T) {
	before := take(t, autoOpts(t), autoLaptop(), nil)
	one := take(t, autoOpts(t), autoLaptop("soft_deny"), before)
	drift := ruleFindings(one, "MS-110")
	if len(drift) != 1 {
		t.Fatalf("MS-110: %+v", drift)
	}
	accepting := func(extra string) *Snapshot {
		acc := acceptFile(t, entry("MS-110", subject(drift[0].Subject)+extra, "2026-12-01", "2026-12-17"))
		return take(t, autoAccepting(t, acc), autoLaptop("soft_deny", "hard_deny"), one)
	}
	states := func(s *Snapshot) map[model.ID]model.FindingState {
		m := map[model.ID]model.FindingState{}
		for _, f := range ruleFindings(s, "MS-110") {
			m[f.ID] = f.State
		}
		return m
	}
	got := states(accepting(fmt.Sprintf("\nfindings = [%q]", string(drift[0].ID))))
	if len(got) != 2 || got[drift[0].ID] != model.StateAccepted {
		t.Fatalf("the one accepted stays accepted: %v", got)
	}
	for id, st := range got {
		if id != drift[0].ID && st != model.StateOpen {
			t.Errorf("the new loosening is open: %s", st)
		}
	}
	for id, st := range states(accepting("")) {
		if st != model.StateOpen {
			t.Errorf("an entry with no record covers no loosening: %s %s", id, st)
		}
	}
}
