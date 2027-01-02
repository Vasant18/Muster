package msp

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
)

var at = time.Date(2027, 1, 15, 10, 0, 0, 0, time.UTC)

type spec struct {
	slug, agent, host, repo string
	agents                  int
	unknown                 int
	findings                []finding
	expected                *int
	staleHost               bool
	takenAt                 time.Time
}

type finding struct {
	sev    model.Severity
	opened time.Time
	state  model.FindingState
}

func build(s spec) *census.Snapshot {
	if s.takenAt.IsZero() {
		s.takenAt = at
	}
	src := model.SourceID(s.slug, strings.Repeat("0", 63)+"1")
	common := func(k model.Kind, id model.ID) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: s.slug, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: src, Path: model.T("~/" + s.slug + "/evidence-path"), Line: 1}}}
	}
	hostID := model.HostID(s.slug, model.HostLocator([]byte("k"+s.slug), s.host, true))
	snap := &census.Snapshot{Schema: census.Schema, Tenant: s.slug, TakenAt: s.takenAt, Muster: "test",
		Coverage: census.Coverage{HostsCollected: 1, HostsExpected: s.expected}}
	snap.Records = append(snap.Records, &model.Host{Common: common(model.KindHost, hostID), Hostname: model.T(s.host), OS: model.Linux})
	snap.Inputs = []census.Input{{Bundle: "b", Host: hostID, CollectedAt: s.takenAt}}
	if s.staleHost {
		snap.Coverage.StaleHosts = []model.ID{hostID}
	}
	if s.repo != "" {
		snap.Coverage.StaleRepos = []string{s.repo}
	}
	var first model.ID
	for i := range s.agents {
		id := model.AgentID(s.slug, hostID, "tool", "user"+string(rune('a'+i)), "user")
		if i == 0 {
			first = id
		}
		reg := model.RegistryKnown
		if i < s.unknown {
			reg = model.RegistryUnknown
		}
		score := 10 + 30*i
		snap.Records = append(snap.Records, &model.Agent{Common: common(model.KindAgent, id), Name: model.T(s.agent + string(rune('a'+i))),
			AgentKind: model.CodingAgent, Tool: "tool", Host: hostID, Registry: reg, Score: &score})
		snap.Scores = append(snap.Scores, census.Score{Subject: id, Score: score})
	}
	for i, f := range s.findings {
		id := model.FindingID(s.slug, "MS-001", first, []model.ID{model.NewID(s.slug, model.KindSource, "x"+string(rune('a'+i)))})
		snap.Findings = append(snap.Findings, model.Finding{Common: common(model.KindFinding, id), Rule: "MS-001", Subject: first,
			Severity: f.sev, State: f.state, Opened: f.opened, Explanation: model.T(s.slug + " explanation")})
	}
	return snap
}

func open(sev model.Severity, days int) finding {
	return finding{sev: sev, state: model.StateOpen, opened: at.AddDate(0, 0, -days)}
}

func TestSummaryCounts(t *testing.T) {
	exp := 4
	snap := build(spec{slug: "acme", agent: "agent-", host: "h1", agents: 4, unknown: 2, expected: &exp, staleHost: true, repo: "r1",
		findings: []finding{open(model.Critical, 1), open(model.Critical, 30), open(model.High, 6), open(model.High, 8),
			open(model.Low, 0), open(model.Low, -1), {sev: model.Critical, state: model.StateAccepted, opened: at}, {sev: model.High, state: model.StateFixed, opened: at}}})
	got := Summarize(Input{Slug: "acme", Name: model.T("Acme"), Latest: snap})
	want := Tenant{Slug: "acme", TakenAt: at, Agents: 4, UnknownAgents: 2,
		Findings: Severities{Critical: 2, High: 2, Low: 2}, NewThisWeek: 3, TopScore: 100,
		ScoreBands: Bands{Low: 1, Moderate: 1, Elevated: 1, Severe: 1},
		Coverage:   Coverage{HostsCollected: 1, HostsExpected: &exp, StaleHosts: 1, StaleRepos: 1}}
	if got.Slug != want.Slug || got.TakenAt != want.TakenAt || got.Agents != want.Agents || got.UnknownAgents != want.UnknownAgents ||
		got.Findings != want.Findings || got.NewThisWeek != want.NewThisWeek || got.TopScore != want.TopScore ||
		got.ScoreBands != want.ScoreBands || got.Coverage.HostsCollected != 1 || *got.Coverage.HostsExpected != 4 ||
		got.Coverage.StaleHosts != 1 || got.Coverage.StaleRepos != 1 || got.Coverage.StaleSaaS != 0 {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got.Trend != nil || got.TrendNote != NoteFirst {
		t.Errorf("first census: trend %v note %q", got.Trend, got.TrendNote)
	}
}

func TestTrendAgainstPreviousCensus(t *testing.T) {
	prev := build(spec{slug: "acme", agent: "a", host: "h", agents: 2, takenAt: at.AddDate(0, 0, -7),
		findings: []finding{open(model.Critical, 9), open(model.High, 9), open(model.High, 8)}})
	cur := build(spec{slug: "acme", agent: "a", host: "h", agents: 3,
		findings: []finding{open(model.Critical, 9), open(model.Critical, 1), open(model.High, 1)}})
	// the first finding is the same in both censuses; the others are new
	for i := 1; i < 3; i++ {
		cur.Findings[i].ID = model.FindingID("acme", "MS-002", cur.Findings[i].Subject, []model.ID{model.NewID("acme", model.KindSource, "n"+string(rune('a'+i)))})
	}
	got := Summarize(Input{Slug: "acme", Latest: cur, Previous: prev})
	tr := got.Trend
	if tr == nil {
		t.Fatalf("no trend, note %q", got.TrendNote)
	}
	if !tr.Since.Equal(prev.TakenAt) || tr.Agents != 1 || tr.Critical != 1 || tr.High != -1 || tr.Open != 0 || tr.Opened != 2 || tr.Closed != 2 {
		t.Errorf("trend %+v", *tr)
	}
}

func TestTrendNeverReadsAnotherTenant(t *testing.T) {
	cur := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
	other := build(spec{slug: "other", agent: "a", host: "h", agents: 9, findings: []finding{open(model.Critical, 1)}})
	got := Summarize(Input{Slug: "acme", Latest: cur, Previous: other})
	if got.Trend != nil || got.TrendNote != NoteForeignPrevious {
		t.Errorf("trend %+v note %q", got.Trend, got.TrendNote)
	}
}

func TestUnavailableTrendKeepsItsNote(t *testing.T) {
	cur := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
	got := Summarize(Input{Slug: "acme", Latest: cur, PreviousUnreadable: "too-large"})
	if got.Trend != nil || got.TrendNote != "previous-too-large" {
		t.Errorf("note %q", got.TrendNote)
	}
}

func TestForeignRecordsAreLeftOutAndCounted(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
	foreign := build(spec{slug: "other", agent: "foreign-agent", host: "foreign-host", agents: 3, unknown: 3,
		findings: []finding{open(model.Critical, 1)}, staleHost: true})
	snap.Records = append(snap.Records, foreign.Records...)
	snap.Findings = append(snap.Findings, foreign.Findings...)
	snap.Scores = append(snap.Scores, foreign.Scores...)
	snap.Coverage.StaleHosts = append(snap.Coverage.StaleHosts, foreign.Coverage.StaleHosts...)
	got := Summarize(Input{Slug: "acme", Latest: snap, ShareNames: true, ShareHostnames: true})
	if got.Agents != 1 || got.UnknownAgents != 0 || got.Findings.Critical != 0 || got.TopScore != 10 || got.Coverage.StaleHosts != 0 {
		t.Errorf("foreign data counted: %+v", got)
	}
	// 3 agents, 1 host, 1 finding, 3 scores and 1 stale host of the other tenant
	if got.Foreign != 9 {
		t.Errorf("%d foreign items counted, want 9", got.Foreign)
	}
	for _, out := range renderAll(t, Assemble(at, DefaultLimits(1), []Tenant{got}, nil)) {
		if strings.Contains(out, "foreign-") {
			t.Errorf("foreign name in output:\n%s", out)
		}
	}
}

func TestNamesOnlyWhenAllowed(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "agentnamemarker-", host: "hostnamemarker", repo: "reponamemarker",
		agents: 2, staleHost: true})
	cases := []struct {
		share, host     bool
		agents, hosts   bool
		wantNamesObject bool
	}{
		{false, false, false, false, false},
		{true, false, true, false, true},
		{false, true, false, true, true},
		{true, true, true, true, true},
	}
	for _, c := range cases {
		got := Summarize(Input{Slug: "acme", Name: model.T("Acme"), Latest: snap, ShareNames: c.share, ShareHostnames: c.host})
		if (got.Names != nil) != c.wantNamesObject {
			t.Errorf("share %v host %v: names object %v", c.share, c.host, got.Names != nil)
		}
		for format, out := range renderAll(t, Assemble(at, DefaultLimits(1), []Tenant{got}, nil)) {
			for marker, want := range map[string]bool{"agentnamemarker": c.agents, "reponamemarker": c.share, "hostnamemarker": c.host} {
				if has := strings.Contains(out, marker); has != want {
					t.Errorf("share %v host %v %s: %q present=%v want %v\n%s", c.share, c.host, format, marker, has, want, out)
				}
			}
		}
	}
}

func TestNeverHoldsEvidenceOrPaths(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "agent-", host: "host-1", agents: 1, staleHost: true,
		findings: []finding{open(model.Critical, 1)}})
	got := Summarize(Input{Slug: "acme", Name: model.T("Acme"), Latest: snap, ShareNames: true, ShareHostnames: true})
	for format, out := range renderAll(t, Assemble(at, DefaultLimits(1), []Tenant{got}, nil)) {
		for _, bad := range []string{"evidence-path", "explanation", "~/"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s holds %q:\n%s", format, bad, out)
			}
		}
	}
}

func TestNamesAreBounded(t *testing.T) {
	long := strings.Repeat("n", maxNameBytes+1)
	snap := build(spec{slug: "acme", agent: long[:5], host: "h", agents: 9})
	snap.Records[len(snap.Records)-1].(*model.Agent).Name = model.T(long) // the highest score
	got := Summarize(Input{Slug: "acme", Latest: snap, ShareNames: true})
	if len(got.Names.Agents) != maxNames {
		t.Errorf("%d agent names shown, limit %d", len(got.Names.Agents), maxNames)
	}
	if got.Names.Omitted != 9-maxNames {
		t.Errorf("omitted %d, want %d", got.Names.Omitted, 9-maxNames)
	}
	for _, n := range got.Names.Agents {
		if n.Name.Len() > maxNameBytes {
			t.Error("a name over the limit was kept")
		}
	}
}

func TestTotalsOnlyAddNumbers(t *testing.T) {
	a := Summarize(Input{Slug: "a", Latest: build(spec{slug: "a", agent: "x", host: "h", agents: 3, unknown: 1, staleHost: true,
		findings: []finding{open(model.Critical, 1), open(model.High, 20)}}), ShareNames: true})
	e := 5
	b := Summarize(Input{Slug: "b", Latest: build(spec{slug: "b", agent: "y", host: "h", agents: 2, expected: &e, repo: "r",
		findings: []finding{open(model.Critical, 2)}})})
	r := Assemble(at, DefaultLimits(2), []Tenant{b, a}, []Unread{{Slug: "c", Reason: "loose-mode"}})
	want := Totals{Tenants: 2, Unread: 1, Agents: 5, UnknownAgents: 1, Critical: 2, High: 1, NewThisWeek: 2, HostsCollected: 2, HostsExpected: 5,
		StaleInputs: 2}
	if r.Totals != want {
		t.Errorf("totals %+v\nwant   %+v", r.Totals, want)
	}
	if r.Tenants[0].Slug != "a" || r.Tenants[1].Slug != "b" {
		t.Error("tenants are not in slug order")
	}
}

func TestTotalsHoldOnlyNumbers(t *testing.T) {
	rt := reflect.TypeOf(Totals{})
	for f := range rt.Fields() {
		if f.Type.Kind() != reflect.Int {
			t.Errorf("Totals.%s is a %s: totals only add numbers", f.Name, f.Type)
		}
	}
}

func TestAgeAndLimits(t *testing.T) {
	a := Summarize(Input{Slug: "a", Latest: build(spec{slug: "a", agent: "x", host: "h", takenAt: at.Add(-50 * time.Hour)})})
	future := Summarize(Input{Slug: "f", Latest: build(spec{slug: "f", agent: "x", host: "h", takenAt: at.Add(72 * time.Hour)})})
	r := Assemble(at, DefaultLimits(7), []Tenant{a, future}, nil)
	if r.Tenants[0].AgeDays != 2 || r.Tenants[1].AgeDays != 0 {
		t.Errorf("age %d, %d", r.Tenants[0].AgeDays, r.Tenants[1].AgeDays)
	}
	if r.Limits.TenantsFound != 7 || r.Limits.TenantsSkipped != 5 || r.Limits.MaxTenants != MaxTenants {
		t.Errorf("limits %+v", r.Limits)
	}
}

// hostile is a tenant name and agent name that would break every format.
const hostile = "x\x1b[31m|<script>alert(1)</script>=cmd()\u200b\n`"

func TestHostileTextIsEscapedInEveryFormat(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: hostile, repo: hostile, agents: 1, staleHost: true})
	snap.Records[1].(*model.Agent).Name = model.T(hostile)
	got := Summarize(Input{Slug: "acme", Name: model.T(hostile), Latest: snap, ShareNames: true, ShareHostnames: true})
	r := Assemble(at, DefaultLimits(1), []Tenant{got}, nil)
	for format, out := range renderAll(t, r) {
		bad := []string{"\x1b", "\u200b"}
		if format != "table" {
			bad = append(bad, "<script>")
		}
		for _, b := range bad {
			if strings.Contains(out, b) {
				t.Errorf("%s: %q reaches the output", format, b)
			}
		}
		for line := range strings.Lines(out) {
			if strings.HasPrefix(line, "=cmd()") || strings.HasPrefix(line, "`") || strings.HasPrefix(line, "<script>") {
				t.Errorf("%s: hostile text starts a line: %q", format, line)
			}
		}
	}
	var back map[string]any
	if err := json.Unmarshal(JSON(r), &back); err != nil {
		t.Errorf("JSON does not parse: %v", err)
	}
}

func TestJSONHasNoUnknownFields(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: "h", agents: 1, findings: []finding{open(model.High, 1)}})
	r := Assemble(at, DefaultLimits(1), []Tenant{Summarize(Input{Slug: "acme", Name: model.T("Acme"), Latest: snap})}, []Unread{{Slug: "b", Reason: "loose-mode"}})
	var v struct {
		Schema  string `json:"schema"`
		Tenants []struct {
			Slug string `json:"slug"`
		} `json:"tenants"`
		Unread []struct {
			Tenant string `json:"tenant"`
			Reason string `json:"reason"`
		} `json:"unread"`
	}
	dec := json.NewDecoder(bytes.NewReader(JSON(r)))
	if err := dec.Decode(&v); err != nil || v.Schema != Schema || len(v.Tenants) != 1 || len(v.Unread) != 1 {
		t.Fatalf("%v %+v", err, v)
	}
}

func renderAll(t *testing.T, r Report) map[string]string {
	t.Helper()
	return map[string]string{"table": string(Table(r)), "json": string(JSON(r)), "md": string(Markdown(r))}
}

func TestScoreBands(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: "h", agents: 8})
	for i, sc := range []int{0, 24, 25, 49, 50, 74, 75, 100} {
		snap.Scores[i].Score = sc
	}
	got := Summarize(Input{Slug: "acme", Latest: snap})
	if got.ScoreBands != (Bands{Low: 2, Moderate: 2, Elevated: 2, Severe: 2}) || got.TopScore != 100 {
		t.Errorf("bands %+v top %d", got.ScoreBands, got.TopScore)
	}
}

func TestListedNamesAreBounded(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
	long := strings.Repeat("r", maxNameBytes+1)
	snap.Coverage.StaleRepos = []string{long}
	for i := range 12 {
		snap.Coverage.StaleSaaS = append(snap.Coverage.StaleSaaS, "acct"+string(rune('a'+i)))
	}
	got := Summarize(Input{Slug: "acme", Latest: snap, ShareNames: true})
	if len(got.Names.StaleRepos) != 0 || len(got.Names.StaleSaaS) != maxListed || got.Names.Omitted != 1+2 {
		t.Errorf("repos %d, accounts %d, omitted %d", len(got.Names.StaleRepos), len(got.Names.StaleSaaS), got.Names.Omitted)
	}
	if got.Coverage.StaleRepos != 1 || got.Coverage.StaleSaaS != 12 {
		t.Error("the counts must hold what the lists leave out")
	}
}

func TestTopAgentsAreByScore(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "n", host: "h", agents: 3})
	got := Summarize(Input{Slug: "acme", Latest: snap, ShareNames: true})
	if a := got.Names.Agents; len(a) != 3 || a[0].Score < a[1].Score || a[1].Score < a[2].Score {
		t.Errorf("agents %+v", a)
	}
}

func TestNumbersFromASnapshotAreClamped(t *testing.T) {
	snap := build(spec{slug: "acme", agent: "a", host: "h", agents: 2})
	snap.Scores[0].Score, snap.Scores[1].Score = 1_000_000, -5
	huge, neg := 1<<62, -3
	snap.Coverage.HostsCollected, snap.Coverage.HostsExpected = huge, &neg
	got := Summarize(Input{Slug: "acme", Latest: snap})
	if got.TopScore != 100 || got.ScoreBands.Severe != 1 || got.ScoreBands.Low != 1 {
		t.Errorf("scores: top %d bands %+v", got.TopScore, got.ScoreBands)
	}
	if got.Coverage.HostsCollected != maxCount || *got.Coverage.HostsExpected != 0 {
		t.Errorf("coverage %+v", got.Coverage)
	}
}

func TestRendererEscapesWhatItIsGiven(t *testing.T) {
	// a slug is checked before it gets here; the renderers do not rely on that
	tn := Tenant{Slug: hostile, Name: model.T(hostile), TakenAt: at, Names: &Names{StaleHosts: []model.Text{model.T("h")}}}
	r := Assemble(at, DefaultLimits(1), []Tenant{tn}, []Unread{{Slug: hostile, Reason: hostile}})
	for format, out := range renderAll(t, r) {
		if strings.Contains(out, "\x1b") || strings.Contains(out, "\u200b") {
			t.Errorf("%s: a control or invisible character reaches the output", format)
		}
	}
}

func TestTrendDoesNotCountWhatWasNotReadAsClosed(t *testing.T) {
	prev := build(spec{slug: "acme", agent: "a", host: "h", agents: 1, takenAt: at.AddDate(0, 0, -7),
		findings: []finding{open(model.Critical, 9), open(model.High, 9)}})
	for _, r := range prev.Records {
		prev.Inputs[0].Records = append(prev.Inputs[0].Records, r.RecordID())
	}
	cur := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
	cur.Inputs[0].Notes = []model.Note{{Rule: "MS-902", Reason: "collection-note", Path: model.T("notes.txt"),
		Message: model.T("the bundle holds at most 5000 files; the rest were not read")}}
	got := Summarize(Input{Slug: "acme", Latest: cur, Previous: prev})
	tr := got.Trend
	if tr == nil {
		t.Fatalf("no trend, note %q", got.TrendNote)
	}
	if tr.Closed != 0 || tr.NotChecked != 2 || tr.Opened != 0 || tr.Critical != 0 || tr.High != 0 || tr.Open != 0 {
		t.Errorf("trend %+v", *tr)
	}
	out := Report{Tenants: []Tenant{got}}
	for name, text := range map[string]string{"table": string(Table(out)), "markdown": string(Markdown(out))} {
		if !strings.Contains(text, "(2 not checked)") {
			t.Errorf("%s does not say it:\n%s", name, text)
		}
	}
}

func TestTrendDoesNotCountAnAgentThatWasNotReadAsGone(t *testing.T) {
	prev := build(spec{slug: "acme", agent: "a", host: "h", agents: 3, takenAt: at.AddDate(0, 0, -7)})
	for _, r := range prev.Records {
		prev.Inputs[0].Records = append(prev.Inputs[0].Records, r.RecordID())
	}
	for _, c := range []struct {
		name  string
		notes []model.Note
		want  int
	}{
		{"all was read", nil, -2},
		{"not all was read", []model.Note{{Rule: "MS-902", Reason: "collection-note", Path: model.T("notes.txt"),
			Message: model.T("the bundle holds at most 5000 files; the rest were not read")}}, 0},
	} {
		cur := build(spec{slug: "acme", agent: "a", host: "h", agents: 1})
		cur.Inputs[0].Notes = c.notes
		got := Summarize(Input{Slug: "acme", Latest: cur, Previous: prev})
		if got.Trend == nil || got.Trend.Agents != c.want || got.Agents != 1 {
			t.Errorf("%s: %d agents, trend %+v", c.name, got.Agents, got.Trend)
		}
	}
}
