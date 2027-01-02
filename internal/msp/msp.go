// Package msp builds the summary a managed service provider reads across its
// tenants. Each tenant's summary is computed from that tenant's own snapshots
// and holds counts, scores and coverage; it holds no evidence, no path and, by
// default, no name. Agent, repository and account names appear only when the
// tenant allows it, and hostnames only when it allows those. The totals add
// numbers and nothing else.
package msp

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
)

// Schema is the JSON schema this package writes.
const Schema = "muster.msp/1.0"

// Limits on what one run reads and shows.
const (
	MaxTenants       = 500
	MaxSnapshotBytes = 64 << 20 // unpacked, per snapshot
	maxNames         = 5        // agent names per tenant
	maxListed        = 10       // hostnames, repositories and accounts per tenant
	maxNameBytes     = 200
	newDays          = 7
	maxCount         = 1 << 31 // a coverage count read from a snapshot
)

// Notes on a trend that is not there.
const (
	NoteFirst           = "first-census"
	NoteForeignPrevious = "previous-wrong-tenant"
)

// Severities counts open findings by severity.
type Severities struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Bands counts agents by score.
type Bands struct {
	Low      int `json:"0-24"`
	Moderate int `json:"25-49"`
	Elevated int `json:"50-74"`
	Severe   int `json:"75-100"`
}

// Coverage is how much of the tenant the census saw.
type Coverage struct {
	HostsCollected int  `json:"hosts_collected"`
	HostsExpected  *int `json:"hosts_expected,omitempty"`
	StaleHosts     int  `json:"stale_hosts"`
	StaleRepos     int  `json:"stale_repos"`
	StaleSaaS      int  `json:"stale_saas"`
}

// Trend is the change since the census before the latest, as differences of
// numbers from the same tenant.
type Trend struct {
	Since    time.Time `json:"since"`
	Agents   int       `json:"agents"`
	Critical int       `json:"critical"`
	High     int       `json:"high"`
	Open     int       `json:"open_findings"`
	Opened   int       `json:"opened"`
	Closed   int       `json:"closed"`
	// NotChecked findings were not found again because their place was not
	// fully read; the differences above count them as still open, and agents
	// not found for that reason as still there.
	NotChecked int `json:"not_checked,omitempty"`
}

// NamedAgent is an agent a tenant allows to be named.
type NamedAgent struct {
	Name  model.Text `json:"name"`
	Score int        `json:"score"`
}

// Names is what a tenant allowed to be named. A list is empty when its own
// setting is off; Names is nil when both are.
type Names struct {
	Agents     []NamedAgent `json:"agents,omitempty"`
	StaleHosts []model.Text `json:"stale_hosts,omitempty"`
	StaleRepos []model.Text `json:"stale_repos,omitempty"`
	StaleSaaS  []model.Text `json:"stale_saas,omitempty"`
	Omitted    int          `json:"omitted,omitempty"` // named things left out: over the limit or too long
}

// Tenant is one tenant's summary.
type Tenant struct {
	Slug          string     `json:"slug"`
	Name          model.Text `json:"name"`
	TakenAt       time.Time  `json:"taken_at"`
	AgeDays       int        `json:"age_days"`
	Agents        int        `json:"agents"`
	UnknownAgents int        `json:"unknown_agents"`
	Findings      Severities `json:"open_findings"`
	NewThisWeek   int        `json:"new_this_week"`
	TopScore      int        `json:"top_score"`
	ScoreBands    Bands      `json:"score_bands"`
	Coverage      Coverage   `json:"coverage"`
	Trend         *Trend     `json:"trend"`
	TrendNote     string     `json:"trend_note,omitempty"`
	Names         *Names     `json:"names,omitempty"`
	Foreign       int        `json:"foreign_dropped,omitempty"` // records of another tenant left out
}

// Input is what one tenant gives the summary.
type Input struct {
	Slug string
	Name model.Text
	// ShareNames lets agent, repository and account names appear;
	// ShareHostnames lets hostnames appear. Both are the tenant's own setting.
	ShareNames, ShareHostnames bool
	Latest                     *census.Snapshot
	Previous                   *census.Snapshot
	// PreviousUnreadable is the reason code when the census before could not be read.
	PreviousUnreadable string
}

// tally is the numbers of one snapshot of one tenant.
type tally struct {
	agents, unknown int
	open            map[model.ID]model.Severity
	foreign         int
	hostnames       map[model.ID]model.Text
	agentRecs       map[model.ID]*model.Agent
}

func count(slug string, s *census.Snapshot) tally {
	t := tally{open: map[model.ID]model.Severity{}, hostnames: map[model.ID]model.Text{}, agentRecs: map[model.ID]*model.Agent{}}
	for _, r := range s.Records {
		if r.Rec().Tenant != slug {
			t.foreign++
			continue
		}
		switch x := r.(type) {
		case *model.Agent:
			t.agents++
			t.agentRecs[x.ID] = x
			if x.Registry == model.RegistryUnknown {
				t.unknown++
			}
		case *model.Host:
			t.hostnames[x.ID] = x.Hostname
		}
	}
	for _, f := range s.Findings {
		if f.Tenant != slug {
			t.foreign++
		} else if f.State == model.StateOpen {
			t.open[f.ID] = f.Severity
		}
	}
	return t
}

func (t tally) severities() Severities {
	var v Severities
	for _, sev := range t.open {
		switch sev {
		case model.Critical:
			v.Critical++
		case model.High:
			v.High++
		case model.Medium:
			v.Medium++
		case model.Low:
			v.Low++
		default:
			v.Info++
		}
	}
	return v
}

// Summarize computes one tenant's summary from its own snapshots. A record,
// finding or score of another tenant is left out and counted.
func Summarize(in Input) Tenant {
	s := in.Latest
	now := count(in.Slug, s)
	out := Tenant{Slug: in.Slug, Name: in.Name, TakenAt: s.TakenAt, Agents: now.agents, UnknownAgents: now.unknown,
		Findings: now.severities(), Foreign: now.foreign}
	for _, f := range s.Findings {
		if f.Tenant == in.Slug && f.State == model.StateOpen && !f.Opened.IsZero() &&
			!f.Opened.Before(s.TakenAt.AddDate(0, 0, -newDays)) && !f.Opened.After(s.TakenAt) {
			out.NewThisWeek++
		}
	}
	scores := map[model.ID]int{}
	for _, sc := range s.Scores {
		if _, ok := now.agentRecs[sc.Subject]; !ok {
			out.Foreign++
			continue
		}
		scores[sc.Subject] = clamp(sc.Score, 100)
	}
	for id := range now.agentRecs {
		sc := scores[id]
		out.TopScore = max(out.TopScore, sc)
		switch {
		case sc >= 75:
			out.ScoreBands.Severe++
		case sc >= 50:
			out.ScoreBands.Elevated++
		case sc >= 25:
			out.ScoreBands.Moderate++
		default:
			out.ScoreBands.Low++
		}
	}
	known := map[model.ID]bool{}
	for id := range now.hostnames {
		known[id] = true
	}
	for _, bundle := range s.Inputs {
		known[bundle.Host] = true
	}
	var staleHosts []model.ID
	for _, h := range s.Coverage.StaleHosts {
		if known[h] {
			staleHosts = append(staleHosts, h)
		} else {
			out.Foreign++
		}
	}
	c := s.Coverage
	out.Coverage = Coverage{HostsCollected: clamp(c.HostsCollected, maxCount), StaleHosts: len(staleHosts),
		StaleRepos: len(c.StaleRepos), StaleSaaS: len(c.StaleSaaS)}
	if c.HostsExpected != nil {
		v := clamp(*c.HostsExpected, maxCount)
		out.Coverage.HostsExpected = &v
	}
	out.trend(in, now)
	if in.ShareNames || in.ShareHostnames {
		out.Names = names(in, now, staleHosts)
	}
	return out
}

// clamp keeps a number from a snapshot in 0..hi, so a tampered file cannot
// break the schema or overflow a total.
func clamp(v, hi int) int { return min(max(v, 0), hi) }

func (t *Tenant) trend(in Input, now tally) {
	switch {
	case in.PreviousUnreadable != "":
		t.TrendNote = "previous-" + in.PreviousUnreadable
		return
	case in.Previous == nil:
		t.TrendNote = NoteFirst
		return
	case in.Previous.Tenant != in.Slug:
		t.TrendNote = NoteForeignPrevious
		return
	}
	d, err := census.Compare(in.Previous, in.Latest)
	if err != nil {
		t.TrendNote = NoteForeignPrevious
		return
	}
	before := count(in.Slug, in.Previous)
	after, unread := maps.Clone(now.open), 0
	for _, f := range d.FindingsUnread {
		if sev, ok := before.open[f.ID]; ok {
			after[f.ID] = sev
			unread++
		}
	}
	agents := now.agents
	for _, r := range d.Unread {
		if _, ok := before.agentRecs[r.ID]; ok {
			agents++
		}
	}
	b, a := before.severities(), tally{open: after}.severities()
	tr := &Trend{Since: in.Previous.TakenAt, Agents: agents - before.agents, Critical: a.Critical - b.Critical, High: a.High - b.High,
		Open: len(after) - len(before.open), NotChecked: unread}
	for id := range now.open {
		if _, ok := before.open[id]; !ok {
			tr.Opened++
		}
	}
	for id := range before.open {
		if _, ok := after[id]; !ok {
			tr.Closed++
		}
	}
	t.Trend = tr
}

func names(in Input, now tally, staleHosts []model.ID) *Names {
	n := &Names{}
	if in.ShareNames {
		type ranked struct {
			a  *model.Agent
			sc int
		}
		scores := map[model.ID]int{}
		for _, sc := range in.Latest.Scores {
			scores[sc.Subject] = clamp(sc.Score, 100)
		}
		var all []ranked
		for id, a := range now.agentRecs {
			all = append(all, ranked{a, scores[id]})
		}
		slices.SortFunc(all, func(x, y ranked) int { return cmp.Or(cmp.Compare(y.sc, x.sc), cmp.Compare(x.a.ID, y.a.ID)) })
		for _, r := range all {
			if len(n.Agents) < maxNames && r.a.Name.Len() <= maxNameBytes {
				n.Agents = append(n.Agents, NamedAgent{Name: r.a.Name, Score: r.sc})
			} else {
				n.Omitted++
			}
		}
		n.StaleRepos = list(model.Texts(in.Latest.Coverage.StaleRepos...), &n.Omitted)
		n.StaleSaaS = list(model.Texts(in.Latest.Coverage.StaleSaaS...), &n.Omitted)
	}
	if in.ShareHostnames {
		var hosts []model.Text
		for _, id := range staleHosts {
			if h, ok := now.hostnames[id]; ok {
				hosts = append(hosts, h)
			} else {
				n.Omitted++
			}
		}
		n.StaleHosts = list(hosts, &n.Omitted)
	}
	return n
}

// list wraps names for output, keeping at most maxListed that are not too long.
func list(in []model.Text, omitted *int) []model.Text {
	var out []model.Text
	for _, s := range in {
		if len(out) < maxListed && s.Len() <= maxNameBytes {
			out = append(out, s)
		} else {
			*omitted++
		}
	}
	return out
}

// Unread is a tenant that could not be summarised: its slug and a reason code.
type Unread struct {
	Slug   string `json:"tenant"`
	Reason string `json:"reason"`
}

// Totals add the tenants' numbers. They hold nothing else.
type Totals struct {
	Tenants        int `json:"tenants"`
	Unread         int `json:"unread"`
	Agents         int `json:"agents"`
	UnknownAgents  int `json:"unknown_agents"`
	Critical       int `json:"critical"`
	High           int `json:"high"`
	NewThisWeek    int `json:"new_this_week"`
	HostsCollected int `json:"hosts_collected"`
	HostsExpected  int `json:"hosts_expected"` // only tenants that set it
	StaleInputs    int `json:"stale_inputs"`
}

// RunLimits says how much of the home one run read.
type RunLimits struct {
	MaxTenants       int `json:"max_tenants"`
	MaxSnapshotBytes int `json:"max_snapshot_bytes"`
	TenantsFound     int `json:"tenants_found"`
	TenantsSkipped   int `json:"tenants_skipped"` // found, over the limit, not opened
}

// Report is what `muster msp` prints.
type Report struct {
	Now     time.Time
	Limits  RunLimits
	Totals  Totals
	Tenants []Tenant
	Unread  []Unread
}

// DefaultLimits are the limits of a run over found tenants.
func DefaultLimits(found int) RunLimits {
	return RunLimits{MaxTenants: MaxTenants, MaxSnapshotBytes: MaxSnapshotBytes, TenantsFound: found}
}

// Assemble sorts the summaries by slug, sets each snapshot's age at now and
// adds the totals. lim says what limits the run had and how many tenants the
// home has.
func Assemble(now time.Time, lim RunLimits, tenants []Tenant, unread []Unread) Report {
	r := Report{Now: now, Tenants: slices.Clone(tenants), Unread: slices.Clone(unread)}
	slices.SortFunc(r.Tenants, func(a, b Tenant) int { return cmp.Compare(a.Slug, b.Slug) })
	slices.SortFunc(r.Unread, func(a, b Unread) int { return cmp.Compare(a.Slug, b.Slug) })
	r.Totals.Tenants, r.Totals.Unread = len(r.Tenants), len(r.Unread)
	for i := range r.Tenants {
		t := &r.Tenants[i]
		t.AgeDays = max(0, int(now.Sub(t.TakenAt)/(24*time.Hour)))
		r.Totals.Agents += t.Agents
		r.Totals.UnknownAgents += t.UnknownAgents
		r.Totals.Critical += t.Findings.Critical
		r.Totals.High += t.Findings.High
		r.Totals.NewThisWeek += t.NewThisWeek
		r.Totals.HostsCollected += t.Coverage.HostsCollected
		if t.Coverage.HostsExpected != nil {
			r.Totals.HostsExpected += *t.Coverage.HostsExpected
		}
		r.Totals.StaleInputs += t.Coverage.StaleHosts + t.Coverage.StaleRepos + t.Coverage.StaleSaaS
	}
	r.Limits = lim
	r.Limits.TenantsSkipped = max(0, lim.TenantsFound-len(r.Tenants)-len(r.Unread))
	return r
}
