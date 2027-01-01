// Package eval scores a census of a synthetic world; one author wrote the rules and the worlds.
package eval

import (
	"fmt"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/sim"
)

// Observation is one tenant in one week; Diff is against last week, Repeat against itself.
type Observation struct {
	Tenant       string
	Week         int
	Records      []model.Record
	Findings     []model.Finding
	Repos        []Scan
	StaleHosts   []model.ID
	Diff, Repeat *census.Diff
}

// Scan is what Muster said about one repository.
type Scan struct {
	Repo     string
	Records  []model.Record
	Findings []model.Finding
}

// Ratio is a count out of a total.
type Ratio struct{ Got, Of int }

func (r *Ratio) count(got bool) {
	r.Of++
	if got {
		r.Got++
	}
}

func (r Ratio) below(limit float64) bool { return r.Of > 0 && float64(r.Got) < limit*float64(r.Of) }

func (r *Ratio) add(o Ratio) { r.Got, r.Of = r.Got+o.Got, r.Of+o.Of }

// Metrics counts one or more worlds; a lower Benign is better.
type Metrics struct {
	Discovery, Precision, Trifectas, Findings, Owners, Benign, Changes Ratio

	SharedAsOwner, Forbidden, CleanFindings, CleanHosts, Spurious int

	Misses []string
}

// Add puts another world's counts into m.
func (m *Metrics) Add(o Metrics) {
	m.Discovery.add(o.Discovery)
	m.Precision.add(o.Precision)
	m.Trifectas.add(o.Trifectas)
	m.Findings.add(o.Findings)
	m.Owners.add(o.Owners)
	m.Benign.add(o.Benign)
	m.Changes.add(o.Changes)
	m.SharedAsOwner += o.SharedAsOwner
	m.Forbidden += o.Forbidden
	m.CleanFindings += o.CleanFindings
	m.CleanHosts += o.CleanHosts
	m.Spurious += o.Spurious
	m.Misses = append(m.Misses, o.Misses...)
}

// Failures lists the thresholds that are not met.
func (m Metrics) Failures() []string {
	var out []string
	fail := func(bad bool, name string, format string, args ...any) {
		if bad {
			out = append(out, name+": "+fmt.Sprintf(format, args...))
		}
	}
	ratio := func(name string, r Ratio, limit float64) {
		fail(r.below(limit), name, "%d of %d, need %.0f%%", r.Got, r.Of, limit*100)
	}
	ratio("discovery", m.Discovery, 0.95)
	ratio("precision", m.Precision, 0.95)
	ratio("trifecta", m.Trifectas, 1)
	ratio("finding", m.Findings, 1)
	ratio("owner", m.Owners, 0.9)
	ratio("change", m.Changes, 0.98)
	fail(m.SharedAsOwner > 0, "shared", "%d shared accounts given an owner", m.SharedAsOwner)
	fail(m.Forbidden > 0, "forbidden", "%d findings or verdicts that must not appear", m.Forbidden)
	fail(100*m.Benign.Got > m.Benign.Of, "benign", "%d of %d harmless agents flagged, limit 1%%", m.Benign.Got, m.Benign.Of)
	fail(20*m.CleanFindings > m.CleanHosts, "clean", "%d findings on %d clean hosts, limit 0.05 a host", m.CleanFindings, m.CleanHosts)
	fail(m.Spurious > 0, "spurious", "%d changes between censuses of the same input", m.Spurious)
	return out
}

type agentKey struct{ host, user, tool, repo, path string }

func (k agentKey) String() string {
	if k.repo != "" {
		return k.repo + "/" + k.tool + "/" + k.path
	}
	return k.host + "/" + k.user + "/" + k.tool
}

type seen struct {
	agent *model.Agent
	owner string
	rules map[string]model.Severity // the highest severity of each rule
}

// view is one observation with its findings put on the agents they are about.
type view struct {
	agents []*seen
	byKey  map[agentKey][]*seen
	// the agents each finding is about, keyed by the finding's ID
	about    map[model.ID][]*seen
	findings []model.Finding
}

// planted tells apart the agents of one repository by their workflow files.
func look(o Observation, planted map[agentKey]bool) view {
	v := view{byKey: map[agentKey][]*seen{}, about: map[model.ID][]*seen{}}
	v.add(o.Records, o.Findings, func(a *model.Agent, hosts map[model.ID]string) agentKey {
		return agentKey{host: hosts[a.Host], user: a.OSUser.Raw(), tool: a.Tool}
	})
	for _, s := range o.Repos {
		v.add(s.Records, s.Findings, func(a *model.Agent, _ map[model.ID]string) agentKey {
			k := agentKey{repo: s.Repo, tool: a.Tool}
			for _, e := range a.Evidence {
				k.path = e.Path.Raw()
				if planted[k] {
					break
				}
			}
			return k
		})
	}
	return v
}

func (v *view) add(records []model.Record, findings []model.Finding, key func(*model.Agent, map[model.ID]string) agentKey) {
	byID := map[model.ID]model.Record{}
	hosts := map[model.ID]string{}
	owners := map[model.ID]string{}
	for _, r := range records {
		byID[r.RecordID()] = r
		switch x := r.(type) {
		case *model.Host:
			hosts[x.ID] = x.Hostname.Raw()
		case *model.Owner:
			owners[x.ID] = x.Principal.Raw()
		}
	}
	agents := map[model.ID]*seen{}
	evidence := map[string][]*seen{}
	for _, r := range records {
		a, ok := r.(*model.Agent)
		if !ok {
			continue
		}
		s := &seen{agent: a, owner: owners[a.Owner], rules: map[string]model.Severity{}}
		agents[a.ID] = s
		v.agents = append(v.agents, s)
		k := key(a, hosts)
		v.byKey[k] = append(v.byKey[k], s)
		for _, e := range a.Evidence {
			evidence[evidenceKey(e)] = append(evidence[evidenceKey(e)], s)
		}
	}

	var resolve func(model.ID, int) []*seen
	resolve = func(id model.ID, depth int) []*seen {
		if s := agents[id]; s != nil {
			return []*seen{s}
		}
		if depth > 2 {
			return nil
		}
		var next []model.ID
		switch x := byID[id].(type) {
		case *model.Context:
			next = []model.ID{x.Agent}
		case *model.Permission:
			next = []model.ID{x.Context}
		case *model.Hook:
			next = []model.ID{x.Context}
		case *model.Capability:
			next = []model.ID{x.Context}
		case *model.Skill:
			next = []model.ID{x.Agent}
		case *model.Credential:
			next = []model.ID{x.Agent}
		case *model.McpServer:
			next = x.UsedBy
		}
		var out []*seen
		for _, n := range next {
			out = append(out, resolve(n, depth+1)...)
		}
		return out
	}

	for _, f := range findings {
		about := resolve(f.Subject, 0)
		if len(about) == 0 {
			ev := f.Evidence
			if r := byID[f.Subject]; r != nil {
				ev = append(slices.Clone(ev), r.Evidences()...)
			}
			for _, e := range ev {
				about = append(about, evidence[evidenceKey(e)]...)
			}
		}
		for _, s := range about {
			s.rules[f.Rule] = max(s.rules[f.Rule], f.Severity)
		}
		v.about[f.ID] = about
		v.findings = append(v.findings, f)
	}
}

// A source ID belongs to one host; a bare path does not.
func evidenceKey(e model.Evidence) string {
	if e.Source != "" {
		return string(e.Source)
	}
	return e.Path.Raw()
}

type when struct {
	tenant string
	week   int
}

func keyOf(l sim.Locator) agentKey {
	if l.Repo != "" {
		return agentKey{repo: l.Repo, tool: l.Tool, path: l.Path}
	}
	return agentKey{host: l.Host, user: l.User, tool: l.Tool}
}

func open(v model.Verdict) bool {
	return v == model.VerdictTrifecta || v == model.VerdictTrifectaPossible
}

// Only the weeks the truth lists agents for are scored for discovery and precision.
func Score(truth sim.Truth, obs []Observation) Metrics {
	var m Metrics
	planted := map[when]map[agentKey]bool{}
	var weeks []when
	for _, p := range truth.Planted {
		w := when{p.Locator.Tenant, p.Locator.Week}
		if planted[w] == nil {
			planted[w] = map[agentKey]bool{}
			weeks = append(weeks, w)
		}
		planted[w][keyOf(p.Locator)] = true
	}

	views := map[when]view{}
	records := map[when][]model.Record{}
	observed := map[when]Observation{}
	for _, o := range obs {
		w := when{o.Tenant, o.Week}
		views[w] = look(o, planted[w])
		records[w] = o.Records
		observed[w] = o
	}

	for _, w := range weeks {
		for _, s := range views[w].keys() {
			found := planted[w][s.key]
			m.Precision.count(found)
			if !found {
				m.miss("precision", w, "agent not planted: %s", s.key)
			}
		}
	}
	for _, p := range truth.Planted {
		m.scorePlanted(p, views[when{p.Locator.Tenant, p.Locator.Week}])
	}
	m.scoreClean(truth.CleanHosts, obs, views)
	for _, c := range truth.Changes {
		w := when{c.Tenant, c.Week}
		ok := changed(c, observed[w], views[w], records[when{c.Tenant, c.Week - 1}])
		m.Changes.count(ok)
		if !ok {
			m.miss("change", w, "%s %s on %s/%s/%s", c.Kind, c.Rule, c.Host, c.User, c.Tool)
		}
	}
	for _, o := range obs {
		if d := o.Repeat; d != nil {
			n := len(d.Added) + len(d.Removed) + len(d.Changed) + len(d.FindingsNew) + len(d.FindingsClosed) + len(d.Unread) + len(d.FindingsUnread)
			if n > 0 {
				m.Spurious += n
				m.miss("spurious", when{o.Tenant, o.Week}, "%d changes", n)
			}
		}
	}
	return m
}

type keyed struct {
	key  agentKey
	seen *seen
}

// keys lists every observed agent with its identity, in a fixed order.
func (v view) keys() []keyed {
	of := map[*seen]agentKey{}
	for k, list := range v.byKey {
		for _, s := range list {
			of[s] = k
		}
	}
	out := make([]keyed, 0, len(v.agents))
	for _, s := range v.agents {
		out = append(out, keyed{of[s], s})
	}
	return out
}

func (m *Metrics) miss(name string, w when, format string, args ...any) {
	m.Misses = append(m.Misses, fmt.Sprintf("%s: %s week %d: ", name, w.tenant, w.week)+fmt.Sprintf(format, args...))
}

func (m *Metrics) scorePlanted(p sim.Planted, v view) {
	k, w, e := keyOf(p.Locator), when{p.Locator.Tenant, p.Locator.Week}, p.Expect
	found := v.byKey[k]
	m.Discovery.count(len(found) > 0)
	if len(found) == 0 {
		m.miss("discovery", w, "not found: %s", k)
	}
	rules := map[string]model.Severity{}
	verdicts := map[model.Verdict]bool{}
	var owners []string
	for _, s := range found {
		for r, sev := range s.rules {
			rules[r] = max(rules[r], sev)
		}
		verdicts[s.agent.Verdict] = true
		owners = append(owners, s.owner)
	}
	wide := verdicts[model.VerdictTrifecta] || verdicts[model.VerdictTrifectaPossible]

	for _, r := range e.Findings {
		_, ok := rules[r]
		m.Findings.count(ok)
		if !ok {
			m.miss("finding", w, "no %s on %s", r, k)
		}
	}
	for _, r := range e.NoFindings {
		if _, ok := rules[r]; ok {
			m.Forbidden++
			m.miss("forbidden", w, "%s on %s", r, k)
		}
	}
	if want := model.Verdict(e.Verdict); open(want) {
		m.Trifectas.count(verdicts[want])
		if !verdicts[want] {
			m.miss("trifecta", w, "%s is not %s", k, want)
		}
	}
	if len(found) == 0 {
		return
	}
	if e.Verdict == string(model.VerdictNone) {
		if len(e.Findings) > 0 {
			if wide {
				m.Forbidden++
				m.miss("forbidden", w, "trifecta verdict on %s", k)
			}
		} else {
			var high []string
			for r, sev := range rules {
				if sev >= model.Medium && !(r == "MS-100" && e.Owner == "none") {
					high = append(high, r)
				}
			}
			slices.Sort(high)
			m.Benign.count(wide || len(high) > 0)
			if wide || len(high) > 0 {
				m.miss("benign", w, "%s flagged (%s, trifecta %v)", k, strings.Join(high, " "), wide)
			}
		}
	}
	switch e.Owner {
	case "":
	case "none":
		ok := !slices.ContainsFunc(owners, func(o string) bool { return o != "" })
		m.Owners.count(ok)
		if !ok {
			m.SharedAsOwner++
			m.miss("shared", w, "%s given an owner", k)
		}
	default:
		ok := slices.Contains(owners, e.Owner)
		m.Owners.count(ok)
		if !ok {
			m.miss("owner", w, "%s has owner %q, want %q", k, owners, e.Owner)
		}
	}
}

// A finding about another host's agent does not count against the clean hosts.
func (m *Metrics) scoreClean(cleanHosts []string, obs []Observation, views map[when]view) {
	m.CleanHosts = len(cleanHosts)
	for _, o := range obs {
		var here []string
		for _, h := range cleanHosts {
			if tenant, host, ok := strings.Cut(h, "/"); ok && tenant == o.Tenant {
				here = append(here, host)
			}
		}
		if len(here) == 0 {
			continue
		}
		w := when{o.Tenant, o.Week}
		v := views[w]
		other := map[*seen]bool{}
		for k, list := range v.byKey {
			if k.repo == "" && !slices.Contains(here, k.host) {
				for _, s := range list {
					other[s] = true
				}
			}
		}
		for _, f := range v.findings {
			about := v.about[f.ID]
			elsewhere := len(about) > 0 && !slices.ContainsFunc(about, func(s *seen) bool { return !other[s] })
			if f.Severity >= model.Medium && !elsewhere {
				m.CleanFindings++
				m.miss("clean", w, "%s on a clean tenant", f.Rule)
			}
		}
	}
}

func changed(c sim.Change, o Observation, v view, before []model.Record) bool {
	want := agentKey{host: c.Host, user: c.User, tool: c.Tool}
	wanted := func(list []*seen) bool {
		return slices.ContainsFunc(v.byKey[want], func(s *seen) bool { return slices.Contains(list, s) })
	}
	if c.Kind == "stale" {
		return slices.ContainsFunc(before, func(r model.Record) bool {
			h, ok := r.(*model.Host)
			return ok && h.Hostname.Raw() == c.Host && slices.Contains(o.StaleHosts, h.ID)
		})
	}
	if o.Diff == nil {
		return false
	}
	switch c.Kind {
	case "finding":
		return slices.ContainsFunc(v.findings, func(f model.Finding) bool {
			return f.Rule == c.Rule && wanted(v.about[f.ID]) &&
				slices.ContainsFunc(o.Diff.FindingsNew, func(r census.Ref) bool { return r.ID == f.ID })
		})
	case "added":
		return slices.ContainsFunc(o.Diff.Added, func(r census.Ref) bool {
			return slices.ContainsFunc(v.byKey[want], func(s *seen) bool { return s.agent.ID == r.ID })
		})
	case "removed":
		old := look(Observation{Records: before}, nil)
		return slices.ContainsFunc(o.Diff.Removed, func(r census.Ref) bool {
			return slices.ContainsFunc(old.byKey[want], func(s *seen) bool { return s.agent.ID == r.ID })
		})
	}
	return false
}
