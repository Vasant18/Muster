// Package report turns one tenant's census into the files a person reads:
// report.html, report.md, census.json, audit.csv and diff.md. Renderers
// return bytes and touch no files; every string learned from evidence is a
// model.Text and reaches output only through safeout.
package report

import (
	"cmp"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Schema is the census.json schema this package writes.
const Schema = "muster.census/1.0"

// Snapshot is the renderers' input: one tenant's census, as the census
// package takes it. A renderer is given one tenant's value and nothing else.
type Snapshot struct {
	Tenant         string     // slug
	Org            model.Text // display name, from tenant.toml
	TakenAt        time.Time
	Muster         string // Muster version
	CatalogVersion string
	Collectors     map[string]string // collector name to version
	Inputs         []Bundle
	Coverage       Coverage
	Records        []model.Record // every record but findings
	Findings       []model.Finding
	Scores         []analysis.Score
	Registry       *Registry // nil when no AgentShield registry export was read
	Notices        []Notice
}

// Notice is something the census says about its own input that is not a
// finding, such as a rule a SaaS import could not evaluate.
type Notice struct {
	Reason  string
	Scope   model.Text // the account or host it is about
	Message string
}

// Registry is the AgentShield registry export the census compared against.
type Registry struct {
	Tenant       string // slug of the tenant whose registry export this is
	ComparedAt   time.Time
	SourceSHA256 string
	Stale        []model.Text // registered names not seen in the census
}

// Limits are what a census cannot see. The report prints them and
// census.json carries them.
var Limits = []string{
	"Muster reads configuration and metadata; it does not see what an agent did or will do.",
	"Agents on hosts that were not collected are not counted.",
	"A server's tools come from the catalogue or its configuration, not from running it.",
	"Secret values are never read: a credential is listed by place, name and fingerprint.",
}

// Bundle is one collection bundle read into the census.
type Bundle struct {
	Tenant      string // slug the bundle's manifest names
	Name        model.Text
	SHA256      string
	Host        model.ID
	CollectedAt time.Time
	Repo        model.Text // set for a repository bundle
	SaaS        model.Text // set for a SaaS import: "vendor:account"
	LowCode     model.Text // set for a low-code import: "platform:account"
	Network     model.Text // set for a network import: its source
	Cloud       model.Text // set for a cloud import: "provider:account"
	Agents      []model.ID // the agents of a repository bundle, SaaS, low-code, network or cloud import
}

// Coverage says how much of the tenant the census saw.
type Coverage struct {
	HostsExpected   int
	HostsCollected  int
	FilesRead       int
	FilesSkipped    int
	FilesUnparsed   int
	StaleHosts      []model.ID
	ReposScanned    int
	StaleRepos      []model.Text
	SaaSAccounts    int
	StaleSaaS       []model.Text
	LowCodeAccounts int
	StaleLowCode    []model.Text
	NetworkSources  int
	StaleNetwork    []model.Text
	CloudAccounts   int
	StaleCloud      []model.Text
}

// Diff is what changed between two censuses of one tenant, as census.Diff
// finds it. Lists are rendered in the order given after sorting by ID.
type Diff struct {
	Tenant         string // slug; records of another tenant are left out
	From, To       time.Time
	Added          []model.Record
	Removed        []model.Record
	Changed        []Change
	FindingsNew    []model.Finding
	FindingsClosed []Closed
	// Unread and FindingsUnread are of the earlier census only, and neither
	// removed nor closed: their place was not fully read this time.
	Unread         []model.Record
	FindingsUnread []model.Finding
	CoverageFrom   Coverage
	CoverageTo     Coverage
	Repos          map[model.ID]model.Text // agent to repository, in either census
	SaaS           map[model.ID]model.Text // agent to SaaS account, in either census
	LowCode        map[model.ID]model.Text // agent to low-code account, in either census
	Cloud          map[model.ID]model.Text // agent to cloud account, in either census
	// OpenBefore counts the earlier census's open findings by severity; nil
	// when the caller does not know.
	OpenBefore map[model.Severity]int
}

// Change is one record whose fields changed.
type Change struct {
	Tenant string // slug of the record's tenant
	ID     model.ID
	Kind   model.Kind
	Fields []FieldChange
}

// FieldChange is one leaf that differs. Path is a JSON Pointer whose keys
// come from customer files, so all three are hostile text.
type FieldChange struct {
	Path, Old, New model.Text
}

// Closed is a finding open before and not now.
type Closed struct {
	Finding model.Finding
	Reason  string // fixed, accepted or subject removed
}

// view indexes a snapshot for the renderers. It copies nothing it changes.
type view struct {
	s         Snapshot
	cat       *catalog.Catalog
	byID      map[model.ID]model.Record
	agents    []*model.Agent // by score descending, then ID
	scores    map[model.ID]analysis.Score
	findings  []model.Finding // by severity descending, rule, ID
	byAgent   map[model.ID][]model.Finding
	foreign   int // records of another tenant left out
	repoOf    map[model.ID]model.Text
	saasOf    map[model.ID]model.Text
	lowcodeOf map[model.ID]model.Text
	netOf     map[model.ID]model.Text
	cloudOf   map[model.ID]model.Text
}

func newView(s Snapshot, cat *catalog.Catalog) *view {
	if cat == nil {
		cat = builtin()
	}
	s, foreign := s.OwnOnly()
	v := &view{s: s, cat: cat, foreign: foreign, byID: map[model.ID]model.Record{}, scores: map[model.ID]analysis.Score{},
		byAgent: map[model.ID][]model.Finding{}, repoOf: map[model.ID]model.Text{}, saasOf: map[model.ID]model.Text{}, lowcodeOf: map[model.ID]model.Text{},
		netOf: map[model.ID]model.Text{}, cloudOf: map[model.ID]model.Text{}}
	for _, in := range s.Inputs {
		for _, id := range in.Agents {
			if !in.Network.IsZero() {
				v.netOf[id] = in.Network
			} else if !in.SaaS.IsZero() {
				v.saasOf[id] = in.SaaS
			} else if !in.LowCode.IsZero() {
				v.lowcodeOf[id] = in.LowCode
			} else if !in.Cloud.IsZero() {
				v.cloudOf[id] = in.Cloud
			} else {
				v.repoOf[id] = in.Repo
			}
		}
	}
	for _, r := range s.Records {
		v.byID[r.RecordID()] = r
		if a, ok := r.(*model.Agent); ok {
			v.agents = append(v.agents, a)
		}
	}
	for _, sc := range s.Scores {
		v.scores[sc.Agent] = sc
	}
	slices.SortFunc(v.agents, func(a, b *model.Agent) int {
		return cmp.Or(cmp.Compare(v.score(b), v.score(a)), cmp.Compare(a.ID, b.ID))
	})
	v.findings = slices.Clone(s.Findings)
	slices.SortFunc(v.findings, compareFindings)
	byFinding := map[model.ID]model.Finding{}
	for _, f := range v.findings {
		byFinding[f.ID] = f
	}
	for _, a := range v.agents {
		seen := map[model.ID]bool{}
		for _, p := range v.scores[a.ID].Parts {
			if f, ok := byFinding[p.Finding]; ok && !seen[f.ID] {
				seen[f.ID] = true
				v.byAgent[a.ID] = append(v.byAgent[a.ID], f)
			}
		}
		for _, f := range v.findings {
			if !seen[f.ID] && v.agentOf(f.Subject) == a.ID {
				seen[f.ID] = true
				v.byAgent[a.ID] = append(v.byAgent[a.ID], f)
			}
		}
		slices.SortFunc(v.byAgent[a.ID], compareFindings)
	}
	return v
}

func builtin() *catalog.Catalog {
	c, err := catalog.Builtin()
	if err != nil {
		return &catalog.Catalog{}
	}
	return c
}

func compareFindings(a, b model.Finding) int {
	return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.ID, b.ID))
}

// score is the agent's score from the scores list, else from the record.
func (v *view) score(a *model.Agent) int {
	if s, ok := v.scores[a.ID]; ok {
		return s.Value
	}
	if a.Score != nil {
		return *a.Score
	}
	return 0
}

// agentOf follows a record to the agent it belongs to, if any.
func (v *view) agentOf(id model.ID) model.ID {
	for range 4 { // capability → context → agent is the longest chain
		switch r := v.byID[id].(type) {
		case *model.Agent:
			return r.ID
		case *model.Context:
			id = r.Agent
		case *model.Capability:
			id = r.Context
		case *model.Permission:
			id = r.Context
		case *model.Hook:
			id = r.Context
		case *model.Skill:
			id = r.Agent
		case *model.Credential:
			id = r.Agent
		default:
			return ""
		}
	}
	return ""
}

// classes lists the capability classes of an agent's contexts, in
// model.Classes order.
func (v *view) classes(a *model.Agent) []model.Class {
	has := map[model.Class]bool{}
	for _, r := range v.s.Records {
		if c, ok := r.(*model.Capability); ok && v.agentOf(c.Context) == a.ID {
			has[c.Class] = true
		}
	}
	var out []model.Class
	for _, c := range model.Classes {
		if has[c] {
			out = append(out, c)
		}
	}
	return out
}

func (v *view) owner(a *model.Agent) (model.Owner, bool) {
	o, ok := v.byID[a.Owner].(*model.Owner)
	if !ok {
		return model.Owner{}, false
	}
	return *o, true
}

// open lists the findings still open.
func (v *view) open() []model.Finding {
	var out []model.Finding
	for _, f := range v.findings {
		if f.State == model.StateOpen {
			out = append(out, f)
		}
	}
	return out
}

func (v *view) count(sev model.Severity) int {
	n := 0
	for _, f := range v.open() {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

func (v *view) trifecta() int {
	n := 0
	for _, a := range v.agents {
		if a.Verdict == model.VerdictTrifecta {
			n++
		}
	}
	return n
}

func (v *view) unknown() int {
	n := 0
	for _, a := range v.agents {
		if a.Registry == model.RegistryUnknown {
			n++
		}
	}
	return n
}

// unparsed lists the sources that could not be read as their format.
func (v *view) unparsed() []*model.Source {
	var out []*model.Source
	for _, r := range v.s.Records {
		if s, ok := r.(*model.Source); ok && s.Parse != model.ParseOK && s.Parse != model.ParseNotes && s.Parse != "" {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *model.Source) int { return cmp.Compare(a.ID, b.ID) })
	return out
}

// added counts the agents a diff lists as new.
func added(d *Diff) int {
	if d == nil {
		return 0
	}
	n := 0
	for _, r := range d.Added {
		if r.RecordKind() == model.KindAgent {
			n++
		}
	}
	return n
}

func sortedRecords(rs []model.Record) []model.Record {
	out := slices.Clone(rs)
	slices.SortFunc(out, func(a, b model.Record) int { return cmp.Compare(a.RecordID(), b.RecordID()) })
	return out
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "an unknown time"
	}
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
