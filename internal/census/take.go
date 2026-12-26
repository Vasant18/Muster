package census

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

// Bundle is one opened, verified bundle: what a collector found on one host.
type Bundle struct {
	Name          string
	SHA256        string
	Host          model.ID
	CollectedAt   time.Time
	Collectors    map[string]string // collector name -> version
	Records       []model.Record
	Notes         []model.Note
	FilesRead     int
	FilesSkipped  int
	FilesUnparsed int
}

// Settings are the tenant settings a snapshot uses. Zero values take the
// tenant defaults.
type Settings struct {
	HostStaleDays       int // default 30
	RegistryStaleDays   int // default 30
	AcceptMaxDays       int // default 365
	ExpectedHosts       int // 0: not set
	SkillSourcesAllowed []string
}

func (s Settings) withDefaults() Settings {
	if s.HostStaleDays <= 0 {
		s.HostStaleDays = 30
	}
	if s.RegistryStaleDays <= 0 {
		s.RegistryStaleDays = 30
	}
	if s.AcceptMaxDays <= 0 {
		s.AcceptMaxDays = 365
	}
	return s
}

// Options are everything a snapshot is taken with besides the bundles.
type Options struct {
	Tenant         string
	Muster         string // this build's version
	Clock          clock.Clock
	Settings       Settings
	Catalog        *catalog.Catalog
	CatalogVersion string
	Weights        analysis.Weights
	Accepted       []Acceptance // accepted.toml; nil when there is none
	Registry       *Registry    // nil: the registry is not compared
	Owners         []analysis.OwnerEntry
	Authors        []analysis.Commit
}

// ErrInput is returned when the bundles or the previous snapshot cannot make
// a snapshot.
var ErrInput = errors.New("census: bad input")

// maxClockSkew is how far ahead of the snapshot clock a bundle's collection
// time may be: a host's clock runs a little fast, but a bundle from the
// future would stay fresh forever.
const maxClockSkew = 24 * time.Hour

var hexDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Take builds the snapshot for one run. previous is the tenant's latest
// snapshot, or nil for the first one. Hosts not in bundles keep their records
// from previous until they are older than host_stale_days.
func Take(opt Options, bundles []Bundle, previous *Snapshot) (*Snapshot, error) {
	if !model.ValidSlug(opt.Tenant) {
		return nil, fmt.Errorf("%w: tenant", ErrInput)
	}
	if opt.Clock == nil {
		return nil, fmt.Errorf("%w: no clock", ErrInput)
	}
	if previous != nil {
		if _, err := model.CheckSchema(previous.Schema, SchemaKind, SchemaMajor); err != nil {
			return nil, err
		}
		if previous.Tenant != opt.Tenant {
			return nil, fmt.Errorf("%w: the previous snapshot belongs to another tenant", ErrInput)
		}
	}
	set := opt.Settings.withDefaults()
	now := opt.Clock.Now().UTC()
	today := now.Truncate(24 * time.Hour)
	bs, err := checkBundles(opt.Tenant, bundles, previous, now)
	if err != nil {
		return nil, err
	}

	snap := &Snapshot{Schema: Schema, Tenant: opt.Tenant, TakenAt: now, Muster: opt.Muster,
		Versions: Versions{Catalog: opt.CatalogVersion}}
	merged := map[model.ID]model.Record{}
	runHosts := map[model.ID]bool{}
	for _, b := range bs {
		runHosts[b.Host] = true
		in := Input{Bundle: b.Name, SHA256: b.SHA256, Host: b.Host, CollectedAt: b.CollectedAt.UTC(),
			FilesRead: b.FilesRead, FilesSkipped: b.FilesSkipped, FilesUnparsed: b.FilesUnparsed, Notes: b.Notes}
		for _, r := range b.Records {
			c := clone(r)
			c.Rec().LastSeen = b.CollectedAt.UTC()
			stripDerived(c)
			if old, ok := merged[c.RecordID()]; ok {
				c.Rec().Evidence = append(c.Rec().Evidence, old.Rec().Evidence...)
			}
			c.Rec().Evidence = sortEvidence(c.Rec().Evidence)
			merged[c.RecordID()] = c
			in.Records = append(in.Records, c.RecordID())
		}
		slices.Sort(in.Records)
		in.Records = slices.Compact(in.Records)
		snap.Inputs = append(snap.Inputs, in)
		for k, v := range b.Collectors {
			if snap.Versions.Collectors == nil {
				snap.Versions.Collectors = map[string]string{}
			}
			snap.Versions.Collectors[k] = v
		}
	}

	var prevIdx map[model.ID]model.Record
	var prevCollected []model.Record
	if previous != nil {
		prevIdx = previous.index()
		snap.Inputs = append(snap.Inputs, carryForward(previous, prevIdx, runHosts, merged, now, set.HostStaleDays)...)
		prevCollected = collected(previous, prevIdx)
	}

	agents := []*model.Agent{}
	for _, id := range slices.Sorted(maps.Keys(merged)) {
		if a, ok := merged[id].(*model.Agent); ok {
			agents = append(agents, a)
		}
	}
	var stale []analysis.StaleEntry
	if opt.Registry != nil {
		var prevState *RegistryState
		if previous != nil {
			prevState = previous.Registry
		}
		var notes []Notice
		stale, snap.Registry, notes = compareRegistry(opt.Tenant, agents, opt.Registry, prevState, now, set.RegistryStaleDays)
		snap.Notices = append(snap.Notices, notes...)
	} else {
		for _, a := range agents {
			a.Registry = model.RegistryNotCompared
		}
		snap.Notices = append(snap.Notices, Notice{Reason: NoticeRegistryOff, Message: "registry not compared"})
	}

	records := make([]model.Record, 0, len(merged))
	for _, id := range slices.Sorted(maps.Keys(merged)) {
		records = append(records, merged[id])
	}
	in := analysis.Input{Records: records, Previous: prevCollected, Catalog: opt.Catalog, Weights: opt.Weights,
		Owners: opt.Owners, Authors: opt.Authors, RegistryLoaded: opt.Registry != nil, Stale: stale,
		SkillSourcesAllowed: set.SkillSourcesAllowed, Now: now}
	for _, x := range snap.Inputs {
		if !x.Stale {
			in.Notes = append(in.Notes, x.Notes...)
		}
	}
	res := analysis.Run(in)
	if len(opt.Accepted) > 0 {
		accepted, notes := resolveAccepted(opt.Accepted, res.Findings, newRecordIndex(records), today, set.AcceptMaxDays)
		snap.Notices = append(snap.Notices, notes...)
		if len(accepted) > 0 {
			in.Accepted = accepted
			res = analysis.Run(in)
		}
	}

	for i := range res.Agents {
		merged[res.Agents[i].ID] = &res.Agents[i]
	}
	for i := range res.Contexts {
		merged[res.Contexts[i].ID] = &res.Contexts[i]
	}
	for i := range res.Capabilities {
		if _, ok := merged[res.Capabilities[i].ID]; !ok {
			merged[res.Capabilities[i].ID] = &res.Capabilities[i]
		}
	}
	for i := range res.Owners {
		if _, ok := merged[res.Owners[i].ID]; !ok {
			merged[res.Owners[i].ID] = &res.Owners[i]
		}
	}
	for _, id := range slices.Sorted(maps.Keys(merged)) {
		r := merged[id]
		c := r.Rec()
		if c.LastSeen.IsZero() {
			c.LastSeen = now
		}
		c.FirstSeen = c.LastSeen
		if p := prevIdx[id]; p != nil && !p.Rec().FirstSeen.IsZero() && p.Rec().FirstSeen.Before(c.FirstSeen) {
			c.FirstSeen = p.Rec().FirstSeen
		}
		if err := model.SetHash(r); err != nil {
			return nil, err
		}
		snap.Records = append(snap.Records, r)
	}

	prevFindings := map[model.ID]model.Finding{}
	if previous != nil {
		for _, f := range previous.Findings {
			prevFindings[f.ID] = f
		}
	}
	for _, f := range res.Findings {
		if p, ok := prevFindings[f.ID]; ok && !p.Opened.IsZero() {
			f.Opened = p.Opened
		}
		if f.LastSeen.IsZero() {
			f.LastSeen = now
		}
		if err := model.SetHash(&f); err != nil {
			return nil, err
		}
		snap.Findings = append(snap.Findings, f)
	}
	slices.SortFunc(snap.Findings, func(a, b model.Finding) int {
		return cmp.Or(cmp.Compare(b.Severity, a.Severity), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.ID, b.ID))
	})
	for _, s := range res.Scores {
		sc := Score{Subject: s.Agent, Score: s.Value, Parts: []Part{}}
		for _, p := range s.Parts {
			sc.Parts = append(sc.Parts, Part{Rule: p.Rule, Points: p.Points, Finding: p.Finding})
		}
		for _, m := range s.Modifiers {
			sc.Modifiers = append(sc.Modifiers, Modifier{Name: m.Name, Factor: m.Factor})
		}
		snap.Scores = append(snap.Scores, sc)
	}
	slices.SortFunc(snap.Scores, func(a, b Score) int {
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(a.Subject, b.Subject))
	})
	slices.SortFunc(snap.Inputs, func(a, b Input) int {
		return cmp.Or(cmp.Compare(a.Host, b.Host), a.CollectedAt.Compare(b.CollectedAt), cmp.Compare(a.Bundle, b.Bundle))
	})
	snap.Coverage = coverage(snap.Inputs, set.ExpectedHosts)
	return snap, nil
}

// checkBundles refuses bundles that are malformed or hold records of another
// tenant, and orders them oldest first so the newest copy of a record wins.
func checkBundles(tenant string, bundles []Bundle, previous *Snapshot, now time.Time) ([]Bundle, error) {
	bs := slices.Clone(bundles)
	seen := map[string]bool{}
	newest := map[model.ID]time.Time{}
	if previous != nil {
		for _, in := range previous.Inputs {
			if in.CollectedAt.After(newest[in.Host]) {
				newest[in.Host] = in.CollectedAt
			}
		}
	}
	for i, b := range bs {
		switch {
		case b.Host.Kind() != model.KindHost:
			return nil, fmt.Errorf("%w: bundle %d has no host ID", ErrInput, i)
		case !hexDigest.MatchString(b.SHA256):
			return nil, fmt.Errorf("%w: bundle %d has no digest", ErrInput, i)
		case seen[b.SHA256]:
			return nil, fmt.Errorf("%w: bundle %d is given twice", ErrInput, i)
		case b.CollectedAt.IsZero():
			return nil, fmt.Errorf("%w: bundle %d has no collection time", ErrInput, i)
		case b.CollectedAt.After(now.Add(maxClockSkew)):
			return nil, fmt.Errorf("%w: bundle %d was collected in the future", ErrInput, i)
		case b.CollectedAt.Before(newest[b.Host]):
			return nil, fmt.Errorf("%w: bundle %d is older than the snapshot's data for its host", ErrInput, i)
		}
		seen[b.SHA256] = true
		for _, r := range b.Records {
			if r == nil || r.Rec().Tenant != tenant || !r.RecordID().Valid() || r.RecordID().Kind() != r.RecordKind() {
				return nil, fmt.Errorf("%w: bundle %d holds a record that is not this tenant's", ErrInput, i)
			}
			if r.RecordKind() == model.KindFinding {
				return nil, fmt.Errorf("%w: bundle %d holds a finding; findings come only from the analysis", ErrInput, i)
			}
		}
	}
	slices.SortStableFunc(bs, func(a, b Bundle) int {
		return cmp.Or(a.CollectedAt.Compare(b.CollectedAt), cmp.Compare(a.Name, b.Name), cmp.Compare(a.SHA256, b.SHA256))
	})
	return bs, nil
}

// carryForward keeps the previous inputs of hosts not collected in this run.
// Their records keep last_seen; a host older than staleDays is kept only as
// a stale input, without records.
func carryForward(prev *Snapshot, prevIdx map[model.ID]model.Record, runHosts map[model.ID]bool,
	merged map[model.ID]model.Record, now time.Time, staleDays int) []Input {
	var out []Input
	for _, in := range prev.Inputs {
		if runHosts[in.Host] {
			continue
		}
		in.Carried = true
		if in.Stale || now.Sub(in.CollectedAt) > time.Duration(staleDays)*24*time.Hour {
			in.Stale, in.Records, in.Notes = true, nil, nil
			out = append(out, in)
			continue
		}
		kept := in.Records[:0:0]
		for _, id := range in.Records {
			r := prevIdx[id]
			if r == nil {
				continue
			}
			kept = append(kept, id)
			if _, ok := merged[id]; ok {
				continue
			}
			c := clone(r)
			stripDerived(c)
			merged[id] = c
		}
		in.Records = kept
		out = append(out, in)
	}
	return out
}

// collected returns the previous snapshot's records that came from a bundle,
// leaving out what its analysis derived.
func collected(prev *Snapshot, idx map[model.ID]model.Record) []model.Record {
	ids := map[model.ID]bool{}
	for _, in := range prev.Inputs {
		for _, id := range in.Records {
			ids[id] = true
		}
	}
	var out []model.Record
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		if r := idx[id]; r != nil {
			c := clone(r)
			stripDerived(c)
			out = append(out, c)
		}
	}
	return out
}

func coverage(inputs []Input, expected int) Coverage {
	c := Coverage{StaleHosts: []model.ID{}}
	if expected > 0 {
		c.HostsExpected = &expected
	}
	live := map[model.ID]bool{}
	for _, in := range inputs {
		if in.Stale {
			continue
		}
		live[in.Host] = true
		c.FilesRead += in.FilesRead
		c.FilesSkipped += in.FilesSkipped
		c.FilesUnparsed += in.FilesUnparsed
	}
	c.HostsCollected = len(live)
	for _, in := range inputs {
		if in.Stale && !live[in.Host] && !slices.Contains(c.StaleHosts, in.Host) {
			c.StaleHosts = append(c.StaleHosts, in.Host)
		}
	}
	slices.Sort(c.StaleHosts)
	return c
}

// stripDerived clears what the analysis sets, so a record read back from a
// snapshot goes into the next analysis as the collector wrote it.
func stripDerived(r model.Record) {
	switch x := r.(type) {
	case *model.Agent:
		x.Score, x.Verdict, x.Registry = nil, "", ""
	case *model.Context:
		x.Legs, x.Verdict = model.Legs{}, ""
	}
}

// clone deep-copies a record so the caller's records are never changed.
func clone(r model.Record) model.Record {
	b, err := json.Marshal(r)
	if err != nil {
		panic("census: a record does not encode: " + err.Error())
	}
	c, err := model.DecodeRecord(b)
	if err != nil {
		panic("census: a record does not decode: " + err.Error())
	}
	return c
}

func sortEvidence(ev []model.Evidence) []model.Evidence {
	key := func(e model.Evidence) string {
		b, _ := json.Marshal(e)
		return string(b)
	}
	slices.SortFunc(ev, func(a, b model.Evidence) int { return cmp.Compare(key(a), key(b)) })
	return slices.CompactFunc(ev, func(a, b model.Evidence) bool { return key(a) == key(b) })
}

// recordIndex answers which agent and contexts a finding's subject belongs
// to, for accepted.toml match entries.
type recordIndex struct {
	byID       map[model.ID]model.Record
	ctxByAgent map[model.ID][]*model.Context
}

func newRecordIndex(rs []model.Record) *recordIndex {
	ix := &recordIndex{byID: map[model.ID]model.Record{}, ctxByAgent: map[model.ID][]*model.Context{}}
	for _, r := range rs {
		ix.byID[r.RecordID()] = r
		if c, ok := r.(*model.Context); ok {
			ix.ctxByAgent[c.Agent] = append(ix.ctxByAgent[c.Agent], c)
		}
	}
	return ix
}

// contextsOf returns the contexts a subject lives in.
func (ix *recordIndex) contextsOf(id model.ID) []*model.Context {
	ctx := func(id model.ID) []*model.Context {
		if c, ok := ix.byID[id].(*model.Context); ok {
			return []*model.Context{c}
		}
		return nil
	}
	switch r := ix.byID[id].(type) {
	case *model.Context:
		return []*model.Context{r}
	case *model.Agent:
		return ix.ctxByAgent[r.ID]
	case *model.Permission:
		return ctx(r.Context)
	case *model.Hook:
		return ctx(r.Context)
	case *model.Capability:
		return ctx(r.Context)
	case *model.Skill:
		return ix.ctxByAgent[r.Agent]
	case *model.McpServer:
		var out []*model.Context
		for _, u := range r.UsedBy {
			if cs := ctx(u); cs != nil {
				out = append(out, cs...)
			} else {
				out = append(out, ix.ctxByAgent[u]...)
			}
		}
		return out
	}
	return nil
}

// agentOf returns the one agent a subject belongs to, or nil when there is
// none or more than one.
func (ix *recordIndex) agentOf(id model.ID) *model.Agent {
	if a, ok := ix.byID[id].(*model.Agent); ok {
		return a
	}
	if s, ok := ix.byID[id].(*model.Skill); ok {
		a, _ := ix.byID[s.Agent].(*model.Agent)
		return a
	}
	var agent *model.Agent
	for _, c := range ix.contextsOf(id) {
		a, _ := ix.byID[c.Agent].(*model.Agent)
		if a == nil || agent != nil && agent != a {
			return nil
		}
		agent = a
	}
	return agent
}
