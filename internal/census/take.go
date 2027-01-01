package census

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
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

	// A repository bundle names the repository and no host; Take fills Host.
	Repo    string
	Authors []analysis.Commit

	// A SaaS import names its vendor and account ("vendor:account") and no
	// host; Take fills Host. Notices are the statements about this import
	// that go into the snapshot as they are.
	SaaS    string
	Notices []Notice

	// A low-code import names its platform and account ("platform:account")
	// and no host, as a SaaS import does.
	LowCode string

	// A network import names its source ("zeek:sensor", "proxy:name",
	// "veil:plane") and no host; Take fills Host.
	Network string
	// A cloud import names its provider, account and locations and no host;
	// Take fills Host.
	Cloud *CloudRef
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
	AIDomains      string // version of the AI domain list; empty when no network import was read
	Weights        analysis.Weights
	Accepted       []Acceptance // accepted.toml; nil when there is none
	Registry       *Registry    // nil: the registry is not compared
	Owners         []analysis.OwnerEntry
	Authors        []analysis.Commit
	CodeLinks      []CodeLink // code-links.csv: which cloud agent runs which repository
}

// ErrInput is returned when the bundles or the previous snapshot cannot make
// a snapshot.
var ErrInput = errors.New("census: bad input")

// MaxClockSkew is how far ahead of the snapshot clock a bundle's collection
// time may be: a host's clock runs a little fast, but a bundle from the
// future would stay fresh forever.
const MaxClockSkew = 24 * time.Hour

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
	bs, err := checkBundles(opt.Tenant, bundles, previous, now)
	if err != nil {
		return nil, err
	}

	snap := &Snapshot{Schema: Schema, Tenant: opt.Tenant, TakenAt: now, Muster: opt.Muster,
		Versions: Versions{Catalog: opt.CatalogVersion, AIDomains: opt.AIDomains}}
	merged := map[model.ID]model.Record{}
	runHosts := map[model.ID]bool{}
	var prevIdx map[model.ID]model.Record
	if previous != nil {
		prevIdx = previous.index()
	}
	held := earlierInstructions(previous, prevIdx)
	// A store hands over a silent host's last bundle again in every run.
	var recent []Bundle
	for _, b := range bs {
		runHosts[b.Host] = true
		if !tooOld(b.CollectedAt, now, set.HostStaleDays) {
			recent = append(recent, b)
			continue
		}
		snap.Inputs = append(snap.Inputs, Input{Bundle: b.Name, SHA256: b.SHA256, Host: b.Host, Repo: b.Repo, SaaS: b.SaaS, LowCode: b.LowCode, Network: b.Network, Cloud: b.Cloud,
			CollectedAt: b.CollectedAt.UTC(), Stale: true, Instructions: held[b.Host]})
	}
	bs = recent
	entries := bind(opt.Tenant, bs, previous)
	refused := make([]map[string]int, len(bs))
	groups := map[model.ID][]variant{}
	var inputs []int // index into snap.Inputs of each bundle
	ownSources := ownedSources(entries, previous)
	for i, b := range bs {
		refused[i] = map[string]int{}
		notes := make([]model.Note, 0, len(b.Notes))
		for _, n := range b.Notes {
			if !noteBelongsTo(n, ownSources[b.Host]) {
				refused[i][refNote]++
				continue
			}
			notes = append(notes, n)
		}
		in := Input{Bundle: b.Name, SHA256: b.SHA256, Host: b.Host, Repo: b.Repo, SaaS: b.SaaS, LowCode: b.LowCode, Network: b.Network, Cloud: b.Cloud, CollectedAt: b.CollectedAt.UTC(),
			FilesRead: b.FilesRead, FilesSkipped: b.FilesSkipped, FilesUnparsed: b.FilesUnparsed, Notes: notes}
		for _, e := range entries {
			if e.b != i {
				continue
			}
			if !e.alive() {
				refused[i][e.reason]++
				continue
			}
			c := clone(e.rec)
			c.Rec().LastSeen = b.CollectedAt.UTC()
			stripDerived(c)
			id := c.RecordID()
			groups[id] = append(groups[id], variant{host: b.Host, at: b.CollectedAt, name: b.Name, sha: b.SHA256, rec: c})
			in.Records = append(in.Records, id)
		}
		slices.Sort(in.Records)
		in.Records = slices.Compact(in.Records)
		// Listed from the bundle's own records, before the merge gives files of one content one path.
		var own []model.Record
		for _, e := range entries {
			if e.b == i && e.alive() {
				own = append(own, e.rec)
			}
		}
		in.Instructions = analysis.InstructionFiles(own)
		in.ReadFiles = readFiles(in, own)
		snap.Inputs = append(snap.Inputs, in)
		inputs = append(inputs, len(snap.Inputs)-1)
		for k, v := range b.Collectors {
			if snap.Versions.Collectors == nil {
				snap.Versions.Collectors = map[string]string{}
			}
			snap.Versions.Collectors[k] = v
		}
	}

	notes, totals := refusals(bs, refused)
	snap.Notices = append(snap.Notices, notes...)
	for _, b := range bs {
		snap.Notices = append(snap.Notices, b.Notices...)
	}
	for i, n := range inputs {
		snap.Inputs[n].Refused = totals[i]
	}

	var prevCollected []model.Record
	var open []model.Finding
	if previous != nil {
		open = previous.Findings
		snap.Inputs = append(snap.Inputs, carryForward(previous, prevIdx, runHosts, groups, now, set.HostStaleDays, held)...)
		prevCollected = collected(previous, prevIdx)
	}

	var conflictNotes []model.Note
	conflicts := 0
	for _, id := range slices.Sorted(maps.Keys(groups)) {
		rec, conflict, hosts := resolve(groups[id])
		merged[id] = rec
		if conflict {
			conflicts++
			n := model.Note{Rule: "MS-904", Reason: "hosts-disagree", Subject: id,
				Message: model.T(fmt.Sprintf("%d hosts gave different fields", hosts))}
			if ev := rec.Rec().Evidence; len(ev) > 0 {
				n.Source, n.Path, n.Line, n.Pointer = ev[0].Source, ev[0].Path, ev[0].Line, ev[0].Pointer
			}
			conflictNotes = append(conflictNotes, n)
		}
	}
	if conflicts > 0 {
		snap.Notices = append(snap.Notices, Notice{Reason: NoticeRecordConflict, Count: conflicts,
			Message: fmt.Sprintf("%d records were given with different fields by more than one host; the riskier reading is used", conflicts)})
	}

	cloudAuthors, linkNotices := foldCode(snap, merged, bs, opt.CodeLinks)
	snap.Notices = append(snap.Notices, linkNotices...)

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
	in := analysis.Input{Records: records, Previous: prevCollected, Open: open, Catalog: opt.Catalog, Weights: opt.Weights,
		Owners: opt.Owners, Authors: opt.Authors, RegistryLoaded: opt.Registry != nil, Stale: stale,
		SkillSourcesAllowed: set.SkillSourcesAllowed, Now: now, HostSources: ownSources,
		Instructions: currentInstructions(snap.Inputs), PreviousInstructions: held}
	in.AgentAuthors = repoAuthors(bs, entries)
	for id, a := range cloudAuthors {
		in.AgentAuthors[id] = a
	}
	for _, x := range snap.Inputs {
		if !x.Stale {
			in.Notes = append(in.Notes, x.Notes...)
		}
	}
	in.Notes = append(in.Notes, conflictNotes...)
	res, notices := Analyse(in, opt.Accepted, set.AcceptMaxDays)
	snap.Notices = append(snap.Notices, notices...)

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
		if b.Repo != "" {
			if b.Host != "" {
				return nil, fmt.Errorf("%w: bundle %d names both a repository and a host", ErrInput, i)
			}
			b.Host = RepoScope(tenant, b.Repo)
			bs[i] = b
		}
		if b.SaaS != "" {
			vendor, account, ok := strings.Cut(b.SaaS, ":")
			if b.Host != "" || b.Repo != "" || b.LowCode != "" || b.Network != "" || !ok || len(saasTools[vendor]) == 0 || account == "" {
				return nil, fmt.Errorf("%w: bundle %d names a SaaS account with a host or a repository, or none", ErrInput, i)
			}
			b.Host = SaaSScope(tenant, vendor, account)
			bs[i] = b
		}
		if b.LowCode != "" {
			platform, account, ok := strings.Cut(b.LowCode, ":")
			if b.Host != "" || b.Repo != "" || b.SaaS != "" || b.Network != "" || !ok || !validLowCodePlatform(platform) || account == "" {
				return nil, fmt.Errorf("%w: bundle %d names a low-code account with a host, a repository or a SaaS account, or none", ErrInput, i)
			}
			b.Host = LowCodeScope(tenant, platform, account)
			bs[i] = b
		}
		if b.Network != "" {
			if b.Host != "" || b.Repo != "" || b.SaaS != "" || !networkSource(b.Network) {
				return nil, fmt.Errorf("%w: bundle %d names a network source with a host, a repository or an account, or a source that is not one", ErrInput, i)
			}
			b.Host = NetworkScope(tenant, b.Network)
			bs[i] = b
		}
		if b.Cloud != nil {
			ref := *b.Cloud
			if b.Host != "" || b.Repo != "" || b.SaaS != "" || !slices.Contains(CloudProviders, ref.Provider) || ref.Account == "" {
				return nil, fmt.Errorf("%w: bundle %d names a cloud account with a host, a repository or a SaaS account, or none", ErrInput, i)
			}
			ref.Locations = slices.Clone(ref.Locations)
			b.Cloud = &ref
			b.Host = CloudScope(tenant, ref.Provider, ref.Account)
			bs[i] = b
		}
		switch {
		case b.Host.Kind() != model.KindHost:
			return nil, fmt.Errorf("%w: bundle %d has no host ID", ErrInput, i)
		case !hexDigest.MatchString(b.SHA256):
			return nil, fmt.Errorf("%w: bundle %d has no digest", ErrInput, i)
		case seen[b.SHA256]:
			return nil, fmt.Errorf("%w: bundle %d is given twice", ErrInput, i)
		case b.CollectedAt.IsZero():
			return nil, fmt.Errorf("%w: bundle %d has no collection time", ErrInput, i)
		case b.CollectedAt.After(now.Add(MaxClockSkew)):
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

func tooOld(collected, now time.Time, staleDays int) bool {
	return now.Sub(collected) > time.Duration(staleDays)*24*time.Hour
}

// carryForward keeps the previous inputs of hosts not collected in this run.
// Their records keep last_seen and join the groups the merge resolves, so an
// offline host's last reading of a shared record still counts against what a
// host in this run says. A host-scoped record that a host in this run holds
// stays with that host. A host older than staleDays is kept only as a stale
// input, without records.
func carryForward(prev *Snapshot, prevIdx map[model.ID]model.Record, runHosts map[model.ID]bool,
	groups map[model.ID][]variant, now time.Time, staleDays int,
	held map[model.ID][]analysis.InstructionFile) []Input {
	var out []Input
	for _, in := range prev.Inputs {
		if runHosts[in.Host] {
			continue
		}
		in.Carried = true
		in.Instructions = held[in.Host]
		if in.Stale || tooOld(in.CollectedAt, now, staleDays) {
			in.Stale, in.Records, in.Notes, in.ReadFiles = true, nil, nil, nil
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
			if hostScoped[r.RecordKind()] && len(groups[id]) > 0 {
				continue
			}
			c := clone(r)
			stripDerived(c)
			groups[id] = append(groups[id], variant{host: in.Host, at: in.CollectedAt, name: in.Bundle, sha: in.SHA256, rec: c})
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
		if !live[in.Host] {
			if in.LowCode != "" {
				c.LowCodeAccounts++
			} else if in.Network != "" {
				c.NetworkSources++
			} else if in.Cloud != nil {
				c.CloudAccounts++
			} else if in.SaaS != "" {
				c.SaaSAccounts++
			} else if in.Repo != "" {
				c.ReposScanned++
			} else {
				c.HostsCollected++
			}
		}
		live[in.Host] = true
		c.FilesRead += in.FilesRead
		c.FilesSkipped += in.FilesSkipped
		c.FilesUnparsed += in.FilesUnparsed
	}
	for _, in := range inputs {
		switch {
		case !in.Stale || live[in.Host]:
		case in.LowCode != "":
			c.StaleLowCode = append(c.StaleLowCode, in.LowCode)
		case in.Network != "":
			c.StaleNetwork = append(c.StaleNetwork, in.Network)
		case in.Cloud != nil:
			c.StaleCloud = append(c.StaleCloud, in.Cloud.Provider+":"+in.Cloud.Account)
		case in.SaaS != "":
			c.StaleSaaS = append(c.StaleSaaS, in.SaaS)
		case in.Repo != "":
			c.StaleRepos = append(c.StaleRepos, in.Repo)
		case !slices.Contains(c.StaleHosts, in.Host):
			c.StaleHosts = append(c.StaleHosts, in.Host)
		}
	}
	slices.Sort(c.StaleHosts)
	slices.Sort(c.StaleRepos)
	c.StaleRepos = slices.Compact(c.StaleRepos)
	slices.Sort(c.StaleSaaS)
	c.StaleSaaS = slices.Compact(c.StaleSaaS)
	slices.Sort(c.StaleLowCode)
	c.StaleLowCode = slices.Compact(c.StaleLowCode)
	slices.Sort(c.StaleNetwork)
	c.StaleNetwork = slices.Compact(c.StaleNetwork)
	slices.Sort(c.StaleCloud)
	c.StaleCloud = slices.Compact(c.StaleCloud)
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

// Analyse runs the analysis with the acceptances that cover its findings and
// says which entries did not apply.
func Analyse(in analysis.Input, accepted []Acceptance, maxDays int) (analysis.Result, []Notice) {
	res := analysis.Run(in)
	if len(accepted) == 0 {
		return res, nil
	}
	covered, notes := resolveAccepted(accepted, res.Findings, newRecordIndex(in.Records),
		in.Now.Truncate(24*time.Hour), maxDays)
	if len(covered) > 0 {
		in.Accepted = covered
		res = analysis.Run(in)
	}
	return res, notes
}
