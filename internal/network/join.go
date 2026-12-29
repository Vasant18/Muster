package network

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Notice reasons. A notice is a plain statement about what the imports could
// and could not show; none holds log content.
const (
	NoticeWindow       = "network-window"
	NoticePartial      = "network-import-partial"
	NoticeNotEvaluated = "network-rule-not-evaluated"
	NoticeDropped      = "network-dropped"
	NoticeUnmatched    = "network-unmatched"
	NoticeInfo         = "network-info"
)

const (
	maxEvidence     = 20
	maxAttachRows   = 10
	maxListed       = 20
	matchName       = "name"
	matchAddress    = "address"
	matchMap        = "map"
	matchNone       = "unattributed"
	matchConflict   = "conflict"
	dayLayout       = "2006-01-02"
	noEvidenceWords = "no evidence names a host"
)

// AgentFact is what the join needs to know about an agent on a collected host.
type AgentFact struct {
	ID   model.ID
	Tool string
	Kind model.AgentKind
}

// HostFacts is what a host bundle says about the host.
type HostFacts struct {
	ID          model.ID
	Hostname    string
	Addresses   []netip.Addr
	CollectedAt time.Time
	Agents      []AgentFact
}

// MapRow is one row of network-clients.csv.
type MapRow struct {
	Client string // addr:..., name:... or plane:...
	Host   model.ID
}

// StoredImport is one stored import and the digest of its stored file.
type StoredImport struct {
	Name   string
	SHA256 string
	Imp    *Import
}

// Params are the tenant's settings and the facts the join works with.
type Params struct {
	Tenant        string
	Now           time.Time
	WindowDays    int
	AddressDays   int
	HostStaleDays int
	Scope         Scope
	List          *catalog.AIList
	Hosts         []HostFacts
	Map           []MapRow
}

// Notice is a statement for the report.
type Notice struct {
	Reason  string
	Source  string
	Count   int
	Message string
}

// SourceResult is what one source gives the census.
type SourceResult struct {
	Source      string
	Name        string
	SHA256      string
	CollectedAt time.Time
	Stale       bool
	FilesRead   int
	Records     []model.Record
	Notices     []Notice
}

// Attachment is the traffic that the agents of a collected host explain.
type Attachment struct {
	Running  bool
	Evidence []model.Evidence
}

// Result is the join of every source.
type Result struct {
	Sources  []SourceResult
	Attached map[model.ID]*Attachment
}

type joinRow struct {
	src   string
	imp   int
	idx   int
	u     Usage
	day   time.Time
	where model.Evidence
}

type censusClient struct {
	key, kind, label string
	shared           bool
	users            map[string]bool
	many             bool
	ua               map[string]int
	uaCut            bool
	rows             []joinRow
}

type hostBucket struct {
	host     *HostFacts
	client   *censusClient
	how      string
	detail   string
	conflict bool
	rows     []joinRow
}

type entryInfo struct {
	key, provider, category string
	shared, known           bool
	tools                   []string
}

type joiner struct {
	p        Params
	cut      time.Time
	byName   map[string][]*HostFacts
	byAddr   map[netip.Addr][]*HostFacts
	hostByID map[model.ID]*HostFacts
	mapBy    map[string]model.ID
	planes   map[model.ID]map[string]bool
	entries  map[string]entryInfo
	cutEvid  int
	info     map[string]*infoUse
	unknown  int
	stale    map[model.ID]int
}

type infoUse struct {
	events  int64
	clients map[string]bool
}

func parseDay(s string) time.Time { t, _ := time.Parse(dayLayout, s); return t }

// Join turns stored imports into the records of the network scopes and says
// which traffic the agents of collected hosts explain. The result does not
// depend on the order of the imports.
func Join(p Params, stored []StoredImport) Result {
	j := &joiner{p: p, byName: map[string][]*HostFacts{}, byAddr: map[netip.Addr][]*HostFacts{}, hostByID: map[model.ID]*HostFacts{},
		mapBy: map[string]model.ID{}, planes: map[model.ID]map[string]bool{}, entries: map[string]entryInfo{},
		info: map[string]*infoUse{}, stale: map[model.ID]int{}}
	j.cut = p.Now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -p.WindowDays)
	j.hosts()
	for _, m := range p.Map {
		if _, dup := j.mapBy[m.Client]; !dup && j.hostByID[m.Host] != nil {
			j.mapBy[m.Client] = m.Host
		}
	}
	bySource := map[string][]StoredImport{}
	for _, s := range stored {
		if s.Imp != nil && s.Imp.Tenant == p.Tenant {
			bySource[s.Imp.Source] = append(bySource[s.Imp.Source], s)
		}
	}
	names := slices.Sorted(maps.Keys(bySource))
	res := Result{Attached: map[model.ID]*Attachment{}}
	var live []string
	for _, name := range names {
		sr := j.source(name, bySource[name])
		if !sr.Stale && len(live) == 0 {
			live = append(live, name)
		}
		res.Sources = append(res.Sources, sr)
	}
	if len(live) == 0 {
		return res
	}
	agents := j.agents(names, bySource, &res)
	for i := range res.Sources {
		if res.Sources[i].Source == live[0] {
			res.Sources[i].Records = append(res.Sources[i].Records, agents.records...)
			res.Sources[i].Notices = append(res.Sources[i].Notices, agents.notices...)
		}
	}
	return res
}

func (j *joiner) hosts() {
	for i := range j.p.Hosts {
		h := &j.p.Hosts[i]
		j.hostByID[h.ID] = h
		if n := strings.TrimSuffix(strings.ToLower(h.Hostname), "."); n != "" {
			j.byName[n] = append(j.byName[n], h)
			for _, full := range j.p.Scope.NameWithSuffix(n) {
				j.byName[full] = append(j.byName[full], h)
			}
		}
		for _, a := range h.Addresses {
			if UsableAsEvidence(a) {
				j.byAddr[a] = append(j.byAddr[a], h)
			}
		}
	}
}

func (j *joiner) hostStale(h *HostFacts) bool {
	return j.p.Now.Sub(h.CollectedAt) > time.Duration(j.p.HostStaleDays)*24*time.Hour
}

func digestOf(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:])
}

// source describes one source: its bundle name and digest, its time, its
// Source records and the notices about its own windows.
func (j *joiner) source(name string, imps []StoredImport) SourceResult {
	slices.SortFunc(imps, func(a, b StoredImport) int { return cmp.Compare(a.Name, b.Name) })
	sr := SourceResult{Source: name}
	var newest time.Time
	var parts []string
	for _, s := range imps {
		at := s.Imp.ImportedAt
		if s.Imp.Window != nil {
			at = s.Imp.Window.End
		}
		if at.After(newest) || at.Equal(newest) && s.Name > sr.Name {
			newest, sr.Name = at, s.Name
		}
		parts = append(parts, s.Name, s.SHA256)
		sr.FilesRead += len(s.Imp.Files)
	}
	sr.SHA256 = digestOf(append([]string{name}, parts...)...)
	sr.CollectedAt = newest.UTC()
	if sr.CollectedAt.After(j.p.Now) {
		sr.CollectedAt = j.p.Now.UTC()
	}
	sr.Stale = j.p.Now.Sub(sr.CollectedAt) > time.Duration(j.p.HostStaleDays)*24*time.Hour
	if sr.Stale {
		sr.Notices = append(sr.Notices, Notice{Reason: NoticeInfo, Source: name, Message: fmt.Sprintf("%s: the newest import ends %s, so the source is stale and its traffic is left out", name, sr.CollectedAt.Format(dayLayout))})
		return sr
	}
	partial := map[string]bool{}
	notEval := map[NotEvaluated]bool{}
	dropped := map[string]int{}
	var lo, hi time.Time
	for _, s := range imps {
		if j.touches(s.Imp) {
			sr.Records = append(sr.Records, j.sourceRecord(name, s))
		}
		for _, r := range s.Imp.PartialReasons {
			partial[r] = true
		}
		for _, n := range s.Imp.RulesNotEvaluated {
			notEval[n] = true
		}
		for k, n := range s.Imp.Counts.Dropped {
			dropped[k] += n
		}
		if w := s.Imp.Window; w != nil {
			if lo.IsZero() || w.Start.Before(lo) {
				lo = w.Start
			}
			if w.End.After(hi) {
				hi = w.End
			}
		}
	}
	span := "no row had a valid time"
	if !lo.IsZero() {
		span = lo.UTC().Format(time.RFC3339) + " to " + hi.UTC().Format(time.RFC3339)
	}
	sr.Notices = append(sr.Notices, Notice{Reason: NoticeWindow, Source: name, Count: len(imps),
		Message: fmt.Sprintf("%s: %d import(s) cover %s; a host or client not shown was not seen in this window, which says nothing about other times", name, len(imps), span)})
	if len(partial) > 0 {
		sr.Notices = append(sr.Notices, Notice{Reason: NoticePartial, Source: name,
			Message: name + ": at least one import is cut short (" + strings.Join(slices.Sorted(maps.Keys(partial)), ", ") + "); what it lacks is unknown, not absent"})
	}
	for _, n := range slices.SortedFunc(maps.Keys(notEval), func(a, b NotEvaluated) int {
		return cmp.Or(cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Reason, b.Reason))
	}) {
		sr.Notices = append(sr.Notices, Notice{Reason: NoticeNotEvaluated, Source: name, Message: n.Rule + " was not evaluated from " + name + ": " + n.Reason})
	}
	if len(dropped) > 0 {
		var ps []string
		for _, k := range slices.Sorted(maps.Keys(dropped)) {
			if dropped[k] > 0 {
				ps = append(ps, strconv.Itoa(dropped[k])+" "+k)
			}
		}
		if len(ps) > 0 {
			sr.Notices = append(sr.Notices, Notice{Reason: NoticeDropped, Source: name, Message: name + ": rows dropped: " + strings.Join(ps, ", ")})
		}
	}
	return sr
}

// touches reports whether an import holds any usage or governed row inside the window.
func (j *joiner) touches(imp *Import) bool {
	for _, u := range imp.Usage {
		if d := parseDay(u.Day); !d.IsZero() && !d.Before(j.cut) {
			return true
		}
	}
	for _, g := range imp.Governed {
		if d := parseDay(g.Day); !d.IsZero() && !d.Before(j.cut) {
			return true
		}
	}
	return false
}

func (j *joiner) sourceRecord(source string, s StoredImport) model.Record {
	id := model.SourceID(j.p.Tenant, s.SHA256)
	path := "network/" + s.Name
	rec := &model.Source{Path: model.T(path), SHA256: s.SHA256, Collector: "import-network", CollectorVersion: "1", Format: "network-import", Parse: model.ParseOK}
	for _, f := range s.Imp.Files {
		rec.Size += f.Size
	}
	rec.Common = model.Common{ID: id, Kind: model.KindSource, Tenant: j.p.Tenant, Confidence: model.Observed,
		Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}
	return rec
}

// entry gives the current facts of a list entry; a key that is no longer in
// the list keeps what the import stored.
func (j *joiner) entry(u Usage) entryInfo {
	if e, ok := j.entries[u.Entry]; ok {
		return e
	}
	e := entryInfo{key: u.Entry, category: u.Category, shared: u.Shared}
	if j.p.List != nil {
		if le, ok := j.p.List.Entry(u.Entry); ok {
			e = entryInfo{key: le.Key, provider: le.Provider, category: le.Category, shared: le.Shared, known: true, tools: le.Tools}
		}
	}
	if !e.known {
		j.unknown++
	}
	j.entries[u.Entry] = e
	return e
}

func counts(e entryInfo) bool {
	switch e.category {
	case catalog.CatModelAPI, catalog.CatAgentPlatform, catalog.CatCodingAssistant, catalog.CatMCPServer:
		return !e.shared
	}
	return false
}

func software(e entryInfo) bool {
	switch e.category {
	case catalog.CatModelAPI, catalog.CatAgentPlatform, catalog.CatCodingAssistant, catalog.CatMCPServer:
		return true
	}
	return false
}

type joined struct {
	records []model.Record
	notices []Notice
}
