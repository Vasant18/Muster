package network

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

type entAgg struct {
	info                entryInfo
	events, nx, blocked int64
	out, in             int64
	first, last         int64
	via                 map[string]bool
	rows                []joinRow
	sources             map[string]bool
	hasConn             bool
	explainedBy         []model.ID
	explainedByPlane    bool
}

type govSum struct {
	calls, refused, redacted int64
	formats                  map[string]bool
}

// generic agent kinds call any provider, and a log cannot say which.
var callsAny = map[model.AgentKind]bool{model.FrameworkApp: true, model.WorkflowAgent: true, model.LocalAssistant: true, model.CIAgent: true}

// dayTouches reports whether a UTC day lies within n days of t.
func dayTouches(d, t time.Time, n int) bool {
	span := time.Duration(n) * 24 * time.Hour
	return !d.After(t.Add(span)) && !d.Add(24*time.Hour).Before(t.Add(-span))
}

// attribute names the host a client was, on one day, by evidence alone. A
// shared client is never looked up.
func (j *joiner) attribute(c *censusClient, d time.Time) (h *HostFacts, how, detail string, expired bool) {
	if c.shared {
		return nil, matchNone, "shared client", false
	}
	cand := map[model.ID]map[string]bool{}
	add := func(h *HostFacts, kind string) {
		if cand[h.ID] == nil {
			cand[h.ID] = map[string]bool{}
		}
		cand[h.ID][kind] = true
	}
	switch c.kind {
	case ClientName:
		for _, h := range j.byName[c.label] {
			add(h, matchName)
		}
	case ClientAddress:
		if a, err := netip.ParseAddr(c.label); err == nil {
			for _, h := range j.byAddr[a] {
				if dayTouches(d, h.CollectedAt, j.p.AddressDays) {
					add(h, matchAddress)
				} else {
					expired = true
				}
			}
		}
	}
	if id, ok := j.mapBy[c.key]; ok {
		add(j.hostByID[id], matchMap)
	}
	switch len(cand) {
	case 0:
		if expired {
			return nil, matchNone, "address evidence out of date", true
		}
		return nil, matchNone, noEvidenceWords, false
	case 1:
		for id, kinds := range cand {
			for _, k := range []string{matchName, matchAddress, matchMap} {
				if kinds[k] {
					return j.hostByID[id], k, "", false
				}
			}
		}
	}
	ids := slices.Sorted(maps.Keys(cand))
	strs := make([]string, len(ids))
	for i, id := range ids {
		strs[i] = string(id)
	}
	return nil, matchConflict, "evidence names more than one host: " + strings.Join(strs, ", "), false
}

func (j *joiner) gather(names []string, bySource map[string][]StoredImport, live map[string]bool) (map[string]*censusClient, map[string]*govSum) {
	clients := map[string]*censusClient{}
	gov := map[string]*govSum{}
	for _, name := range names {
		if !live[name] {
			continue
		}
		imps := slices.Clone(bySource[name])
		slices.SortFunc(imps, func(a, b StoredImport) int { return cmp.Compare(a.Name, b.Name) })
		for ii, s := range imps {
			imp := s.Imp
			get := func(c Client) *censusClient {
				a := clients[c.Key]
				if a == nil {
					a = &censusClient{key: c.Key, kind: c.Kind, label: c.Label, users: map[string]bool{}, ua: map[string]int{}}
					clients[c.Key] = a
				}
				if c.Shared {
					a.shared = true
				}
				if c.Kind == ClientAddress {
					if ad, err := netip.ParseAddr(c.Label); err == nil && j.p.Scope.Shared[ad] {
						a.shared = true
					}
				}
				return a
			}
			for ui, u := range imp.Usage {
				d := parseDay(u.Day)
				if d.IsZero() || d.Before(j.cut) || u.Client < 0 || u.Client >= len(imp.Clients) {
					continue
				}
				c := imp.Clients[u.Client]
				a := get(c)
				a.rows = append(a.rows, joinRow{src: name, imp: ii, idx: ui, u: u, day: d,
					where: model.Evidence{Source: model.SourceID(j.p.Tenant, s.SHA256), Path: model.T("network/" + s.Name), Pointer: model.T("/usage/" + strconv.Itoa(ui))}})
				switch c.Users.State {
				case "many":
					a.many = true
				case "one":
					a.users[c.Users.User] = true
				}
				for _, p := range c.UAProducts {
					a.ua[p.Product] += p.Count
				}
				a.uaCut = a.uaCut || c.UATruncated
			}
			for _, g := range imp.Governed {
				d := parseDay(g.Day)
				if d.IsZero() || d.Before(j.cut) || g.Client < 0 || g.Client >= len(imp.Clients) {
					continue
				}
				k := imp.Clients[g.Client].Key
				ga := gov[k]
				if ga == nil {
					ga = &govSum{formats: map[string]bool{}}
					gov[k] = ga
				}
				ga.calls += g.Calls
				ga.refused += g.Refused
				ga.redacted += g.Redacted
				if g.Calls > g.Refused {
					for _, f := range g.Formats {
						ga.formats[f] = true
					}
				}
			}
		}
	}
	return clients, gov
}

func (j *joiner) agents(names []string, bySource map[string][]StoredImport, res *Result) joined {
	live := map[string]bool{}
	for _, sr := range res.Sources {
		live[sr.Source] = !sr.Stale
	}
	clients, gov := j.gather(names, bySource, live)
	var out joined
	planeProviders := map[model.ID]map[string]bool{}
	for _, k := range slices.Sorted(maps.Keys(gov)) {
		g := gov[k]
		hid, mapped := j.mapBy[k]
		msg := fmt.Sprintf("VEIL %s: %d call(s), %d refused, %d redacted in the window", k, g.calls, g.refused, g.redacted)
		if !mapped {
			msg += "; no row of network-clients.csv names its host, so it explains no traffic"
		} else {
			if planeProviders[hid] == nil {
				planeProviders[hid] = map[string]bool{}
			}
			for f := range g.formats {
				planeProviders[hid][f] = true
			}
		}
		out.notices = append(out.notices, Notice{Reason: NoticeInfo, Count: int(min(g.calls, 1<<31-1)), Message: msg})
	}

	type key struct {
		host   model.ID
		client string
	}
	buckets := map[key]*hostBucket{}
	hows := map[key]map[string]bool{}
	details := map[key]map[string]bool{}
	for _, ck := range slices.Sorted(maps.Keys(clients)) {
		c := clients[ck]
		slices.SortFunc(c.rows, func(a, b joinRow) int {
			return cmp.Or(cmp.Compare(a.src, b.src), cmp.Compare(a.where.Path.Raw(), b.where.Path.Raw()), cmp.Compare(a.idx, b.idx))
		})
		for _, r := range c.rows {
			if c.kind == ClientPlane {
				continue
			}
			h, how, detail, _ := j.attribute(c, r.day)
			if h != nil && j.hostStale(h) {
				j.stale[h.ID]++
				continue
			}
			k := key{client: ck}
			if h != nil {
				k.host = h.ID
			}
			b := buckets[k]
			if b == nil {
				b = &hostBucket{host: h, client: c}
				buckets[k] = b
				hows[k], details[k] = map[string]bool{}, map[string]bool{}
			}
			hows[k][how] = true
			if detail != "" {
				details[k][detail] = true
			}
			b.rows = append(b.rows, r)
		}
	}
	keys := slices.SortedFunc(maps.Keys(buckets), func(a, b key) int { return cmp.Or(cmp.Compare(a.client, b.client), cmp.Compare(a.host, b.host)) })
	var unmatched []string
	for _, k := range keys {
		b := buckets[k]
		switch {
		case b.host != nil:
			for _, w := range []string{matchName, matchAddress, matchMap} {
				if hows[k][w] {
					b.how = w
					break
				}
			}
		case hows[k][matchConflict]:
			b.how = matchConflict
		default:
			b.how = matchNone
		}
		b.detail = strings.Join(slices.Sorted(maps.Keys(details[k])), "; ")
		if rec, desc := j.observe(b, planeProviders, res); rec != nil {
			out.records = append(out.records, rec)
			if b.host == nil {
				unmatched = append(unmatched, desc)
			}
		}
	}
	if len(unmatched) > 0 {
		slices.Sort(unmatched)
		list := unmatched[:min(len(unmatched), maxListed)]
		more := ""
		if len(unmatched) > len(list) {
			more = fmt.Sprintf(", and %d more", len(unmatched)-len(list))
		}
		out.notices = append(out.notices, Notice{Reason: NoticeUnmatched, Count: len(unmatched),
			Message: fmt.Sprintf("%d client(s) used AI services and are not matched to a collected host: %s%s", len(unmatched), strings.Join(list, "; "), more)})
	}
	j.finish(&out)
	return out
}

func (j *joiner) finish(out *joined) {
	if len(j.info) > 0 {
		var ps []string
		for _, k := range slices.Sorted(maps.Keys(j.info)) {
			ps = append(ps, fmt.Sprintf("%s (%d event(s), %d client(s))", k, j.info[k].events, len(j.info[k].clients)))
		}
		out.notices = append(out.notices, Notice{Reason: NoticeInfo, Count: len(ps),
			Message: "informational use of AI services that is not a finding (a person's chat, a download site, or a name other services share): " + strings.Join(ps, ", ")})
	}
	for _, id := range slices.Sorted(maps.Keys(j.stale)) {
		out.notices = append(out.notices, Notice{Reason: NoticeInfo, Count: j.stale[id],
			Message: fmt.Sprintf("%d usage row(s) of clients matched to host %s were not evaluated: its collection is older than host_stale_days", j.stale[id], id)})
	}
	if j.unknown > 0 {
		out.notices = append(out.notices, Notice{Reason: NoticeInfo, Count: j.unknown,
			Message: fmt.Sprintf("%d usage row(s) name an entry that the AI domain list does not hold; the category stored in the import was used", j.unknown)})
	}
	if j.cutEvid > 0 {
		out.notices = append(out.notices, Notice{Reason: NoticeInfo, Count: j.cutEvid,
			Message: fmt.Sprintf("%d usage row(s) are not cited as evidence because a record holds at most %d", j.cutEvid, maxEvidence)})
	}
}

func (j *joiner) explaining(h *HostFacts, e entryInfo, planeProviders map[model.ID]map[string]bool) (ids []model.ID, byPlane bool) {
	for _, a := range h.Agents {
		if a.Kind == model.ObservedClient || a.Kind == model.SaaSAgent {
			continue
		}
		if callsAny[a.Kind] || slices.Contains(e.tools, a.Tool) {
			ids = append(ids, a.ID)
		}
	}
	return ids, planeProviders[h.ID][e.provider] && e.provider != ""
}

// observe decides what a client's traffic on one host (or on none) comes to:
// traffic that an agent explains is attached to it, and the rest becomes the
// client's own agent. It returns nil when nothing is left that needs one.
func (j *joiner) observe(b *hostBucket, planeProviders map[model.ID]map[string]bool, res *Result) (model.Record, string) {
	ents := map[string]*entAgg{}
	for _, r := range b.rows {
		info := j.entry(r.u)
		e := ents[info.key]
		if e == nil {
			e = &entAgg{info: info, via: map[string]bool{}, sources: map[string]bool{}, first: 1 << 62}
			ents[info.key] = e
		}
		e.events += r.u.Events
		e.nx += r.u.NXDomain
		e.blocked += r.u.Blocked
		e.out += r.u.BytesOut
		e.in += r.u.BytesIn
		e.first, e.last = min(e.first, r.u.FirstSeen.Unix()), max(e.last, r.u.LastSeen.Unix())
		e.via[r.u.Via] = true
		e.sources[r.src] = true
		e.rows = append(e.rows, r)
	}
	var listed []*entAgg
	counted := false
	for _, k := range slices.Sorted(maps.Keys(ents)) {
		e := ents[k]
		if e.events == 0 {
			continue
		}
		if !software(e.info) {
			j.noteInfo(e, b.client)
			continue
		}
		if e.info.shared {
			j.noteInfo(e, b.client)
		}
		if b.host != nil && counts(e.info) {
			ids, byPlane := j.explaining(b.host, e.info, planeProviders)
			if len(ids) > 0 || byPlane {
				e.explainedBy, e.explainedByPlane = ids, byPlane
				j.attach(res, e, ids)
				continue
			}
		}
		if counts(e.info) {
			counted = true
		}
		listed = append(listed, e)
	}
	if !counted || b.client.kind == ClientPlane {
		return nil, ""
	}
	return j.record(b, listed)
}

func (j *joiner) noteInfo(e *entAgg, c *censusClient) {
	u := j.info[e.info.key]
	if u == nil {
		u = &infoUse{clients: map[string]bool{}}
		j.info[e.info.key] = u
	}
	u.events += e.events
	u.clients[c.key] = true
}

func (j *joiner) attach(res *Result, e *entAgg, ids []model.ID) {
	running := e.via[ViaConn] || e.via[ViaProxy]
	for _, id := range ids {
		at := res.Attached[id]
		if at == nil {
			at = &Attachment{}
			res.Attached[id] = at
		}
		at.Running = at.Running || running
		for _, r := range e.rows {
			if len(at.Evidence) >= maxAttachRows {
				j.cutEvid++
				continue
			}
			at.Evidence = append(at.Evidence, r.where)
		}
	}
}

func (j *joiner) record(b *hostBucket, listed []*entAgg) (model.Record, string) {
	c := b.client
	var host model.ID
	if b.host != nil {
		host = b.host.ID
	}
	id := model.AgentID(j.p.Tenant, host, "network", "", c.key)
	name := c.label
	if name == "" {
		name = c.key
	}
	a := &model.Agent{Name: model.T(name), AgentKind: model.ObservedClient, Tool: "network", Host: host, Modes: map[string]model.Text{}}
	var ev []model.Evidence
	var lines, providers, ua, sources, windows []string
	via := map[string]bool{}
	var events, out, in int64
	first, last := int64(1<<62), int64(0)
	for _, e := range listed {
		sh := "-"
		if e.info.shared {
			sh = "shared"
		}
		cat := e.info.category
		if cat == "" {
			cat = "unknown"
		}
		lines = append(lines, fmt.Sprintf("%s %s %s %d %d", e.info.key, cat, sh, e.events, e.nx))
		if e.info.provider != "" && !slices.Contains(providers, e.info.provider) {
			providers = append(providers, e.info.provider)
		}
		events += e.events
		out += e.out
		in += e.in
		first, last = min(first, e.first), max(last, e.last)
		for v := range e.via {
			via[v] = true
		}
		for s := range e.sources {
			if !slices.Contains(sources, s) {
				sources = append(sources, s)
			}
		}
		if counts(e.info) {
			ev = append(ev, func() []model.Evidence {
				var x []model.Evidence
				for _, r := range e.rows {
					x = append(x, r.where)
				}
				return x
			}()...)
		}
	}
	slices.Sort(providers)
	slices.Sort(sources)
	ev = dedupe(ev)
	cut := 0
	if len(ev) > maxEvidence {
		cut = len(ev) - maxEvidence
		ev = ev[:maxEvidence]
		j.cutEvid += cut
	}
	a.Common = model.Common{ID: id, Kind: model.KindAgent, Tenant: j.p.Tenant, Confidence: model.Observed, Evidence: ev}
	a.SeenRunning = via[ViaConn] || via[ViaProxy]
	m := a.Modes
	m[model.ModeNetProviders] = model.T(strings.Join(providers, "\n"))
	m[model.ModeNetEntries] = model.T(strings.Join(lines, "\n"))
	m[model.ModeNetFirstSeen] = model.T(time.Unix(first, 0).UTC().Format(time.RFC3339))
	m[model.ModeNetLastSeen] = model.T(time.Unix(last, 0).UTC().Format(time.RFC3339))
	m[model.ModeNetEvents] = model.T(strconv.FormatInt(events, 10))
	m[model.ModeNetBytesOut] = model.T(strconv.FormatInt(out, 10))
	m[model.ModeNetBytesIn] = model.T(strconv.FormatInt(in, 10))
	m[model.ModeNetVia] = model.T(strings.Join(slices.Sorted(maps.Keys(via)), "\n"))
	m[model.ModeNetSources] = model.T(strings.Join(sources, "\n"))
	kind := c.kind
	if c.shared {
		kind = "shared"
	}
	m[model.ModeNetClient] = model.T(kind)
	m[model.ModeNetMatch] = model.T(b.how)
	if b.detail != "" {
		m[model.ModeNetMatchDetail] = model.T(b.detail)
	}
	switch {
	case c.many || len(c.users) > 1:
		m[model.ModeNetUsers] = model.T("many")
	case len(c.users) == 1:
		m[model.ModeNetUsers] = model.T("one")
		m[model.ModeNetUser] = model.T(slices.Sorted(maps.Keys(c.users))[0])
	default:
		m[model.ModeNetUsers] = model.T("none")
	}
	for _, p := range j.topProducts(c) {
		ua = append(ua, p)
	}
	if len(ua) > 0 {
		m[model.ModeNetUA] = model.T(strings.Join(ua, "\n"))
	}
	var planes []string
	for pk, hid := range j.mapBy {
		if hid == host && host != "" && strings.HasPrefix(pk, "plane:") {
			planes = append(planes, pk)
		}
	}
	if len(planes) > 0 {
		slices.Sort(planes)
		m[model.ModeNetGoverned] = model.T(strings.Join(planes, "\n"))
	}
	lo := j.cut.Format(dayLayout)
	windows = append(windows, lo+" to "+j.p.Now.UTC().Format(dayLayout))
	m[model.ModeNetWindow] = model.T(strings.Join(windows, "\n"))
	if cut > 0 {
		m[model.ModeNetCut] = model.T(strconv.Itoa(cut))
	}
	desc := c.key + " (" + b.how + ")"
	return a, desc
}

func dedupe(ev []model.Evidence) []model.Evidence {
	slices.SortFunc(ev, func(a, b model.Evidence) int {
		return cmp.Or(cmp.Compare(a.Path.Raw(), b.Path.Raw()), cmp.Compare(a.Pointer.Raw(), b.Pointer.Raw()))
	})
	return slices.CompactFunc(ev, func(a, b model.Evidence) bool { return a.Path.Equal(b.Path) && a.Pointer.Equal(b.Pointer) })
}

// topProducts keeps the 16 tokens with the smallest hash, so that the same
// tokens are kept whatever the order of the rows.
func (j *joiner) topProducts(c *censusClient) []string {
	type tok struct {
		name string
		h    [32]byte
	}
	var ts []tok
	for p := range c.ua {
		ts = append(ts, tok{p, sha256.Sum256([]byte(p))})
	}
	slices.SortFunc(ts, func(a, b tok) int { return cmp.Or(slices.Compare(a.h[:], b.h[:]), cmp.Compare(a.name, b.name)) })
	var out []string
	for _, t := range ts[:min(len(ts), MaxUAProducts)] {
		out = append(out, t.name)
	}
	slices.Sort(out)
	return out
}
