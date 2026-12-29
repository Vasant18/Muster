package census

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// A bundle is one host's claim about itself. Before anything is merged, every
// record in it is bound to the bundle's host, so a hostile or faulty host can
// change nothing that belongs to another one. A record that cannot be bound is
// not merged and is counted, per reason, in the snapshot's notices.

// Why a record was not merged. Fixed codes: nothing from the bundle is in them.
const (
	refHost     = "host"      // names another host
	refID       = "id"        // its ID does not follow from its fields
	refDangling = "reference" // points at a record that is not this host's
	refClaimed  = "claimed"   // its ID belongs to another host
	refNote     = "note"      // a note about another host's file, or for a rule only the census raises
)

var refusalText = map[string]string{
	refHost:     "a record that names another host",
	refID:       "a record whose ID does not follow from its fields",
	refDangling: "a record that points at a record that is not this host's",
	refClaimed:  "a record whose ID belongs to another host",
	refNote:     "a note about a file that is not this host's, or for a rule only the census may raise",
}

// hostScoped kinds have an ID that is built from the host, directly or
// through a parent, so only one host can own an ID of these kinds. The other
// kinds (an MCP server, an owner, a source file, the organisation) are shared:
// the same ID from two hosts is the same thing.
var hostScoped = map[model.Kind]bool{
	model.KindHost: true, model.KindAgent: true, model.KindContext: true, model.KindSkill: true, model.KindHook: true,
	model.KindCredential: true, model.KindPermission: true, model.KindCapability: true, model.KindLocation: true,
}

type boundRecord struct {
	b      int // index of the bundle
	host   model.ID
	rec    model.Record
	proven bool   // the ID follows from the record's fields and the host
	reason string // set when the record is refused
}

func (e *boundRecord) alive() bool { return e.reason == "" }

// agentScopeRoots are the scope roots an agent ID can be rebuilt with from
// its fields. A managed install uses a settings path that no field holds; such
// an agent has no OS user and cannot be proven.
var agentScopeRoots = []string{"", "user"}

// local checks one record against its bundle's host alone: a host field that
// names another host, and an ID that does not follow from the fields it is
// built from. proven is true when the ID does follow.
func local(tenant string, host model.ID, r model.Record) (proven bool, reason string) {
	switch x := r.(type) {
	case *model.Host:
		if x.ID != host {
			return false, refHost
		}
		return true, ""
	case *model.Agent:
		if x.Host != host {
			return false, refHost
		}
		if x.OSUser.Raw() == "" {
			return false, ""
		}
		for _, root := range agentScopeRoots {
			if x.ID == model.AgentID(tenant, host, x.Tool, x.OSUser.Raw(), root) {
				return true, ""
			}
		}
		return false, refID
	case *model.Location:
		if x.Host != host {
			return false, refHost
		}
		if x.ID != model.LocationID(tenant, host, x.Path.Raw()) {
			return false, refID
		}
		return true, ""
	case *model.Skill:
		if x.ID != model.SkillID(tenant, x.Agent, x.Dir.Raw(), x.Digest) {
			return false, refID
		}
		return true, ""
	case *model.McpServer:
		if x.Transport == model.TransportStdio {
			args := make([]string, len(x.Args))
			for i, a := range x.Args {
				args[i] = a.Raw()
			}
			if x.ID != model.McpStdioID(tenant, x.Command.Raw(), args...) {
				return false, refID
			}
		}
		return true, ""
	case *model.Permission:
		// The scope file is the scope's name or the file the rule was read from.
		for _, file := range append([]string{string(x.Scope)}, evidencePaths(x)...) {
			if x.ID == model.PermissionID(tenant, x.Context, file, x.Decision, x.Rule.Raw()) {
				return true, ""
			}
		}
		return false, ""
	case *model.Hook:
		for _, text := range []string{x.Command.Raw(), ""} {
			if x.ID == model.HookID(tenant, x.Context, x.Event.Raw(), x.Matcher.Raw(), x.Handler, text) {
				return true, ""
			}
		}
		return false, ""
	case *model.Credential:
		for _, path := range append([]string{""}, evidencePaths(x)...) {
			if x.ID == model.CredentialID(tenant, x.Agent, x.Place, path, x.KeyName.Raw()) {
				return true, ""
			}
		}
		return false, ""
	case *model.Capability:
		for _, from := range append([]model.ID{""}, x.DerivedFrom...) {
			if x.ID == model.CapabilityID(tenant, x.Context, x.Class, from) {
				return true, ""
			}
		}
		return false, ""
	case *model.Context:
		// A context's project is written the way its collector wrote it; the
		// ID is taken from the same text or from its canonical form. Not
		// matching is no reason to refuse (the collector may have chosen
		// another form), only to rank the claim below one that matches.
		p := x.Project.Raw()
		return x.ID == model.ContextID(tenant, x.Agent, p) || x.ID == model.ContextID(tenant, x.Agent, model.CanonicalPath(p, "", "")), ""
	}
	return false, ""
}

func evidencePaths(r model.Record) []string {
	var out []string
	for _, e := range r.Evidences() {
		if p := e.Path.Raw(); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// refs lists the parents a record must have in the same host's records.
func refs(r model.Record) []model.ID {
	switch x := r.(type) {
	case *model.Agent:
		return x.Contexts
	case *model.Context:
		return []model.ID{x.Agent}
	case *model.Skill:
		return []model.ID{x.Agent}
	case *model.Credential:
		return []model.ID{x.Agent}
	case *model.Permission:
		return []model.ID{x.Context}
	case *model.Hook:
		return []model.ID{x.Context}
	case *model.Capability:
		return []model.ID{x.Context}
	case *model.McpServer:
		return x.UsedBy
	}
	return nil
}

// bind decides, for every record of every bundle, whether it may be merged.
// The returned entries are in bundle order, then record order.
//
// A record is refused when it names another host or its ID does not follow
// from its fields (local), when it points at a parent that is neither in this
// host's bundles nor was this host's in the previous snapshot (refs), or when
// its ID belongs to another host. An ID is the host's when the host can prove
// it (the ID follows from its fields and parent), else when the previous
// snapshot gave it to that host. Hosts that claim an ID none can prove and no
// earlier snapshot assigned keep their records as one conflicting record (see
// resolve).
func bind(tenant string, bundles []Bundle, previous *Snapshot) []*boundRecord {
	prevOwner := map[model.ID]model.ID{}
	prevOwned := map[model.ID]map[model.ID]bool{}
	if previous != nil {
		for _, in := range previous.Inputs {
			if prevOwned[in.Host] == nil {
				prevOwned[in.Host] = map[model.ID]bool{}
			}
			for _, id := range in.Records {
				if hostScoped[id.Kind()] {
					prevOwner[id] = in.Host
					prevOwned[in.Host][id] = true
				}
			}
		}
	}
	var es []*boundRecord
	for i, b := range bundles {
		for _, r := range b.Records {
			e := &boundRecord{b: i, host: b.Host, rec: r}
			if b.LowCode != "" {
				e.proven, e.reason = lowcodeLocal(tenant, b.LowCode, r)
			} else if b.Network != "" {
				e.proven, e.reason = networkLocal(tenant, r)
			} else if b.Cloud != nil {
				e.proven, e.reason = cloudLocal(tenant, *b.Cloud, r)
			} else if b.SaaS != "" {
				e.proven, e.reason = saasLocal(tenant, b.SaaS, r)
			} else if b.Repo != "" {
				e.proven, e.reason = repoLocal(tenant, b.Repo, r)
			} else {
				e.proven, e.reason = local(tenant, b.Host, r)
			}
			es = append(es, e)
		}
	}
	for {
		for refCheck(es, prevOwned) {
		}
		if !claims(es, prevOwner) {
			return es
		}
	}
}

// refCheck refuses the records whose parents are not known for their host.
func refCheck(es []*boundRecord, prevOwned map[model.ID]map[model.ID]bool) bool {
	known := map[model.ID]map[model.ID]bool{}
	for _, e := range es {
		if e.alive() && hostScoped[e.rec.RecordKind()] {
			if known[e.host] == nil {
				known[e.host] = map[model.ID]bool{}
			}
			known[e.host][e.rec.RecordID()] = true
		}
	}
	changed := false
	for _, e := range es {
		if !e.alive() {
			continue
		}
		for _, p := range refs(e.rec) {
			if p == "" || !known[e.host][p] && !prevOwned[e.host][p] {
				e.reason, changed = refDangling, true
				break
			}
		}
	}
	return changed
}

// claims settles IDs wanted by more than one host, and IDs the previous
// snapshot gave to another host. It reports whether it refused anything.
func claims(es []*boundRecord, prevOwner map[model.ID]model.ID) bool {
	byID := map[model.ID][]*boundRecord{}
	for _, e := range es {
		if e.alive() && hostScoped[e.rec.RecordKind()] {
			byID[e.rec.RecordID()] = append(byID[e.rec.RecordID()], e)
		}
	}
	changed := false
	ban := func(e *boundRecord) {
		if e.alive() {
			e.reason, changed = refClaimed, true
		}
	}
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		cs := byID[id]
		proven := map[model.ID]bool{}
		for _, e := range cs {
			if e.proven {
				proven[e.host] = true
			}
		}
		owner, owned := prevOwner[id]
		switch {
		case len(proven) == 1:
			// The only host whose fields make this ID is its owner.
			p := slices.Collect(maps.Keys(proven))[0]
			for _, e := range cs {
				if e.host != p {
					ban(e)
				}
			}
		case len(proven) > 1:
			for _, e := range cs {
				ban(e)
			}
		case owned:
			for _, e := range cs {
				if e.host != owner {
					ban(e)
				}
			}
		}
		// Several hosts that all claim an ID none can prove, with no earlier
		// owner, stay in: the merge settles it as a conflict and raises a
		// finding. Nobody's record is dropped for being claimed by another.
	}
	return changed
}

// variant is one host's reading of one record.
type variant struct {
	host model.ID
	at   time.Time
	name string
	sha  string
	rec  model.Record
}

// resolve turns every reading of one ID into the one record the snapshot
// holds. Order never decides:
//
//   - one host's several bundles: the host's newest reading gives the fields,
//     and the evidence of all of them is kept;
//   - several hosts that agree (the fields other than evidence and users are
//     equal; a source file is always the same file): the fields are shared,
//     the evidence and users of all are kept;
//   - several hosts that disagree: the riskier reading's fields are kept (a
//     tie is settled by a hash of the fields, so the winner never depends on
//     order or on a time the host wrote), the evidence and users of every
//     reading are kept, and conflict is true so a finding is raised.
//
// A time a host wrote (the collection time of its bundle) is compared only
// between that host's own bundles.
func resolve(vs []variant) (rec model.Record, conflict bool, hosts int) {
	byHost := map[model.ID][]variant{}
	for _, v := range vs {
		byHost[v.host] = append(byHost[v.host], v)
	}
	var perHost []model.Record
	for _, h := range slices.Sorted(maps.Keys(byHost)) {
		own := byHost[h]
		slices.SortStableFunc(own, func(a, b variant) int {
			return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.name, b.name), cmp.Compare(a.sha, b.sha))
		})
		newest := clone(own[len(own)-1].rec)
		for _, v := range own[:len(own)-1] {
			if v.sha == own[len(own)-1].sha {
				combine(newest, v.rec)
			}
			absorb(newest, v.rec)
		}
		perHost = append(perHost, newest)
	}
	if len(perHost) == 1 {
		perHost[0].Rec().Evidence = sortEvidence(perHost[0].Rec().Evidence)
		return perHost[0], false, 1
	}
	fp := make([]string, len(perHost))
	for i, r := range perHost {
		fp[i] = fingerprint(r)
	}
	agree := perHost[0].RecordKind() == model.KindSource
	if !agree {
		agree = true
		for _, f := range fp[1:] {
			agree = agree && f == fp[0]
		}
	}
	best := 0
	for i := 1; i < len(perHost); i++ {
		if c := riskCompare(perHost[i], perHost[best]); c > 0 || c == 0 && fp[i] < fp[best] {
			best = i
		}
	}
	out := perHost[best]
	for i, r := range perHost {
		if i != best {
			absorb(out, r)
		}
	}
	out.Rec().Evidence = sortEvidence(out.Rec().Evidence)
	return out, !agree, len(perHost)
}

// absorb adds the evidence, the users and the latest sighting of src to dst.
func absorb(dst, src model.Record) {
	d := dst.Rec()
	d.Evidence = append(d.Evidence, src.Rec().Evidence...)
	if src.Rec().LastSeen.After(d.LastSeen) {
		d.LastSeen = src.Rec().LastSeen
	}
	if a, ok := dst.(*model.McpServer); ok {
		if b, ok := src.(*model.McpServer); ok {
			a.UsedBy = append(a.UsedBy, b.UsedBy...)
			slices.Sort(a.UsedBy)
			a.UsedBy = slices.Compact(a.UsedBy)
		}
	}
}

var pinRisk = map[model.Pin]int{model.PinNone: 4, model.PinLatest: 3, model.PinRange: 2, model.PinExact: 1}
var authRisk = map[model.Auth]int{model.AuthNone: 3, model.AuthHeader: 2, model.AuthUnknown: 2, model.AuthOAuth: 1}
var decisionRisk = map[model.Decision]int{model.DecisionAllow: 2, model.DecisionAsk: 1}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// riskCompare orders two readings of one record by how much risk each states:
// positive when a is riskier. Kinds without a defined order compare equal.
func riskCompare(a, b model.Record) int {
	switch x := a.(type) {
	case *model.McpServer:
		y := b.(*model.McpServer)
		return cmp.Or(cmp.Compare(pinRisk[x.Pin], pinRisk[y.Pin]), cmp.Compare(b2i(x.Trust), b2i(y.Trust)),
			cmp.Compare(authRisk[x.Auth], authRisk[y.Auth]), cmp.Compare(len(y.ToolsDeny), len(x.ToolsDeny)),
			cmp.Compare(len(x.ToolsAllow), len(y.ToolsAllow)))
	case *model.Permission:
		y := b.(*model.Permission)
		return cmp.Compare(decisionRisk[x.Decision], decisionRisk[y.Decision])
	case *model.Hook:
		y := b.(*model.Hook)
		return cmp.Compare(b2i(x.RunsShell), b2i(y.RunsShell))
	case *model.Credential:
		y := b.(*model.Credential)
		return cmp.Compare(b2i(x.SharedFolder), b2i(y.SharedFolder))
	}
	return 0
}

// fingerprint is the record's hash without what differs from host to host for
// the same thing: where it was read, and who uses it.
func fingerprint(r model.Record) string {
	c := clone(r)
	c.Rec().Evidence = nil
	if s, ok := c.(*model.McpServer); ok {
		s.UsedBy = nil
	}
	h, err := model.RecordHash(c)
	if err != nil {
		return ""
	}
	return h
}

// refusals turns per-bundle counts into notices, one per host and reason,
// and each bundle's total.
func refusals(bundles []Bundle, counts []map[string]int) ([]Notice, []int) {
	totals := make([]int, len(bundles))
	type key struct {
		host   model.ID
		reason string
	}
	sum := map[key]int{}
	for i, m := range counts {
		for reason, n := range m {
			totals[i] += n
			sum[key{bundles[i].Host, reason}] += n
		}
	}
	keys := slices.SortedFunc(maps.Keys(sum), func(a, b key) int {
		if a.host != b.host {
			if a.host < b.host {
				return -1
			}
			return 1
		}
		if a.reason < b.reason {
			return -1
		}
		if a.reason > b.reason {
			return 1
		}
		return 0
	})
	var out []Notice
	for _, k := range keys {
		n := sum[k]
		out = append(out, Notice{Reason: NoticeRecordRefused, Subject: k.host, Count: n,
			Message: fmt.Sprintf("%d records of host %s not merged: %s", n, k.host, refusalText[k.reason])})
	}
	return out, totals
}

// ownedSources lists, per host, the source files it gave: in this run's
// records that were not refused, and in the previous snapshot's input.
func ownedSources(es []*boundRecord, previous *Snapshot) map[model.ID]map[model.ID]bool {
	own := map[model.ID]map[model.ID]bool{}
	add := func(host, id model.ID) {
		if own[host] == nil {
			own[host] = map[model.ID]bool{}
		}
		own[host][id] = true
	}
	for _, e := range es {
		if e.alive() && e.rec.RecordKind() == model.KindSource {
			add(e.host, e.rec.RecordID())
		}
	}
	if previous != nil {
		for _, in := range previous.Inputs {
			for _, id := range in.Records {
				if id.Kind() == model.KindSource {
					add(in.Host, id)
				}
			}
		}
	}
	return own
}

// noteBelongsTo reports whether a bundle's note may reach the analysis: it
// names none of another host's files, and it is not for MS-904, which only the
// census raises (a note's subject is not the bundle's to choose).
func noteBelongsTo(n model.Note, own map[model.ID]bool) bool {
	if n.Rule == "MS-904" || n.Subject != "" {
		return false
	}
	return n.Source == "" || own[n.Source]
}
