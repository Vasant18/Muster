package network

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/catalog"
)

// Options are what one import is run with.
type Options struct {
	Tenant       string
	Source       string
	Now          time.Time
	TZ           *time.Location // nil: a CSV time with no zone is refused
	Covers       *Window
	FilterScope  bool
	Partial      bool              // the operator accepts a partial set
	Columns      map[string]string // field -> header, for headers the alias table lacks
	Scope        Scope
	List         *catalog.AIList
	IsSecretLike func(string) bool // true when a string looks like a token; nil: none do
}

type usageKey struct {
	client, entry, day, via string
}

type usageAgg struct {
	events, nx, blocked, out, in int64
	first, last                  int64
	category                     string
	shared                       bool
}

type govKey struct{ client, agent, day string }

type govAgg struct {
	calls, refused, redacted, monitor int64
	formats                           map[string]bool
	models, servers                   topStrings
	kinds                             map[string]int64
}

// topStrings keeps the n smallest distinct strings, whatever the order they
// arrive in.
type topStrings struct{ v []string }

func (t *topStrings) add(s string, n int) {
	i, found := slices.BinarySearch(t.v, s)
	if found || i >= n {
		return
	}
	t.v = slices.Insert(t.v, i, s)
	if len(t.v) > n {
		t.v = t.v[:n]
	}
}

type clientAgg struct {
	key, kind, label string
	shared           bool
	users            []string // at most two distinct, in sorted order
	manyUsers        bool
	ua               map[string]int
	uaHash           map[string][32]byte
	uaTruncated      bool
}

func (c *clientAgg) addUser(u string) {
	if c.manyUsers || slices.Contains(c.users, u) {
		return
	}
	if len(c.users) == 1 {
		c.manyUsers = true
		return
	}
	c.users = append(c.users, u)
}

// addUA keeps the product tokens with the smallest SHA-256, so the result is
// the same whatever the row order.
func (c *clientAgg) addUA(tok string) {
	if tok == "" {
		return
	}
	if _, ok := c.ua[tok]; ok {
		c.ua[tok]++
		return
	}
	h := sha256.Sum256([]byte(tok))
	if len(c.ua) < MaxUAProducts {
		c.ua[tok], c.uaHash[tok] = 1, h
		return
	}
	c.uaTruncated = true
	worst := ""
	var worstHash [32]byte
	for t, wh := range c.uaHash {
		if worst == "" || string(wh[:]) > string(worstHash[:]) {
			worst, worstHash = t, wh
		}
	}
	if string(h[:]) < string(worstHash[:]) {
		delete(c.ua, worst)
		delete(c.uaHash, worst)
		c.ua[tok], c.uaHash[tok] = 1, h
	}
}

type fileRun struct {
	kind       Kind
	name       string
	dropped    map[string]int
	first      map[string][]int
	rows       int64
	partial    bool
	unread     []string
	unreadSeen map[string]bool
	columns    []string
	endsNL     bool
	lines      int64
}

// run holds everything one import has aggregated so far.
type run struct {
	opt     Options
	floor   time.Time
	clients map[string]*clientAgg
	usage   map[usageKey]*usageAgg
	gov     map[govKey]*govAgg
	counts  Counts
	winMin  int64
	winMax  int64
	winOK   bool

	rowsWithClient, inScope, outScope, future int64
	firstOut                                  []string
	conn                                      *connIndex
	entryIdx                                  map[string]int32
	entryKeys                                 []string
	partials                                  map[string]bool
	formulas                                  int
	veilLines, veilDropped                    int64
	kinds                                     map[Kind]bool
}

func newRun(opt Options) *run {
	floor, _ := time.Parse(time.RFC3339, EpochFloor)
	return &run{opt: opt, floor: floor, clients: map[string]*clientAgg{}, usage: map[usageKey]*usageAgg{}, gov: map[govKey]*govAgg{},
		counts: Counts{Dropped: map[string]int{}}, conn: newConnIndex(), entryIdx: map[string]int32{}, partials: map[string]bool{},
		kinds: map[Kind]bool{}}
}

// unreadField lists the name of a field that was present and not read, cleaned
// and cut, at most MaxUnread of them.
func (r *run) unreadField(f *fileRun, name string) {
	clean := plainText(name, MaxUnreadLen)
	if r.opt.IsSecretLike != nil && r.opt.IsSecretLike(name) {
		clean = "_"
	}
	if f.unreadSeen == nil {
		f.unreadSeen = map[string]bool{}
	}
	if f.unreadSeen[clean] || len(f.unread) >= MaxUnread {
		return
	}
	f.unreadSeen[clean] = true
	f.unread = append(f.unread, clean)
}

func (r *run) drop(f *fileRun, reason string, line int) {
	f.dropped[reason]++
	r.counts.Dropped[reason]++
	if l := f.first[reason]; len(l) < MaxFirstLines {
		f.first[reason] = append(l, line)
	}
}

// Time statuses.
const (
	timeOK = iota
	timeBad
	timeFuture
)

// checkTime places a time: valid, bad (before the floor) or in the future.
func (r *run) checkTime(t time.Time) int {
	switch {
	case t.Before(r.floor):
		return timeBad
	case t.After(r.opt.Now.Add(FutureSlack)):
		return timeFuture
	}
	return timeOK
}

// seeTime counts a row's time into the window and says whether it is usable.
func (r *run) seeTime(f *fileRun, line int, t time.Time, ok bool) bool {
	if !ok {
		r.drop(f, DropBadTime, line)
		return false
	}
	switch r.checkTime(t) {
	case timeBad:
		r.drop(f, DropBadTime, line)
		return false
	case timeFuture:
		r.future++
		r.drop(f, DropFutureTime, line)
		return false
	}
	u := t.Unix()
	if !r.winOK || u < r.winMin {
		r.winMin = u
	}
	if !r.winOK || u > r.winMax {
		r.winMax = u
	}
	r.winOK = true
	return true
}

// epochTime reads seconds, with a fraction, or milliseconds.
func epochTime(s string) (time.Time, bool) {
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9' || s[i] == '.' || s[i] == 'e' || s[i] == 'E' || s[i] == '+' || s[i] == '-') {
			return time.Time{}, false
		}
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return time.Time{}, false
	}
	if v >= 1e11 {
		v /= 1000
	}
	if v > 1e11 {
		return time.Time{}, false
	}
	sec := math.Floor(v)
	return time.Unix(int64(sec), int64((v-sec)*1e9)).UTC(), true
}

// isoTime reads an ISO 8601 time with a zone.
func isoTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04:05Z0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// anyTime reads a Zeek time in any of its three forms.
func anyTime(s string) (time.Time, bool) {
	if t, ok := epochTime(s); ok {
		return t, true
	}
	return isoTime(s)
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// client finds or creates a client. raw is the text the log gave; a client
// whose text is not valid, or looks like a token, becomes an invalid client.
func (r *run) client(kind, label, raw string) (*clientAgg, error) {
	key := ""
	switch kind {
	case ClientAddress:
		key = "addr:" + label
	case ClientName:
		if r.opt.IsSecretLike != nil && r.opt.IsSecretLike(label) {
			kind, label = ClientInvalid, ""
		} else {
			key = "name:" + label
		}
	case ClientPlane:
		key = "plane:" + label
	}
	if kind == ClientInvalid {
		key, label = "invalid:"+sum12(raw), ""
	}
	if c, ok := r.clients[key]; ok {
		return c, nil
	}
	if len(r.clients) >= lim.clients {
		return nil, refuse(CodeTooLarge, "", "more than %d distinct clients", lim.clients)
	}
	c := &clientAgg{key: key, kind: kind, label: label, ua: map[string]int{}, uaHash: map[string][32]byte{}}
	if kind == ClientAddress {
		a, _ := netip.ParseAddr(label)
		c.shared = r.opt.Scope.Shared[a]
	}
	r.clients[key] = c
	return c, nil
}

// scopeAddr applies the tenant's scope to a client address.
func (r *run) scopeAddr(f *fileRun, line int, a netip.Addr) bool {
	r.rowsWithClient++
	if r.opt.Scope.hasAddress(a) {
		r.inScope++
		if r.opt.Scope.Shared[a] {
			r.counts.SharedRows++
		}
		return true
	}
	r.outScope++
	if len(r.firstOut) < 5 {
		r.firstOut = append(r.firstOut, a.String())
	}
	r.drop(f, DropOutOfScope, line)
	return false
}

// scopeName applies the scope to a client name.
func (r *run) scopeName(f *fileRun, line int, n string) bool {
	r.rowsWithClient++
	switch r.opt.Scope.checkName(n) {
	case nameOutOfScope:
		r.outScope++
		if len(r.firstOut) < 5 {
			r.firstOut = append(r.firstOut, n)
		}
		r.drop(f, DropOutOfScope, line)
		return false
	case nameUnscoped:
		r.counts.UnscopedNames++
	}
	r.inScope++
	return true
}

func (r *run) entryID(key string) int32 {
	if i, ok := r.entryIdx[key]; ok {
		return i
	}
	i := int32(len(r.entryKeys))
	r.entryIdx[key] = i
	r.entryKeys = append(r.entryKeys, key)
	return i
}

type usageDelta struct{ events, nx, blocked, out, in int64 }

func (r *run) addUsage(c *clientAgg, e catalog.AIEntry, via string, t time.Time, d usageDelta) error {
	k := usageKey{c.key, e.Key, day(t), via}
	u := r.usage[k]
	if u == nil {
		if len(r.usage) >= lim.usage {
			return refuse(CodeTooLarge, "", "more than %d usage rows", lim.usage)
		}
		u = &usageAgg{first: t.Unix(), last: t.Unix(), category: e.Category, shared: e.Shared}
		r.usage[k] = u
	}
	u.events += d.events
	u.nx += d.nx
	u.blocked += d.blocked
	u.out += d.out
	u.in += d.in
	u.first, u.last = min(u.first, t.Unix()), max(u.last, t.Unix())
	return nil
}

// result builds the stored import from what was aggregated.
func (r *run) result(files []InputFile) *Import {
	imp := &Import{Schema: Schema, Tenant: r.opt.Tenant, Source: r.opt.Source, ImportedAt: r.opt.Now.UTC().Truncate(time.Second),
		Covers: r.opt.Covers, Files: files, Counts: r.counts, PartialReasons: []string{}, RulesNotEvaluated: []NotEvaluated{},
		Clients: []Client{}, Usage: []Usage{}, Governed: []Governed{}}
	if r.opt.List != nil && (r.kinds[ZeekDNS] || r.kinds[ZeekConn] || r.kinds[ProxyCSV]) {
		imp.AIDomainsVersion = r.opt.List.Version
	}
	if r.winOK {
		imp.Window = &Window{Start: time.Unix(r.winMin, 0).UTC(), End: time.Unix(r.winMax, 0).UTC()}
	}
	for k := range r.kinds {
		imp.Kinds = append(imp.Kinds, k)
	}
	slices.Sort(imp.Kinds)

	keys := make([]string, 0, len(r.clients))
	for k := range r.clients {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	index := map[string]int{}
	for i, k := range keys {
		c := r.clients[k]
		index[k] = i
		out := Client{Key: k, Kind: c.kind, Label: c.label, Shared: c.shared, Users: Users{State: "none"}}
		switch {
		case c.manyUsers:
			out.Users.State = "many"
		case len(c.users) == 1:
			out.Users.State = "one"
			if !strings.HasPrefix(c.users[0], "invalid:") {
				out.Users.User = c.users[0]
			}
		}
		for tok, n := range c.ua {
			out.UAProducts = append(out.UAProducts, UAProduct{Product: tok, Count: n})
		}
		slices.SortFunc(out.UAProducts, func(a, b UAProduct) int { return cmp.Compare(a.Product, b.Product) })
		out.UATruncated = c.uaTruncated
		imp.Clients = append(imp.Clients, out)
	}
	ukeys := make([]usageKey, 0, len(r.usage))
	for k := range r.usage {
		ukeys = append(ukeys, k)
	}
	slices.SortFunc(ukeys, func(a, b usageKey) int {
		return cmp.Or(cmp.Compare(index[a.client], index[b.client]), cmp.Compare(a.entry, b.entry), cmp.Compare(a.day, b.day), cmp.Compare(a.via, b.via))
	})
	for _, k := range ukeys {
		u := r.usage[k]
		imp.Usage = append(imp.Usage, Usage{Client: index[k.client], Entry: k.entry, Category: u.category, Shared: u.shared, Day: k.day, Via: k.via,
			Events: u.events, NXDomain: u.nx, Blocked: u.blocked, BytesOut: u.out, BytesIn: u.in,
			FirstSeen: time.Unix(u.first, 0).UTC(), LastSeen: time.Unix(u.last, 0).UTC()})
	}
	gkeys := make([]govKey, 0, len(r.gov))
	for k := range r.gov {
		gkeys = append(gkeys, k)
	}
	slices.SortFunc(gkeys, func(a, b govKey) int {
		return cmp.Or(cmp.Compare(index[a.client], index[b.client]), cmp.Compare(a.agent, b.agent), cmp.Compare(a.day, b.day))
	})
	for _, k := range gkeys {
		g := r.gov[k]
		out := Governed{Client: index[k.client], Agent: k.agent, Day: k.day, Calls: g.calls, Refused: g.refused, Redacted: g.redacted,
			MonitorOnly: g.monitor, Models: g.models.v, Servers: g.servers.v}
		for f := range g.formats {
			out.Formats = append(out.Formats, f)
		}
		slices.Sort(out.Formats)
		for kind, n := range g.kinds {
			out.FindingKinds = append(out.FindingKinds, FindingKind{Kind: kind, Count: n})
		}
		slices.SortFunc(out.FindingKinds, func(a, b FindingKind) int { return cmp.Compare(a.Kind, b.Kind) })
		imp.Governed = append(imp.Governed, out)
	}
	return imp
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// cutUTF8 cuts s to at most n bytes without splitting a character.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
