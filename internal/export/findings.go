package export

import (
	"bytes"
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
)

// What one export file holds at most. A limit that cuts something is counted
// in Result and said in the file where its format allows.
const (
	DefaultLimit    = 100_000
	DefaultMaxBytes = 128 << 20
)

// Longest values, in characters, before a value is cut with a count.
const (
	nameMax     = 200
	explainMax  = 1000
	pathMax     = 300
	pointerMax  = 200
	reasonMax   = 300
	idMax       = 64
	evidenceMax = 5 // evidence items per finding
)

// Options choose what the findings exports hold. By default: the open
// findings of the latest census, at most DefaultLimit and DefaultMaxBytes.
type Options struct {
	Accepted bool // also the accepted findings
	Closed   bool // also the findings the latest census closed, so a ticket can be closed
	Limit    int  // most findings written; 0 is DefaultLimit
	MaxBytes int  // most bytes written; 0 is DefaultMaxBytes
}

// Result is a findings export and what it left out. Every count is also in
// the file, except for the ticket CSV, which has no row for it.
type Result struct {
	Data      []byte
	Written   int    // findings in Data
	LeftOut   int    // findings cut by a limit
	Why       string // "limit" or "size" when LeftOut is not 0
	Foreign   int    // records or findings of another tenant, left out
	Malformed int    // findings left out: no valid ID or rule, a repeated ID, or no valid tenant
	Truncated int    // findings with a value cut short
	Unread    int    // earlier findings not written as closed: their place was not fully read
}

// Notes say in words what the export left out; the caller prints them.
func (r Result) Notes() []string {
	var out []string
	if r.LeftOut > 0 {
		out = append(out, fmt.Sprintf("%d findings were left out: the %s of this export was reached", r.LeftOut, r.Why))
	}
	if r.Foreign > 0 {
		out = append(out, fmt.Sprintf("%d records of another tenant were left out; the caller gave the export more than one tenant's data", r.Foreign))
	}
	if r.Malformed > 0 {
		out = append(out, fmt.Sprintf("%d findings were left out: no valid ID or rule, or an ID seen twice", r.Malformed))
	}
	if r.Truncated > 0 {
		out = append(out, fmt.Sprintf("%d findings have a value cut short; the value says by how much", r.Truncated))
	}
	if r.Unread > 0 {
		out = append(out, fmt.Sprintf("%d findings of the last census are not written, as open or as closed: the place they were found in was not fully read this time", r.Unread))
	}
	return out
}

const (
	statusOpen     = "open"
	statusAccepted = "accepted"
	statusClosed   = "closed"
)

var statusOrder = map[string]int{statusOpen: 0, statusAccepted: 1, statusClosed: 2}

// closeReasons are what census.Diff says; any other value is shown as unknown.
var closeReasons = []string{"fixed", "accepted", "subject removed"}

var ruleID = regexp.MustCompile(`^MS-[0-9]{3}$`)

// cefSeverity is the 0 to 10 scale of CEF: info 0, low 3, medium 5, high 8,
// critical 10 (CEF calls 0 to 3 low, 4 to 6 medium, 7 to 8 high, 9 to 10
// very high). priorities are the names ticket systems use for the same rungs.
var (
	cefSeverity = [...]int{0, 3, 5, 8, 10}
	priorities  = [...]string{"Lowest", "Low", "Medium", "High", "Highest"}
)

// level takes the riskier reading of a severity that is out of range.
func level(s model.Severity) model.Severity {
	if s < model.Info || s > model.Critical {
		return model.Critical
	}
	return s
}

// entry is a finding picked for the export. It points into the caller's
// slices, so a census of 100000 findings is not copied.
type entry struct {
	f      *model.Finding
	status string
	reason string
}

// item is one finding ready to write, with what the writers need around it.
type item struct {
	f       *model.Finding
	status  string
	reason  string
	kind    string
	name    model.Text // the subject's name in the file
	agent   model.ID
	host    model.ID
	tool    model.Text
	owner   model.Text
	title   string
	fix     string
	labels  []string
	evTotal int
	ev      []model.Evidence
}

// set is what one export writes: its own tenant's findings in order.
type set struct {
	tenant   string
	takenAt  time.Time
	muster   string
	catalog  string
	entries  []entry
	ix       *plan
	cat      *catalog.Catalog
	res      Result
	limit    int
	maxBytes int
}

var ruleTitles = func() map[string]string {
	m := map[string]string{}
	for _, r := range analysis.Rules {
		m[r.ID] = r.Title
	}
	return m
}()

// collect picks the findings to export from one tenant's snapshot and the
// change since the census before it (nil when there is none), in the order
// open, accepted, closed, then by severity, rule and ID. A finding is listed
// once, as the latest census has it.
func collect(s report.Snapshot, d *report.Diff, cat *catalog.Catalog, o Options) *set {
	if cat == nil {
		if c, err := catalog.Builtin(); err == nil {
			cat = c
		} else {
			cat = &catalog.Catalog{}
		}
	}
	st := &set{tenant: s.Tenant, takenAt: s.TakenAt.UTC(), muster: s.Muster, catalog: s.CatalogVersion, cat: cat,
		limit: cmp.Or(o.Limit, DefaultLimit), maxBytes: cmp.Or(o.MaxBytes, DefaultMaxBytes)}
	if !model.ValidSlug(s.Tenant) {
		st.res.Malformed = len(s.Findings)
		return st
	}
	// the findings are checked below without a copy; OwnOnly does the rest
	findings := s.Findings
	s.Findings, s.Scores = nil, nil
	own, foreign := s.OwnOnly()
	st.res.Foreign = foreign
	st.ix = recordIndex(own.Records)
	seen := make(map[model.ID]bool, len(findings))
	add := func(f *model.Finding, status, reason string) {
		if f.ID.Kind() != model.KindFinding || !ruleID.MatchString(f.Rule) || seen[f.ID] {
			st.res.Malformed++
			return
		}
		seen[f.ID] = true
		st.entries = append(st.entries, entry{f, status, reason})
	}
	for i := range findings {
		f := &findings[i]
		if f.Tenant != s.Tenant {
			st.res.Foreign++
			continue
		}
		switch f.State {
		case model.StateAccepted:
			if o.Accepted {
				add(f, statusAccepted, "")
			}
		case model.StateFixed:
			if o.Closed {
				add(f, statusClosed, "fixed")
			}
		default:
			add(f, statusOpen, "")
		}
	}
	if o.Closed && d != nil {
		if d.Tenant != s.Tenant {
			st.res.Foreign += len(d.FindingsClosed) + len(d.FindingsUnread)
		} else {
			for _, f := range d.FindingsUnread {
				if f.Tenant != s.Tenant {
					st.res.Foreign++
				} else {
					st.res.Unread++
				}
			}
			for i := range d.FindingsClosed {
				c := &d.FindingsClosed[i]
				switch {
				case c.Finding.Tenant != s.Tenant:
					st.res.Foreign++
				case !seen[c.Finding.ID]:
					reason := "unknown"
					if slices.Contains(closeReasons, c.Reason) {
						reason = c.Reason
					}
					add(&c.Finding, statusClosed, reason)
				}
			}
		}
	}
	slices.SortFunc(st.entries, func(a, b entry) int {
		return cmp.Or(cmp.Compare(statusOrder[a.status], statusOrder[b.status]),
			cmp.Compare(level(b.f.Severity), level(a.f.Severity)), cmp.Compare(a.f.Rule, b.f.Rule), cmp.Compare(a.f.ID, b.f.ID))
	})
	return st
}

// recordIndex is what the subject lookups need: the records by ID.
func recordIndex(rs []model.Record) *plan {
	p := &plan{byID: make(map[model.ID]model.Record, len(rs))}
	for _, r := range rs {
		p.byID[r.RecordID()] = r
	}
	return p
}

func (st *set) describe(e entry) item {
	f := e.f
	it := item{f: f, status: e.status, reason: e.reason, title: ruleTitles[f.Rule], evTotal: len(f.Evidence)}
	if it.title == "" {
		it.title = "Rule " + f.Rule
	}
	if fix, ok := catalog.FixText(f.Rule); ok {
		it.fix = fix
	} else {
		it.fix = "No fix text is recorded for this rule. Run muster rules " + f.Rule + " to see what it checks."
	}
	for _, l := range st.cat.Labels(f.Rule).All() {
		if labelToken.MatchString(l) {
			it.labels = append(it.labels, l)
		}
	}
	it.ev = f.Evidence[:min(len(f.Evidence), evidenceMax)]
	it.kind, it.name = st.ix.subject(f.Subject)
	if a, ok := st.ix.byID[st.ix.agentOf(f.Subject)].(*model.Agent); ok {
		it.agent, it.host, it.tool = a.ID, a.Host, model.T(a.Tool)
		if ow, ok := st.ix.byID[a.Owner].(*model.Owner); ok {
			it.owner = ow.Principal
		}
	}
	return it
}

// labelToken is what a label may be: ticket systems split labels on spaces
// and commas.
var labelToken = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// subject names the record a finding is about, as a kind word and its name.
func (p *plan) subject(id model.ID) (string, model.Text) {
	switch r := p.byID[id].(type) {
	case *model.Agent:
		return "agent", r.Name
	case *model.Context:
		if a, ok := p.byID[r.Agent].(*model.Agent); ok && r.Project.IsZero() {
			return "agent", a.Name
		}
		return "context", r.Project
	case *model.McpServer:
		return "server", r.Name
	case *model.Skill:
		return "skill", r.Name
	case *model.Source:
		return "file", r.Path
	case *model.Hook:
		return "hook", r.Event
	case *model.Credential:
		return "credential", r.KeyName
	case *model.Permission:
		return "permission", r.Rule
	case nil:
		if k := id.Kind(); k != "" {
			return string(k), model.Text{}
		}
		return "record", model.Text{}
	default:
		return string(r.RecordKind()), model.Text{}
	}
}

// cutter counts the characters cut from the values of one finding.
type cutter struct{ n int }

func (c *cutter) clip(t model.Text, max int) model.Text {
	out, n := safeout.Clip(t, max)
	c.n += n
	return out
}

func text(s string) model.Text { return model.T(s) }

// cells are the values of one finding, joined and cut, still evidence text.
type cells struct {
	subject     model.Text // "agent Claude Code"
	subjectID   model.Text
	name        model.Text
	tool, owner model.Text
	explanation model.Text
	evidence    []evidenceText // at most evidenceMax
	acceptedBy  model.Text
	acceptedWhy model.Text
	cut         int
}

func (it item) cells() cells {
	var c cutter
	var out cells
	out.name = c.clip(it.name, nameMax)
	out.subject = safeout.Join(" ", text(it.kind), out.name)
	out.subjectID = c.clip(text(string(it.f.Subject)), idMax)
	out.tool, out.owner = c.clip(it.tool, nameMax), c.clip(it.owner, nameMax)
	out.explanation = c.clip(it.f.Explanation, explainMax)
	for _, e := range it.ev {
		out.evidence = append(out.evidence, evidenceText{c.clip(e.Path, pathMax), e.Line, c.clip(e.Pointer, pointerMax)})
	}
	if a := it.f.Accepted; a != nil {
		out.acceptedBy, out.acceptedWhy = c.clip(a.By, nameMax), c.clip(a.Reason, reasonMax)
	}
	out.cut = c.n
	return out
}

// evidenceText is one place in a file, cut to size.
type evidenceText struct {
	path    model.Text
	line    int
	pointer model.Text
}

// where is "path:line at pointer".
func (e evidenceText) where() model.Text {
	parts := []model.Text{e.path}
	if e.line > 0 {
		parts = append(parts, text(":"+strconv.Itoa(e.line)))
	}
	if !e.pointer.IsZero() {
		parts = append(parts, text(" at "), e.pointer)
	}
	return safeout.Join("", parts...)
}

// evidenceList is the places of a finding, "; "-separated, with a count of
// those not listed.
func (c cells) evidenceList(total int) model.Text {
	var parts []model.Text
	for _, e := range c.evidence {
		parts = append(parts, e.where())
	}
	if n := total - len(c.evidence); n > 0 {
		parts = append(parts, text("and "+strconv.Itoa(n)+" more"))
	}
	return safeout.Join("; ", parts...)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (it item) firstSeen() time.Time {
	if !it.f.Opened.IsZero() {
		return it.f.Opened
	}
	return it.f.FirstSeen
}

// write runs line for each finding in order until a limit is reached, then
// adds what trailer gives for the counts. head is written first.
func (st *set) write(head []byte, line func(it item) ([]byte, bool), trailer func(Result) []byte) Result {
	var buf bytes.Buffer
	buf.Write(head)
	for _, e := range st.entries {
		if st.res.Written >= st.limit {
			st.res.Why = "limit"
			break
		}
		b, cut := line(st.describe(e))
		if buf.Len()+len(b) > st.maxBytes {
			st.res.Why = "size"
			break
		}
		buf.Write(b)
		st.res.Written++
		if cut {
			st.res.Truncated++
		}
	}
	st.res.LeftOut = len(st.entries) - st.res.Written
	if trailer != nil && (st.res.LeftOut > 0 || st.res.Foreign > 0 || st.res.Malformed > 0) {
		buf.Write(trailer(st.res))
	}
	st.res.Data = buf.Bytes()
	return st.res
}
