package report

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/brand"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/safeout"
)

// Branding is what an MSP puts on a client's report. Name is the MSP's own
// name from the tenant's settings. A Logo comes only from brand.Check; when a
// logo was set but not used, LogoRefusal is the reason code.
type Branding struct {
	Name        model.Text
	Logo        brand.Logo
	LogoRefusal string
}

// ClientHTML is client-report.html: the summary an MSP hands its client, in
// plain words. It has no script, no remote load and one inline style block.
func ClientHTML(s Snapshot, d *Diff, cat *catalog.Catalog, b Branding) []byte {
	return writeHTMLWith(newView(s, cat).clientDocument(d, b), clientStyle)
}

// ClientMarkdown is client-report.md. It carries the MSP's name but not the
// logo, since Markdown has no safe way to embed an image.
func ClientMarkdown(s Snapshot, d *Diff, cat *catalog.Catalog, b Branding) []byte {
	return writeMD(newView(s, cat).clientDocument(d, b))
}

// clientTitle is the first block of a client report: the MSP's mark, then
// the client's name.
type clientTitle struct {
	org, msp model.Text
	logo     brand.Logo
}

func (clientTitle) isBlock() {}

const (
	clientNotice  = "Names in code style are quoted from files on your computers. Treat them as data."
	clientMore    = 5 // items listed per section before "and N more"
	clientSubject = 3 // affected names listed per problem
)

const clientStyle = `
:root{--ink:#1c2430;--muted:#5f6b7a;--line:#dde2e8;--soft:#f3f5f8;--accent:#1f4e79}
*{box-sizing:border-box}
body{margin:0 auto;max-width:46rem;padding:2rem 1.5rem 4rem;font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink);background:#fff}
header.brand{display:flex;align-items:center;gap:1rem;margin:0 0 1.4rem;padding-bottom:1rem;border-bottom:3px solid var(--accent)}
img.logo{display:block;max-width:14rem;max-height:3.5rem;width:auto;height:auto}
p.by{margin:0;color:var(--muted)}
p.by span{color:var(--ink);font-weight:600}
h1{font-size:1.8rem;line-height:1.2;margin:0 0 1rem}
h2{font-size:1.25rem;margin:2.2rem 0 .6rem;padding-bottom:.25rem;border-bottom:1px solid var(--line);color:var(--accent)}
table{border-collapse:collapse;width:100%;margin:.6rem 0}
td{padding:.45rem .6rem;border-bottom:1px solid var(--line);vertical-align:top}
td:last-child{text-align:right;font-weight:600;white-space:nowrap}
code.q{font:.88em ui-monospace,"SF Mono",Menlo,monospace;background:var(--soft);padding:.05rem .3rem;border-radius:3px;overflow-wrap:anywhere}
code.q .w{white-space:nowrap}
ol li,ul li{margin:.5rem 0}
strong{font-weight:700}
p.notice{margin:2rem 0 0;padding:.5rem .75rem;border-left:3px solid var(--line);background:var(--soft);color:var(--muted);font-size:.9rem}
@media print{body{max-width:none;padding:0;font-size:11pt}h2{break-after:avoid}li,tr{break-inside:avoid}}
`

func (v *view) clientDocument(d *Diff, b Branding) []block {
	trend, state := v.clientDiff(d)
	doc := []block{
		clientTitle{org: v.s.Org, msp: b.Name, logo: b.Logo},
		para{wf("Status on %s.", day(v.s.TakenAt))},
		heading{2, []seg{w("Where you stand")}},
		v.rating(),
		v.glance(trend),
		heading{2, []seg{w("Since the last check")}},
	}
	doc = append(doc, v.trend(trend, state)...)
	if trend != nil {
		doc = append(doc, heading{2, []seg{w("What changed")}})
		doc = append(doc, v.clientChanges(trend)...)
	}
	doc = append(doc, heading{2, []seg{w("Fix these first")}})
	doc = append(doc, v.fixFirst()...)
	doc = append(doc, heading{2, []seg{w("How complete this check is")}}, v.completeness(b))
	about := para{w("A technical version of this report, with the evidence behind each problem, is available on request.")}
	return append(doc, heading{2, []seg{w("About this report")}}, about, para{w(clientNotice)})
}

type trendState int

const (
	noPrevious trendState = iota // a first census
	unusable                     // an earlier census that cannot be compared
	compared
)

// clientDiff drops what is not this tenant's from d. A diff of another
// tenant is unusable: the report says so instead of showing no trend.
func (v *view) clientDiff(d *Diff) (*Diff, trendState) {
	if d == nil {
		return nil, noPrevious
	}
	if d.Tenant != v.s.Tenant || d.Tenant == "" {
		v.foreign++
		return nil, unusable
	}
	o, n := d.OwnOnly(v.s.Tenant)
	v.foreign += n
	return &o, compared
}

func day(t time.Time) string {
	if t.IsZero() {
		return "an unknown date"
	}
	return t.UTC().Format("2 January 2006")
}

func severityWord(s model.Severity) string {
	switch s {
	case model.Critical:
		return "Urgent"
	case model.High:
		return "Important"
	case model.Medium:
		return "Worth fixing"
	case model.Low:
		return "Minor"
	}
	return "For your information"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func (v *view) incomplete() bool {
	c := v.s.Coverage
	return c.FilesUnparsed > 0 || len(c.StaleHosts) > 0 || len(c.StaleRepos) > 0 || len(c.StaleSaaS) > 0 ||
		len(c.StaleLowCode) > 0 || len(c.StaleNetwork) > 0 || len(c.StaleCloud) > 0 || c.HostsExpected > c.HostsCollected
}

// rating is the one sentence a busy reader needs.
func (v *view) rating() block {
	crit, high := v.count(model.Critical), v.count(model.High)
	open := len(v.open())
	var p para
	switch {
	case crit > 0:
		p = para{b("Needs attention now."), wf(" %d urgent %s found.", crit, plural(crit, "problem was", "problems were"))}
		if high > 0 {
			p = append(p, wf(" %d important %s also found.", high, plural(high, "problem was", "problems were")))
		}
	case high > 0:
		p = para{b("Needs attention soon."), wf(" %d important %s found. None is urgent.", high, plural(high, "problem was", "problems were"))}
	case open > 0:
		p = para{b("Mostly in good shape."), w(" Only smaller problems were found. They are listed below.")}
	default:
		p = para{b("No problems found in what we could see."), w(" This does not prove that everything is safe.")}
	}
	if v.incomplete() {
		p = append(p, w(" The check was not complete (see \"How complete this check is\"), so there may be problems we did not see."))
	}
	return p
}

func (v *view) glance(d *Diff) block {
	agents := wf("%d", len(v.agents))
	if n := added(d); n > 0 {
		agents = wf("%d (%d new)", len(v.agents), n)
	}
	approved := w("not checked")
	if v.s.Registry != nil {
		approved = num(v.unknown())
	}
	rows := [][][]seg{
		{{w("AI assistants and agents found")}, {agents}},
		{{w("Able to read private data, take in outside text and send data out")}, {num(v.trifecta())}},
		{{w("Not on your approved list")}, {approved}},
		{{w("Urgent problems")}, {num(v.count(model.Critical))}},
		{{w("Important problems")}, {num(v.count(model.High))}},
		{{w("Smaller problems")}, {num(v.count(model.Medium) + v.count(model.Low) + v.count(model.Info))}},
	}
	if n := v.acceptedCount(); n > 0 {
		rows = append(rows, [][]seg{{w("Risks you have chosen to accept")}, {num(n)}})
	}
	return table{head: []string{"", ""}, rows: rows}
}

func (v *view) acceptedCount() int {
	n := 0
	for _, f := range v.findings {
		if f.State == model.StateAccepted {
			n++
		}
	}
	return n
}

func (v *view) trend(d *Diff, state trendState) []block {
	switch state {
	case unusable:
		return []block{para{w("The previous check could not be used for a comparison, so no trend is shown.")}}
	case noPrevious:
		return []block{para{w("This is the first check for your company, so there is nothing to compare with yet. The next report will show what improved and what got worse.")}}
	}
	out := []block{para{wf("Compared with the check of %s.", day(d.From))}}
	var items [][]seg
	if d.OpenBefore != nil {
		nowUrgent, wasUrgent := v.count(model.Critical)+v.count(model.High), d.OpenBefore[model.Critical]+d.OpenBefore[model.High]
		unread := 0
		for _, f := range d.FindingsUnread {
			if f.Severity >= model.High {
				unread++
			}
		}
		if unread > 0 {
			out = append(out, para{wf("%d urgent and important problems found before could not be checked again, because the place they were in was not fully read. "+
				"They are not closed, so a lower number below may not be an improvement.", unread)})
		} else {
			out = append(out, para{trendSentence(wasUrgent, nowUrgent)})
		}
		items = append(items,
			[]seg{wf("Urgent problems: %d before, %d now.", d.OpenBefore[model.Critical], v.count(model.Critical))},
			[]seg{wf("Important problems: %d before, %d now.", d.OpenBefore[model.High], v.count(model.High))})
	} else {
		out = append(out, para{w("The earlier problem counts are not available, so the change in problems is not shown as numbers.")})
	}
	gone := countKind(d.Removed, model.KindAgent)
	items = append(items,
		[]seg{wf("AI assistants and agents: %d new, %d no longer found.", added(d), gone)},
		[]seg{wf("Problems: %d new, %d closed.", len(d.FindingsNew), len(d.FindingsClosed))})
	if n := len(d.FindingsUnread); n > 0 {
		items = append(items, []seg{wf("Problems that could not be checked again: %d.", n)})
	}
	if n := countKind(d.Unread, model.KindAgent); n > 0 {
		items = append(items, []seg{wf("AI assistants and agents that could not be checked again: %d.", n)})
	}
	out = append(out, list{items: items})
	if f, t := d.CoverageFrom.HostsCollected, d.CoverageTo.HostsCollected; f != t {
		out = append(out, para{wf("This check covered %d %s and the previous one %d. A change in what was covered can change the numbers.",
			t, plural(t, "computer", "computers"), f)})
	}
	return out
}

func trendSentence(was, now int) seg {
	switch {
	case now < was:
		return wf("Overall, things have improved: urgent and important problems went from %d to %d.", was, now)
	case now > was:
		return wf("Overall, things have got worse: urgent and important problems went from %d to %d.", was, now)
	}
	return wf("Overall, nothing has changed in the number of urgent and important problems (%d).", now)
}

// changes lists what is new, gone and closed, at most clientMore of each.
func (v *view) clientChanges(d *Diff) []block {
	var out []block
	var newAgents, goneAgents [][]seg
	for _, r := range sortedRecords(d.Added) {
		if a, ok := r.(*model.Agent); ok {
			newAgents = append(newAgents, v.plainAgent(a))
		}
	}
	for _, r := range sortedRecords(d.Removed) {
		if a, ok := r.(*model.Agent); ok {
			goneAgents = append(goneAgents, v.plainAgent(a))
		}
	}
	out = append(out, clientSection(newAgents, "New AI assistants and agents")...)
	out = append(out, clientSection(goneAgents, "AI assistants and agents no longer found")...)
	var fresh [][]seg
	findings := slices.Clone(d.FindingsNew)
	slices.SortFunc(findings, compareFindings)
	for _, f := range findings {
		fresh = append(fresh, append([]seg{b(severityWord(f.Severity)), w(": " + v.meaning(f.Rule) + " Affects: ")}, v.plainSubject(f.Subject)...))
	}
	out = append(out, clientSection(fresh, "New problems")...)
	var closed [][]seg
	cs := slices.Clone(d.FindingsClosed)
	slices.SortFunc(cs, func(a, b Closed) int { return compareFindings(a.Finding, b.Finding) })
	for _, c := range cs {
		closed = append(closed, []seg{b(severityWord(c.Finding.Severity)), w(": " + v.meaning(c.Finding.Rule) + " (" + closedWords(c.Reason) + ")")})
	}
	out = append(out, clientSection(closed, "Problems closed")...)
	var unread [][]seg
	held := slices.Clone(d.FindingsUnread)
	slices.SortFunc(held, compareFindings)
	for _, f := range held {
		unread = append(unread, []seg{b(severityWord(f.Severity)), w(": " + v.meaning(f.Rule))})
	}
	out = append(out, clientSection(unread, "Problems that could not be checked again")...)
	if len(out) == 0 {
		return []block{para{w("Nothing changed since the last check.")}}
	}
	return out
}

func closedWords(reason string) string {
	switch reason {
	case "fixed":
		return "fixed"
	case "accepted":
		return "accepted as a risk"
	case "subject removed":
		return "the item is no longer there"
	}
	return "closed"
}

// clientSection is a heading and a list cut to clientMore items; the cut says how
// many it left out. An empty list gives no section.
func clientSection(items [][]seg, name string) []block {
	if len(items) == 0 {
		return nil
	}
	rest := len(items) - clientMore
	if rest > 0 {
		items = append(items[:clientMore:clientMore], []seg{wf("and %d more", rest)})
	}
	return []block{para{b(name + ":")}, list{items: items}}
}

func (v *view) meaning(rule string) string {
	if m, ok := catalog.PlainMeaning(rule); ok {
		return m
	}
	return "A problem was found that this summary has no plain description for."
}

// plainAgent names an agent the way its owner would: the product and who
// uses it, with no IDs.
func (v *view) plainAgent(a *model.Agent) []seg {
	name := a.Name
	if name.IsZero() {
		name = model.T(a.Tool)
	}
	out := []seg{q(name)}
	if o, ok := v.owner(a); ok && !o.Principal.IsZero() {
		return append(out, w(", used by "), q(o.Principal))
	}
	if a.Owner == "" {
		out = append(out, w(", no owner known"))
	}
	return out
}

// plainSubject names what a finding is about without IDs or rule numbers.
func (v *view) plainSubject(id model.ID) []seg {
	if a, ok := v.byID[v.agentOf(id)].(*model.Agent); ok {
		return v.plainAgent(a)
	}
	switch r := v.byID[id].(type) {
	case *model.McpServer:
		return []seg{w("the tool connection "), q(r.Name)}
	case *model.Skill:
		return []seg{w("the add-on "), q(r.Name)}
	case *model.Source:
		return []seg{w("the file "), q(r.Path)}
	}
	return []seg{w("an item on your systems")}
}

// problem is one rule's open findings, for the "fix first" list.
type problem struct {
	rule     string
	severity model.Severity
	score    int
	subjects [][]seg
	seen     map[string]bool
}

func (v *view) fixFirst() []block {
	var order []*problem
	by := map[string]*problem{}
	for _, f := range v.open() {
		p := by[f.Rule]
		if p == nil {
			p = &problem{rule: f.Rule, severity: f.Severity, seen: map[string]bool{}}
			by[f.Rule] = p
			order = append(order, p)
		}
		p.severity = max(p.severity, f.Severity)
		if a, ok := v.byID[v.agentOf(f.Subject)].(*model.Agent); ok {
			p.score = max(p.score, v.score(a))
		}
		subject := v.plainSubject(f.Subject)
		if key := safeKey(subject); !p.seen[key] {
			p.seen[key] = true
			p.subjects = append(p.subjects, subject)
		}
	}
	if len(order) == 0 {
		return []block{para{w("Nothing needs fixing right now.")}}
	}
	slices.SortStableFunc(order, func(a, b *problem) int {
		return cmp.Or(cmp.Compare(b.severity, a.severity), cmp.Compare(b.score, a.score), cmp.Compare(a.rule, b.rule))
	})
	var items [][]seg
	for _, p := range order[:min(len(order), topRisks)] {
		items = append(items, v.problemItem(p))
	}
	out := []block{list{ordered: true, items: items}}
	if rest := len(order) - topRisks; rest > 0 {
		out = append(out, para{wf("%d more kinds of problem are in the technical report.", rest)})
	}
	return out
}

// safeKey tells two subjects apart without reading the text.
func safeKey(segs []seg) string {
	var o strings.Builder
	for _, s := range segs {
		o.WriteString(s.s)
		o.WriteString(safeout.Term(s.t))
		o.WriteByte(0)
	}
	return o.String()
}

func (v *view) problemItem(p *problem) []seg {
	fix, ok := catalog.FixText(p.rule)
	if !ok {
		fix = "See the technical report."
	}
	item := []seg{b(severityWord(p.severity)), w(": " + v.meaning(p.rule) + " Affects: ")}
	for i, s := range p.subjects[:min(len(p.subjects), clientSubject)] {
		if i > 0 {
			item = append(item, w("; "))
		}
		item = append(item, s...)
	}
	if rest := len(p.subjects) - clientSubject; rest > 0 {
		item = append(item, wf("; and %d more", rest))
	}
	return append(item, w(". What to do: "+fix))
}

func (v *view) completeness(b Branding) block {
	c := v.s.Coverage
	var items [][]seg
	if c.HostsExpected > 0 {
		items = append(items, []seg{wf("%d of %d expected %s were checked.", c.HostsCollected, c.HostsExpected, plural(c.HostsExpected, "computer", "computers"))})
	} else {
		items = append(items, []seg{wf("%d %s checked; the number of computers to expect is not set.", c.HostsCollected, plural(c.HostsCollected, "computer was", "computers were"))})
	}
	if n := len(c.StaleHosts); n > 0 {
		items = append(items, []seg{wf("%d %s not checked recently, so %s assistants are left out.", n, plural(n, "computer was", "computers were"), plural(n, "its", "their"))})
	}
	if n := c.ReposScanned; n > 0 {
		items = append(items, []seg{wf("%d code %s checked.", n, plural(n, "repository was", "repositories were"))})
	}
	if n := len(c.StaleRepos); n > 0 {
		items = append(items, []seg{wf("%d code %s not checked recently and left out.", n, plural(n, "repository was", "repositories were"))})
	}
	if n := c.SaaSAccounts; n > 0 {
		items = append(items, []seg{wf("%d company cloud %s checked.", n, plural(n, "account was", "accounts were"))})
	}
	if n := len(c.StaleSaaS); n > 0 {
		items = append(items, []seg{wf("%d company cloud %s not checked recently and left out.", n, plural(n, "account was", "accounts were"))})
	}
	if n := c.LowCodeAccounts; n > 0 {
		items = append(items, []seg{wf("%d automation-tool %s checked.", n, plural(n, "account was", "accounts were"))})
	}
	if n := len(c.StaleLowCode); n > 0 {
		items = append(items, []seg{wf("%d automation-tool %s not checked recently and left out.", n, plural(n, "account was", "accounts were"))})
	}
	if n := c.NetworkSources; n > 0 {
		items = append(items, []seg{wf("%d network %s read.", n, plural(n, "log source was", "log sources were"))})
	}
	if n := len(c.StaleNetwork); n > 0 {
		items = append(items, []seg{wf("%d network %s not seen recently, so its traffic is left out.", n, plural(n, "log source was", "log sources were"))})
	}
	if n := c.CloudAccounts; n > 0 {
		items = append(items, []seg{wf("%d cloud platform %s checked.", n, plural(n, "account was", "accounts were"))})
	}
	if n := len(c.StaleCloud); n > 0 {
		items = append(items, []seg{wf("%d cloud platform %s not checked recently and left out.", n, plural(n, "account was", "accounts were"))})
	}
	if c.FilesUnparsed > 0 || c.FilesSkipped > 0 {
		items = append(items, []seg{wf("%d %s could not be read in full and %d %s skipped, so something may have been missed.",
			c.FilesUnparsed, plural(c.FilesUnparsed, "file", "files"), c.FilesSkipped, plural(c.FilesSkipped, "was", "were"))})
	}
	if v.foreign > 0 {
		items = append(items, []seg{wf("%d %s.", v.foreign, foreignNotice)})
	}
	if b.LogoRefusal != "" {
		items = append(items, []seg{w("The logo was not used: " + brand.Words(b.LogoRefusal) + ".")})
	}
	items = append(items,
		[]seg{w("This check reads settings files. It does not see what an assistant actually did, and it cannot prove that an assistant is safe.")},
		[]seg{w("Assistants on computers that were not checked are not counted.")})
	return list{items: items}
}
