package report

import (
	"cmp"
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

const topRisks = 5

// document lays out the report shared by the Markdown and HTML writers.
func (v *view) document(d *Diff) []block {
	if d != nil {
		own, n := d.OwnOnly(v.s.Tenant)
		d, v.foreign = &own, v.foreign+n
	}
	s, c := v.s, v.s.Coverage
	agents := wf("%d", len(v.agents))
	if n := added(d); n > 0 {
		agents = wf("%d (%d new this week)", len(v.agents), n)
	}
	unknown := w("registry not compared")
	if v.s.Registry != nil {
		unknown = num(v.unknown())
	}
	doc := []block{
		title{s.Org},
		para{w(notice)},
		para{wf("Taken %s. %s%s. %d files read,\n%d skipped, %d could not be parsed (see \"Evidence quality\").",
			stamp(s.TakenAt), hosts(c), repos(c)+saasAccounts(c)+lowcodeAccounts(c)+networkSources(c)+cloudAccounts(c), c.FilesRead, c.FilesSkipped, c.FilesUnparsed)},
		table{head: []string{"", ""}, rows: [][][]seg{
			{{w("Agents")}, {agents}},
			{{w("Agents with all three trifecta legs")}, {num(v.trifecta())}},
			{{w("Unknown to the registry")}, {unknown}},
			{{w("Critical findings")}, {num(v.count(model.Critical))}},
		}},
		heading{2, []seg{w("Top risks")}},
	}
	doc = append(doc, v.topRisks()...)
	doc = append(doc, heading{2, []seg{w("Agents")}}, v.agentTable())
	doc = append(doc, v.findingBlocks()...)
	if d != nil {
		doc = append(doc, heading{2, []seg{w("Changes since the last census")}},
			para{wf("From %s to %s: %d agents added, %d removed, %d records changed, %d findings new, %d closed. Details are in diff.md.",
				stamp(d.From), stamp(d.To), added(d), countKind(d.Removed, model.KindAgent), len(d.Changed),
				len(d.FindingsNew), len(d.FindingsClosed))})
		if n := len(d.FindingsUnread); n > 0 {
			doc = append(doc, para{wf("%d earlier findings were not checked, because the place they were found in was not fully read. They are not closed.", n)})
		}
	}
	doc = append(doc, v.saasSection()...)
	doc = append(doc, v.lowcodeSection()...)
	doc = append(doc, v.networkSection()...)
	doc = append(doc, v.cloudSection()...)
	doc = append(doc, v.quality()...)
	limits := list{}
	for _, l := range Limits {
		limits.items = append(limits.items, []seg{w(l)})
	}
	return append(doc, heading{2, []seg{w("Limits")}}, limits)
}

func (v *view) topRisks() []block {
	var items [][]seg
	for _, f := range v.open() {
		if f.Severity < model.High || len(items) == topRisks {
			break
		}
		items = append(items, v.riskLine(f))
	}
	if len(items) == 0 {
		return []block{para{w("No open finding of high or critical severity.")}}
	}
	return []block{list{ordered: true, items: items}}
}

func (v *view) riskLine(f model.Finding) []seg {
	line := []seg{b(f.Severity.Name() + ", " + rule(f.Rule)), w(" ")}
	line = append(line, v.subject(f.Subject)...)
	if !f.Explanation.IsZero() {
		line = append(line, w(": "), q(f.Explanation))
	}
	if len(f.Evidence) > 0 {
		e := f.Evidence[0]
		line = append(line, w(". Evidence "), q(e.Path))
		if e.Line > 0 {
			line = append(line, wf(" line %d", e.Line))
		}
	}
	return append(line, w("."))
}

// subject names the record a finding is about.
func (v *view) subject(id model.ID) []seg {
	switch r := v.byID[id].(type) {
	case *model.Agent:
		out := []seg{w("agent "), qs(r.Tool)}
		if r.Host != "" {
			out = append(out, w(" on "), qid(r.Host))
		} else {
			out = append(out, w(" in "), q(r.Name))
			if repo, ok := v.repoOf[r.ID]; ok {
				out = append(out, w(" of repository "), q(repo))
			} else if acct, ok := v.saasOf[r.ID]; ok {
				out = append(out, w(" of SaaS account "), q(acct))
			} else if acct, ok := v.lowcodeOf[r.ID]; ok {
				out = append(out, w(" of low-code account "), q(acct))
			} else if src, ok := v.netOf[r.ID]; ok {
				out = append(out, w(" seen by network source "), q(src))
			} else if acct, ok := v.cloudOf[r.ID]; ok {
				out = append(out, w(" of cloud account "), q(acct))
			}
		}
		if o, ok := v.owner(r); ok && !o.Principal.IsZero() {
			out = append(out, w(" (owner "), q(o.Principal), w(")"))
		}
		return out
	case *model.Context:
		if _, ok := v.byID[r.Agent].(*model.Agent); ok && r.Project.IsZero() {
			return v.subject(r.Agent)
		}
		return []seg{w("project "), q(r.Project), w(" of "), qid(r.Agent)}
	case *model.McpServer:
		return []seg{w("server "), q(r.Name), w(" ("), qid(r.ID), w(")")}
	case *model.Skill:
		return []seg{w("skill "), q(r.Name), w(" ("), qid(r.ID), w(")")}
	case *model.Source:
		return []seg{w("file "), q(r.Path)}
	case nil:
		return []seg{qid(id)}
	default:
		return []seg{w(kind(r.RecordKind()) + " "), qid(id)}
	}
}

func (v *view) agentTable() block {
	t := table{head: []string{"Agent", "Tool", "Host", "Owner", "Trifecta", "Score", "Registry", "Open findings"}}
	// The column appears only when a record showed an agent running: no row
	// says "not running", since nothing shows that.
	running := slices.ContainsFunc(v.agents, func(a *model.Agent) bool { return a.SeenRunning })
	if running {
		t.head = append(t.head, "Seen running")
	}
	for _, a := range v.agents {
		owner := w("none")
		if o, ok := v.owner(a); ok && !o.Principal.IsZero() {
			owner = q(o.Principal)
		}
		host := []seg{w("none")}
		if a.Host != "" {
			host = []seg{qid(a.Host)}
		} else if repo, ok := v.repoOf[a.ID]; ok {
			host = []seg{w("repository "), q(repo)}
		} else if acct, ok := v.saasOf[a.ID]; ok {
			host = []seg{w("SaaS account "), q(acct)}
		} else if acct, ok := v.lowcodeOf[a.ID]; ok {
			host = []seg{w("low-code account "), q(acct)}
		} else if src, ok := v.netOf[a.ID]; ok {
			host = []seg{w("network source "), q(src), w(", not matched to a host")}
		} else if acct, ok := v.cloudOf[a.ID]; ok {
			host = []seg{w("cloud account "), q(acct)}
		}
		open := 0
		for _, f := range v.byAgent[a.ID] {
			if f.State == model.StateOpen {
				open++
			}
		}
		row := [][]seg{{qid(a.ID)}, {qs(a.Tool)}, host, {owner},
			{qs(string(a.Verdict))}, {num(v.score(a))}, {qs(string(a.Registry))}, {num(open)}}
		if running {
			seen := []seg(nil)
			if a.SeenRunning {
				seen = []seg{w("yes")}
			}
			row = append(row, seen)
		}
		t.rows = append(t.rows, row)
	}
	if len(t.rows) == 0 {
		t.rows = append(t.rows, [][]seg{{w("none")}, nil, nil, nil, nil, nil, nil, nil})
	}
	return t
}

// findingBlocks lists the open findings, then the accepted ones. Headings
// carry only the rule, the severity and the finding ID.
func (v *view) findingBlocks() []block {
	var open, accepted []model.Finding
	for _, f := range v.findings {
		switch f.State {
		case model.StateOpen:
			open = append(open, f)
		case model.StateAccepted:
			accepted = append(accepted, f)
		}
	}
	out := []block{heading{2, []seg{w("Findings")}}}
	if len(open) == 0 {
		out = append(out, para{w("No open findings.")})
	}
	for _, f := range open {
		out = append(out, v.findingBlock(f)...)
	}
	if len(accepted) > 0 {
		out = append(out, heading{2, []seg{w("Accepted risks")}})
		for _, f := range accepted {
			out = append(out, v.findingBlock(f)...)
			if a := f.Accepted; a != nil {
				out = append(out, para{w("Accepted by "), q(a.By), w(" until "), qs(a.Expires), w(": "), q(a.Reason)})
			}
		}
	}
	return out
}

func (v *view) findingBlock(f model.Finding) []block {
	out := []block{
		heading{3, []seg{w(rule(f.Rule) + ", " + f.Severity.Name() + ", " + ident(f.ID))}},
		para(append([]seg{w("Subject: ")}, v.subject(f.Subject)...)),
	}
	if l := v.cat.Labels(f.Rule).All(); len(l) > 0 {
		p := para{w("Standards: ")}
		for i, x := range l {
			if i > 0 {
				p = append(p, w(", "))
			}
			p = append(p, qs(x))
		}
		out = append(out, p)
	}
	if !f.Explanation.IsZero() {
		out = append(out, evidence{f.Explanation})
	}
	if len(f.Evidence) > 0 {
		var items [][]seg
		for _, e := range sortedEvidence(f.Evidence) {
			item := []seg{q(e.Path)}
			if e.Line > 0 {
				item = append(item, wf(" line %d", e.Line))
			}
			if !e.Pointer.IsZero() {
				item = append(item, w(" at "), q(e.Pointer))
			}
			items = append(items, append(item, w(", source "), qid(e.Source)))
		}
		out = append(out, para{w("Evidence:")}, list{items: items})
	}
	return out
}

func (v *view) quality() []block {
	c := v.s.Coverage
	out := []block{heading{2, []seg{w("Evidence quality")}},
		para{wf("%d files read, %d skipped, %d could not be parsed.", c.FilesRead, c.FilesSkipped, c.FilesUnparsed)}}
	if v.foreign > 0 {
		out = append(out, para{wf("%d %s.", v.foreign, foreignNotice)})
	}
	var items [][]seg
	for _, s := range v.unparsed() {
		items = append(items, []seg{q(s.Path), w(" ("), qs(string(s.Parse)), w("), source "), qid(s.ID)})
	}
	if len(items) > 0 {
		out = append(out, list{items: items})
	}
	out = append(out, heading{2, []seg{w("Not seen recently")}})
	stale := slices.Clone(c.StaleHosts)
	slices.Sort(stale)
	if len(stale) == 0 && len(c.StaleRepos) == 0 && len(c.StaleSaaS) == 0 && len(c.StaleLowCode) == 0 && len(c.StaleNetwork) == 0 && len(c.StaleCloud) == 0 {
		return append(out, para{w("Every host was collected recently.")})
	}
	items = nil
	for _, h := range stale {
		items = append(items, []seg{w("host "), qid(h), w(": its records are left out of the analysis")})
	}
	for _, r := range c.StaleRepos {
		items = append(items, []seg{w("repository "), q(r), w(": its records are left out of the analysis")})
	}
	for _, r := range c.StaleSaaS {
		items = append(items, []seg{w("SaaS account "), q(r), w(": its records are left out of the analysis")})
	}
	for _, r := range c.StaleLowCode {
		items = append(items, []seg{w("low-code account "), q(r), w(": its records are left out of the analysis")})
	}
	for _, r := range c.StaleNetwork {
		items = append(items, []seg{w("network source "), q(r), w(": its traffic is left out of the analysis")})
	}
	for _, r := range c.StaleCloud {
		items = append(items, []seg{w("cloud account "), q(r), w(": its records are left out of the analysis")})
	}
	return append(out, list{items: items})
}

// saasSection says what each SaaS import could not decide, so that no finding
// is not read as safe.
func (v *view) saasSection() []block {
	var items [][]seg
	for _, n := range v.s.Notices {
		if !strings.HasPrefix(n.Reason, "saas-") {
			continue
		}
		items = append(items, []seg{q(n.Scope), w(": "), qs(n.Message)})
	}
	if len(items) == 0 {
		return nil
	}
	return []block{heading{2, []seg{w("SaaS imports")}}, list{items: items}}
}

// lowcodeSection says what each low-code import could not decide, so that no
// finding is not read as safe.
func (v *view) lowcodeSection() []block {
	var items [][]seg
	for _, n := range v.s.Notices {
		if !strings.HasPrefix(n.Reason, "lowcode-") {
			continue
		}
		items = append(items, []seg{q(n.Scope), w(": "), qs(n.Message)})
	}
	if len(items) == 0 {
		return nil
	}
	return []block{heading{2, []seg{w("Low-code imports")}}, list{items: items}}
}

// networkSection says what each network source covered and could not decide,
// so that a host with no traffic is read as "not seen", never as "does not use".
func (v *view) networkSection() []block {
	var items [][]seg
	for _, n := range v.s.Notices {
		if !strings.HasPrefix(n.Reason, "network-") {
			continue
		}
		items = append(items, []seg{qs(n.Message)})
	}
	if len(items) == 0 {
		return nil
	}
	return []block{heading{2, []seg{w("Network evidence")}},
		para{w("A log shows only what its sensor saw. A client or host that is not listed was not seen in the covered windows; that does not mean it does not use AI services.")},
		list{items: items}}
}

// cloudSection says what each cloud import could not decide, so that no finding
// is not read as safe.
func (v *view) cloudSection() []block {
	var items [][]seg
	for _, n := range v.s.Notices {
		if !strings.HasPrefix(n.Reason, "cloud-") {
			continue
		}
		items = append(items, []seg{q(n.Scope), w(": "), qs(n.Message)})
	}
	if len(items) == 0 {
		return nil
	}
	return []block{heading{2, []seg{w("Cloud imports")}}, list{items: items}}
}

func sortedEvidence(es []model.Evidence) []model.Evidence {
	out := slices.Clone(es)
	slices.SortStableFunc(out, func(a, b model.Evidence) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Line, b.Line))
	})
	return out
}

func countKind(rs []model.Record, k model.Kind) int {
	n := 0
	for _, r := range rs {
		if r.RecordKind() == k {
			n++
		}
	}
	return n
}

var rulePattern = regexp.MustCompile(`^MS-[0-9]{3}$`)

// rule, ident and kind check values that the report writes as its own
// words; a census file edited by hand could carry anything in them.
func rule(r string) string {
	if rulePattern.MatchString(r) {
		return r
	}
	return "invalid rule"
}

func ident(id model.ID) string {
	if id.Valid() {
		return string(id)
	}
	return "invalid ID"
}

func kind(k model.Kind) string {
	if k.Valid() {
		return string(k)
	}
	return "record"
}
