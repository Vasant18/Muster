package report

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/model"
)

// DiffMarkdown is diff.md, the weekly mail: new and removed agents, changed
// servers, mode and permission changes, new and closed findings, changed
// skills and instruction files, other changes, then coverage. tenant is the
// slug the diff must belong to and org the tenant's display name.
func DiffMarkdown(tenant string, org model.Text, d Diff) []byte {
	d, foreign := d.OwnOnly(tenant)
	doc := []block{
		heading{1, []seg{w("Changes since the last census")}},
		para{w(notice)},
		para{w("Tenant "), q(org), wf(". From %s to %s.", stamp(d.From), stamp(d.To))},
	}
	var newAgents, goneAgents, otherAdded, otherGone []model.Record
	for _, r := range sortedRecords(d.Added) {
		if r.RecordKind() == model.KindAgent {
			newAgents = append(newAgents, r)
		} else {
			otherAdded = append(otherAdded, r)
		}
	}
	for _, r := range sortedRecords(d.Removed) {
		if r.RecordKind() == model.KindAgent {
			goneAgents = append(goneAgents, r)
		} else {
			otherGone = append(otherGone, r)
		}
	}
	doc = append(doc, section("New agents", records(newAgents, d.places()))...)
	doc = append(doc, section("Removed agents", records(goneAgents, d.places()))...)

	groups := map[string][]Change{}
	for _, c := range d.Changed {
		groups[changeGroup(c.Kind)] = append(groups[changeGroup(c.Kind)], c)
	}
	doc = append(doc, section("Changed servers", changes(groups["servers"]))...)
	doc = append(doc, section("Mode and permission changes", changes(groups["modes"]))...)
	doc = append(doc, section("New findings", findings(d.FindingsNew, nil))...)
	closed := make([]model.Finding, len(d.FindingsClosed))
	reasons := make([]string, len(d.FindingsClosed))
	for i, c := range d.FindingsClosed {
		closed[i], reasons[i] = c.Finding, c.Reason
	}
	doc = append(doc, section("Closed findings", findings(closed, reasons))...)
	if len(d.FindingsUnread) > 0 {
		doc = append(doc, heading{2, []seg{w("Findings not checked")}},
			para{w("Open in the last census, and not closed: the place each was found in was not fully read this time.")},
			list{items: findings(d.FindingsUnread, nil)})
	}
	if len(d.Unread) > 0 {
		doc = append(doc, heading{2, []seg{w("Records not checked")}},
			para{w("In the last census, and not removed: the place each was read from was not fully read this time.")},
			list{items: records(sortedRecords(d.Unread), d.places())})
	}
	doc = append(doc, section("Skills and instruction files changed", changes(groups["skills"]))...)
	other := changes(groups["other"])
	for _, r := range otherAdded {
		other = append(other, append([]seg{w("added: ")}, describe(r, d.places())...))
	}
	for _, r := range otherGone {
		other = append(other, append([]seg{w("removed: ")}, describe(r, d.places())...))
	}
	doc = append(doc, section("Other changes", other)...)
	if foreign > 0 {
		doc = append(doc, para{wf("%d %s.", foreign, foreignNotice)})
	}
	f, t := d.CoverageFrom, d.CoverageTo
	seen := []seg{wf("hosts collected: %d of %d, was %d of %d", t.HostsCollected, t.HostsExpected, f.HostsCollected, f.HostsExpected)}
	if t.HostsExpected == 0 || f.HostsExpected == 0 {
		seen = []seg{wf("now %s; before, %s", hosts(t), hosts(f))}
	}
	covered := [][]seg{
		seen,
		{wf("files read: %d, was %d", t.FilesRead, f.FilesRead)},
		{wf("files that could not be parsed: %d, was %d", t.FilesUnparsed, f.FilesUnparsed)},
		{wf("hosts not seen recently: %d, was %d", len(t.StaleHosts), len(f.StaleHosts))},
	}
	if t.ReposScanned+f.ReposScanned+len(t.StaleRepos)+len(f.StaleRepos) > 0 {
		covered = append(covered,
			[]seg{wf("repositories scanned: %d, was %d", t.ReposScanned, f.ReposScanned)},
			[]seg{wf("repositories not seen recently: %d, was %d", len(t.StaleRepos), len(f.StaleRepos))})
	}
	if t.SaaSAccounts+f.SaaSAccounts+len(t.StaleSaaS)+len(f.StaleSaaS) > 0 {
		covered = append(covered,
			[]seg{wf("SaaS accounts read: %d, was %d", t.SaaSAccounts, f.SaaSAccounts)},
			[]seg{wf("SaaS accounts not seen recently: %d, was %d", len(t.StaleSaaS), len(f.StaleSaaS))})
	}
	if t.LowCodeAccounts+f.LowCodeAccounts+len(t.StaleLowCode)+len(f.StaleLowCode) > 0 {
		covered = append(covered,
			[]seg{wf("low-code accounts read: %d, was %d", t.LowCodeAccounts, f.LowCodeAccounts)},
			[]seg{wf("low-code accounts not seen recently: %d, was %d", len(t.StaleLowCode), len(f.StaleLowCode))})
	}
	if t.NetworkSources+f.NetworkSources+len(t.StaleNetwork)+len(f.StaleNetwork) > 0 {
		covered = append(covered,
			[]seg{wf("network sources read: %d, was %d", t.NetworkSources, f.NetworkSources)},
			[]seg{wf("network sources not seen recently: %d, was %d", len(t.StaleNetwork), len(f.StaleNetwork))})
	}
	if t.CloudAccounts+f.CloudAccounts+len(t.StaleCloud)+len(f.StaleCloud) > 0 {
		covered = append(covered,
			[]seg{wf("cloud accounts read: %d, was %d", t.CloudAccounts, f.CloudAccounts)},
			[]seg{wf("cloud accounts not seen recently: %d, was %d", len(t.StaleCloud), len(f.StaleCloud))})
	}
	doc = append(doc, heading{2, []seg{w("Coverage")}}, list{items: covered})
	return writeMD(doc)
}

// hosts says how much of the fleet was seen; 0 expected means it is not set.
func hosts(c Coverage) string {
	noun := "hosts"
	if c.HostsCollected == 1 {
		noun = "host"
	}
	if c.HostsExpected == 0 {
		return fmt.Sprintf("%d %s collected; the expected number is not set", c.HostsCollected, noun)
	}
	return fmt.Sprintf("%d %s collected of %d expected", c.HostsCollected, noun, c.HostsExpected)
}

// repos is the sentence about repositories, empty when none were scanned.
func repos(c Coverage) string {
	switch c.ReposScanned {
	case 0:
		return ""
	case 1:
		return ". 1 repository scanned"
	}
	return fmt.Sprintf(". %d repositories scanned", c.ReposScanned)
}

// saasAccounts is the sentence about SaaS accounts, empty when none were read.
func saasAccounts(c Coverage) string {
	switch c.SaaSAccounts {
	case 0:
		return ""
	case 1:
		return ". 1 SaaS account read"
	}
	return fmt.Sprintf(". %d SaaS accounts read", c.SaaSAccounts)
}

// lowcodeAccounts is the sentence about low-code accounts, empty when none were read.
func lowcodeAccounts(c Coverage) string {
	switch c.LowCodeAccounts {
	case 0:
		return ""
	case 1:
		return ". 1 low-code account read"
	}
	return fmt.Sprintf(". %d low-code accounts read", c.LowCodeAccounts)
}

// networkSources is the sentence about network sources, empty when none were read.
func networkSources(c Coverage) string {
	switch c.NetworkSources {
	case 0:
		return ""
	case 1:
		return ". 1 network source read"
	}
	return fmt.Sprintf(". %d network sources read", c.NetworkSources)
}

// cloudAccounts is the sentence about cloud accounts, empty when none were read.
func cloudAccounts(c Coverage) string {
	switch c.CloudAccounts {
	case 0:
		return ""
	case 1:
		return ". 1 cloud account read"
	}
	return fmt.Sprintf(". %d cloud accounts read", c.CloudAccounts)
}

// places say where an agent that has no host was read.
type places struct{ repo, saas, lowcode, cloud map[model.ID]model.Text }

func (d Diff) places() places { return places{d.Repos, d.SaaS, d.LowCode, d.Cloud} }

func section(name string, items [][]seg) []block {
	if len(items) == 0 {
		return []block{heading{2, []seg{w(name)}}, para{w("None.")}}
	}
	return []block{heading{2, []seg{w(name)}}, list{items: items}}
}

func changeGroup(k model.Kind) string {
	switch k {
	case model.KindMcpServer:
		return "servers"
	case model.KindAgent, model.KindContext, model.KindPermission, model.KindCapability, model.KindHook:
		return "modes"
	case model.KindSkill, model.KindSource:
		return "skills"
	}
	return "other"
}

func records(rs []model.Record, repoOf places) [][]seg {
	var out [][]seg
	for _, r := range rs {
		out = append(out, describe(r, repoOf))
	}
	return out
}

// describe names a record from its own fields, without the snapshot: a
// removed record is not in the newer one.
func describe(r model.Record, where places) []seg {
	id := qid(r.RecordID())
	switch x := r.(type) {
	case *model.Agent:
		out := []seg{id, w(" "), qs(x.Tool)}
		if x.Host != "" {
			out = append(out, w(" on "), qid(x.Host))
		} else if repo, ok := where.repo[x.ID]; ok {
			out = append(out, w(" of repository "), q(repo))
		} else if acct, ok := where.saas[x.ID]; ok {
			out = append(out, w(" of SaaS account "), q(acct))
		} else if acct, ok := where.lowcode[x.ID]; ok {
			out = append(out, w(" of low-code account "), q(acct))
		} else if acct, ok := where.cloud[x.ID]; ok {
			out = append(out, w(" of cloud account "), q(acct))
		}
		return append(out, w(", named "), q(x.Name))
	case *model.McpServer:
		return []seg{id, w(" server "), q(x.Name)}
	case *model.Skill:
		return []seg{id, w(" skill "), q(x.Name)}
	case *model.Host:
		return []seg{id, w(" host")}
	}
	return []seg{id, w(" " + kind(r.RecordKind()))}
}

func changes(cs []Change) [][]seg {
	cs = slices.Clone(cs)
	slices.SortFunc(cs, func(a, b Change) int { return cmp.Compare(a.ID, b.ID) })
	var out [][]seg
	for _, c := range cs {
		for _, f := range c.Fields {
			out = append(out, []seg{qid(c.ID), w(" "), q(f.Path), w(": "), q(f.Old), w(" to "), q(f.New)})
		}
	}
	return out
}

func findings(fs []model.Finding, reasons []string) [][]seg {
	idx := make([]int, len(fs))
	for i := range idx {
		idx[i] = i
	}
	slices.SortFunc(idx, func(a, b int) int { return compareFindings(fs[a], fs[b]) })
	var out [][]seg
	for _, i := range idx {
		f := fs[i]
		line := []seg{b(f.Severity.Name() + ", " + rule(f.Rule)), w(" "), qid(f.ID), w(" on "), qid(f.Subject)}
		if reasons != nil {
			line = append(line, w(", "), qs(reasons[i]))
		}
		if !f.Explanation.IsZero() {
			line = append(line, w(": "), q(f.Explanation))
		}
		out = append(out, line)
	}
	return out
}
