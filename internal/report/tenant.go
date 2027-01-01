package report

import "github.com/Vasant18/muster/internal/model"

// A renderer is given one tenant's value. These checks are the second line:
// a record that carries another tenant's name is left out of every output
// and counted, so a caller that mixed two tenants shows up in the report
// instead of leaking.

func ownRecord(tenant string, r model.Record) bool { return r.Rec().Tenant == tenant }

// OwnOnly returns the snapshot without what belongs to another tenant, and
// counts what it left out: records, findings and scores that do not carry the
// snapshot's tenant; bundles and a registry export that name another one;
// stale hosts with neither a host record nor a bundle of this tenant; stale
// repositories with no bundle of this tenant; and score
// parts that cite a finding this tenant does not have. The slices of s are not changed.
func (s Snapshot) OwnOnly() (Snapshot, int) {
	out, dropped := s, 0
	out.Records, out.Findings, out.Scores, out.Inputs = nil, nil, nil, nil
	agents, hosts, findings := map[model.ID]bool{}, map[model.ID]bool{}, map[model.ID]bool{}
	for _, r := range s.Records {
		if !ownRecord(s.Tenant, r) {
			dropped++
			continue
		}
		out.Records = append(out.Records, r)
		switch r.RecordKind() {
		case model.KindAgent:
			agents[r.RecordID()] = true
		case model.KindHost:
			hosts[r.RecordID()] = true
		}
	}
	for _, f := range s.Findings {
		if f.Tenant != s.Tenant {
			dropped++
			continue
		}
		out.Findings = append(out.Findings, f)
		findings[f.ID] = true
	}
	repos := map[model.Text]bool{}
	for _, in := range s.Inputs {
		if in.Tenant != s.Tenant {
			dropped++
			continue
		}
		out.Inputs = append(out.Inputs, in)
		hosts[in.Host] = true
		repos[in.Repo] = true
		repos[in.SaaS] = true
		repos[in.LowCode] = true
		repos[in.Network] = true
		repos[in.Cloud] = true
	}
	out.Coverage.StaleHosts = nil
	for _, h := range s.Coverage.StaleHosts {
		if !hosts[h] {
			dropped++
			continue
		}
		out.Coverage.StaleHosts = append(out.Coverage.StaleHosts, h)
	}
	out.Coverage.StaleRepos = nil
	for _, name := range s.Coverage.StaleRepos {
		if !repos[name] {
			dropped++
			continue
		}
		out.Coverage.StaleRepos = append(out.Coverage.StaleRepos, name)
	}
	out.Coverage.StaleSaaS = nil
	for _, name := range s.Coverage.StaleSaaS {
		if !repos[name] {
			dropped++
			continue
		}
		out.Coverage.StaleSaaS = append(out.Coverage.StaleSaaS, name)
	}
	out.Coverage.StaleLowCode = nil
	for _, name := range s.Coverage.StaleLowCode {
		if !repos[name] {
			dropped++
			continue
		}
		out.Coverage.StaleLowCode = append(out.Coverage.StaleLowCode, name)
	}
	out.Coverage.StaleNetwork = nil
	for _, name := range s.Coverage.StaleNetwork {
		if !repos[name] {
			dropped++
			continue
		}
		out.Coverage.StaleNetwork = append(out.Coverage.StaleNetwork, name)
	}
	out.Coverage.StaleCloud = nil
	for _, name := range s.Coverage.StaleCloud {
		if !repos[name] {
			dropped++
			continue
		}
		out.Coverage.StaleCloud = append(out.Coverage.StaleCloud, name)
	}
	for _, sc := range s.Scores {
		if !agents[sc.Agent] {
			dropped++
			continue
		}
		parts := sc.Parts
		sc.Parts = nil
		for _, p := range parts {
			if p.Finding != "" && !findings[p.Finding] {
				dropped++
				continue
			}
			sc.Parts = append(sc.Parts, p)
		}
		out.Scores = append(out.Scores, sc)
	}
	if s.Registry != nil && s.Registry.Tenant != s.Tenant {
		out.Registry = nil
		dropped++
	}
	return out, dropped
}

// Foreign counts what OwnOnly would leave out.
func (s Snapshot) Foreign() int {
	_, n := s.OwnOnly()
	return n
}

// OwnOnly returns the diff without the records and findings of another
// tenant, and counts what it left out. A diff that names no tenant, or one
// other than tenant, is left out whole.
func (d Diff) OwnOnly(tenant string) (Diff, int) {
	if d.Tenant != tenant || tenant == "" {
		n := len(d.Added) + len(d.Removed) + len(d.Changed) + len(d.FindingsNew) + len(d.FindingsClosed) + len(d.Unread) + len(d.FindingsUnread)
		return Diff{Tenant: tenant}, max(n, 1)
	}
	out, dropped := d, 0
	keep := func(rs []model.Record) []model.Record {
		var o []model.Record
		for _, r := range rs {
			if ownRecord(tenant, r) {
				o = append(o, r)
			} else {
				dropped++
			}
		}
		return o
	}
	out.Added, out.Removed, out.Unread = keep(d.Added), keep(d.Removed), keep(d.Unread)
	out.Changed = nil
	for _, c := range d.Changed {
		if c.Tenant == tenant {
			out.Changed = append(out.Changed, c)
		} else {
			dropped++
		}
	}
	keepFindings := func(fs []model.Finding) []model.Finding {
		var o []model.Finding
		for _, f := range fs {
			if f.Tenant == tenant {
				o = append(o, f)
			} else {
				dropped++
			}
		}
		return o
	}
	out.FindingsNew, out.FindingsUnread = keepFindings(d.FindingsNew), keepFindings(d.FindingsUnread)
	out.FindingsClosed = nil
	for _, c := range d.FindingsClosed {
		if c.Finding.Tenant == tenant {
			out.FindingsClosed = append(out.FindingsClosed, c)
		} else {
			dropped++
		}
	}
	return out, dropped
}

// foreignNotice is the line a report prints when it left foreign records out.
const foreignNotice = "records of another tenant were left out; the caller gave the report more than one tenant's data"
