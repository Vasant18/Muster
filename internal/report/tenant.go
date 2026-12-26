package report

import "github.com/Vasant18/muster/internal/model"

// A renderer is given one tenant's value. These checks are the second line:
// a record that carries another tenant's name is left out of every output
// and counted, so a caller that mixed two tenants shows up in the report
// instead of leaking.

func ownRecord(tenant string, r model.Record) bool { return r.Rec().Tenant == tenant }

// OwnOnly returns the snapshot without the records, findings and scores that
// belong to another tenant, and counts what it left out. The slices of s are
// not changed.
func (s Snapshot) OwnOnly() (Snapshot, int) {
	out, dropped := s, 0
	out.Records = nil
	agents := map[model.ID]bool{}
	for _, r := range s.Records {
		if !ownRecord(s.Tenant, r) {
			dropped++
			continue
		}
		out.Records = append(out.Records, r)
		if r.RecordKind() == model.KindAgent {
			agents[r.RecordID()] = true
		}
	}
	out.Findings = nil
	for _, f := range s.Findings {
		if f.Tenant != s.Tenant {
			dropped++
			continue
		}
		out.Findings = append(out.Findings, f)
	}
	out.Scores = nil
	for _, sc := range s.Scores {
		if !agents[sc.Agent] {
			dropped++
			continue
		}
		out.Scores = append(out.Scores, sc)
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
		n := len(d.Added) + len(d.Removed) + len(d.Changed) + len(d.FindingsNew) + len(d.FindingsClosed)
		return Diff{From: d.From, To: d.To, CoverageFrom: d.CoverageFrom, CoverageTo: d.CoverageTo, Tenant: tenant}, max(n, 1)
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
	out.Added, out.Removed = keep(d.Added), keep(d.Removed)
	out.FindingsNew, out.FindingsClosed = nil, nil
	for _, f := range d.FindingsNew {
		if f.Tenant == tenant {
			out.FindingsNew = append(out.FindingsNew, f)
		} else {
			dropped++
		}
	}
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
