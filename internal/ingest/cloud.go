package ingest

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/cloud"
	"github.com/Vasant18/muster/internal/model"
)

// CloudImport is one stored import and the digest of its stored file.
type CloudImport struct {
	Name   string
	SHA256 string
	Imp    *cloud.Import
}

// newestFirst orders imports by export time, newest first; ties go by digest.
func newestFirst(imps []CloudImport) []CloudImport {
	sorted := slices.Clone(imps)
	slices.SortStableFunc(sorted, func(a, b CloudImport) int {
		return cmp.Or(-a.Imp.ExportedAt.Compare(b.Imp.ExportedAt), strings.Compare(a.SHA256, b.SHA256))
	})
	return sorted
}

// selection maps every place of newest-first imports to the imports it is
// read from, newest first, ending at the first complete one. Places that share
// a chain are grouped.
func selection(sorted []CloudImport) (places []string, groups map[string][]string, chainOf map[string][]int) {
	covers := make([]map[string]bool, len(sorted))
	for i, c := range sorted {
		covers[i] = map[string]bool{}
		for _, l := range cloud.Locations(c.Imp) {
			covers[i][l] = true
			places = append(places, l)
		}
	}
	slices.Sort(places)
	places = slices.Compact(places)
	groups, chainOf = map[string][]string{}, map[string][]int{}
	for _, l := range places {
		var chain []int
		for i, c := range sorted {
			if !covers[i][l] {
				continue
			}
			chain = append(chain, i)
			if !c.Imp.Partial {
				break
			}
		}
		key := fmt.Sprint(chain)
		groups[key] = append(groups[key], l)
		chainOf[key] = chain
	}
	return places, groups, chainOf
}

// Needed keeps the imports a census of the account can read from: for each
// place, the newest import and everything back to the first complete one. A
// long history is not held beyond that.
func Needed(imps []CloudImport) []CloudImport {
	sorted := newestFirst(imps)
	_, _, chainOf := selection(sorted)
	keep := map[int]bool{}
	for _, chain := range chainOf {
		for _, i := range chain {
			keep[i] = true
		}
	}
	var out []CloudImport
	for i, c := range sorted {
		if keep[i] || len(chainOf) == 0 && i == 0 {
			out = append(out, c)
		}
	}
	return out
}

// Cloud turns the stored imports of one account into one bundle. Each place is
// taken from the newest import that covers it; a partial import never proves
// absence, so what the next older import of the place had is carried over until
// a complete import is reached. links holds the grants of the imports of the
// tenant, for workloads that assume a role of another import.
func Cloud(opt Options, imps []CloudImport, links *cloud.Links) (census.Bundle, error) {
	if len(imps) == 0 {
		return census.Bundle{}, fmt.Errorf("%w: no import", ErrRefused)
	}
	first := imps[0].Imp
	for _, c := range imps {
		switch {
		case c.Imp.Tenant != opt.Tenant:
			return census.Bundle{}, fmt.Errorf("%w: imported for another tenant", ErrRefused)
		case c.Imp.Provider != first.Provider || c.Imp.Account != first.Account:
			return census.Bundle{}, fmt.Errorf("%w: imports of more than one account", ErrRefused)
		}
	}
	scope := string(first.Provider) + ":" + first.Account
	sorted := newestFirst(imps)
	places, groups, chainOf := selection(sorted)

	full := make([]*cloud.Result, len(sorted))
	records := func(i int) cloud.Result {
		if full[i] == nil {
			r := cloud.Records(sorted[i].Imp, opt.Catalog, links)
			full[i] = &r
		}
		return *full[i]
	}

	out := census.Bundle{Name: sorted[0].Name, Cloud: &census.CloudRef{Provider: string(first.Provider), Account: first.Account, Locations: places},
		Collectors: map[string]string{"cloud-" + string(first.Provider): cloud.Schema}}
	used := map[int]bool{}
	seen := map[model.ID]int{}
	add := func(r model.Record) {
		id := r.RecordID()
		if at, ok := seen[id]; ok {
			if s, ok := r.(*model.McpServer); ok {
				d := out.Records[at].(*model.McpServer)
				d.UsedBy = slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(d.UsedBy), s.UsedBy...))))
			}
			return
		}
		seen[id] = len(out.Records)
		out.Records = append(out.Records, r)
	}
	notices := map[string]census.Notice{}
	for _, key := range slices.Sorted(maps.Keys(groups)) {
		chain, in := chainOf[key], groups[key]
		keep := func(l string) bool { return slices.Contains(in, l) }
		res := cloud.Filter(records(chain[0]), keep)
		for _, i := range chain {
			used[i] = true
		}
		for _, older := range chain[1:] {
			var msg string
			res, msg = cloud.Carry(res, cloud.Filter(records(older), keep))
			notices[msg] = census.Notice{Reason: census.NoticeCloudPartial, Name: model.T(scope), Message: msg}
		}
		if last := sorted[chain[len(chain)-1]]; last.Imp.Partial {
			msg := fmt.Sprintf("partial import and no earlier complete import for %d places: nothing was carried over, so what the export lacks is unknown", len(in))
			notices[msg] = census.Notice{Reason: census.NoticeCloudPartial, Name: model.T(scope), Message: msg}
		}
		for _, r := range res.Records {
			add(r)
		}
		for _, i := range chain {
			for _, r := range records(i).Records {
				if s, ok := r.(*model.Source); ok {
					add(s)
				}
			}
		}
	}
	// A bundle with no places still carries its sources and notes.
	if len(groups) == 0 {
		used[0] = true
		for _, r := range records(0).Records {
			add(r)
		}
	}

	var digests []string
	var at time.Time
	seenRule, seenInfo := map[string]bool{}, map[string]bool{}
	for _, i := range slices.Sorted(maps.Keys(used)) {
		c := sorted[i]
		digests = append(digests, c.SHA256)
		if c.Imp.ExportedAt.After(at) {
			at = c.Imp.ExportedAt
		}
		out.FilesRead += len(c.Imp.Files)
		out.Notes = append(out.Notes, records(i).Notes...)
		for _, n := range c.Imp.RulesNotEvaluated {
			if seenRule[n.Rule+"\n"+n.Reason] {
				continue
			}
			seenRule[n.Rule+"\n"+n.Reason] = true
			out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeCloudRuleNotEvaluated, Rule: n.Rule, Name: model.T(scope),
				Message: n.Rule + " was not evaluated: " + n.Reason})
		}
		for _, line := range records(i).Info {
			if !seenInfo[line] {
				seenInfo[line] = true
				out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeCloudInfo, Name: model.T(scope), Message: line})
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(notices)) {
		out.Notices = append(out.Notices, notices[k])
	}
	for i, c := range sorted {
		if !used[i] && len(cloud.Locations(c.Imp)) == 0 {
			out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeCloudInfo, Name: model.T(scope),
				Message: "an import with no agents and no --location covers no place, so it removes nothing from older imports"})
			break
		}
	}
	slices.Sort(digests)
	sum := sha256.Sum256([]byte(strings.Join(digests, "\n")))
	out.SHA256 = hex.EncodeToString(sum[:])
	out.CollectedAt = at
	return out, nil
}
