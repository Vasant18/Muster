package ingest

import (
	"fmt"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/saas"
)

// SaaSImport is one stored import and the digest of its stored file.
type SaaSImport struct {
	Name   string
	SHA256 string
	Imp    *saas.Import
}

// SaaS turns the newest stored import of one account into a bundle for the
// census. A partial import is joined with the last complete import of the same
// account, which may be nil.
func SaaS(opt Options, cur SaaSImport, complete *SaaSImport) (census.Bundle, error) {
	imp := cur.Imp
	if imp.Tenant != opt.Tenant {
		return census.Bundle{}, fmt.Errorf("%w: imported for another tenant", ErrRefused)
	}
	res := saas.Records(imp, opt.Catalog)
	scope := imp.Vendor + ":" + imp.Account
	out := census.Bundle{Name: cur.Name, SHA256: cur.SHA256, SaaS: scope, CollectedAt: imp.ExportedAt,
		Collectors: map[string]string{"saas-" + imp.Vendor: saas.Schema}, FilesRead: len(imp.Files)}
	if imp.Partial {
		msg := "partial import and no earlier complete import: nothing was carried over, so what the export lacks is unknown"
		if complete != nil && complete.Imp.Tenant == imp.Tenant && complete.Imp.Vendor == imp.Vendor && complete.Imp.Account == imp.Account && !complete.Imp.Partial {
			res, msg = saas.Carry(res, saas.Records(complete.Imp, opt.Catalog))
		}
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeSaaSPartial, Name: model.T(scope), Message: msg})
	}
	out.Records, out.Notes = res.Records, res.Notes
	for _, n := range imp.RulesNotEvaluated {
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeRuleNotEvaluated, Rule: n.Rule, Name: model.T(scope),
			Message: n.Rule + " was not evaluated: " + n.Reason})
	}
	for _, line := range res.Info {
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeSaaSInfo, Name: model.T(scope), Message: line})
	}
	return out, nil
}
