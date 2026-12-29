package ingest

import (
	"fmt"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/model"
)

// LowCodeImport is one stored import and the digest of its stored file.
type LowCodeImport struct {
	Name   string
	SHA256 string
	Imp    *lowcode.Import
}

// LowCode turns the newest stored import of one low-code account into a bundle
// for the census. A partial import is joined with the last complete import of
// the same account, which may be nil.
func LowCode(opt Options, cur LowCodeImport, complete *LowCodeImport) (census.Bundle, error) {
	imp := cur.Imp
	if imp.Tenant != opt.Tenant {
		return census.Bundle{}, fmt.Errorf("%w: imported for another tenant", ErrRefused)
	}
	res := lowcode.Records(imp, opt.Catalog)
	scope := lowcode.Scope(imp.Platform, imp.Account)
	out := census.Bundle{Name: cur.Name, SHA256: cur.SHA256, LowCode: scope, CollectedAt: imp.ExportedAt,
		Collectors: map[string]string{"lowcode-" + imp.Platform: lowcode.Schema}, FilesRead: len(imp.Files)}
	if imp.Partial {
		msg := "partial import and no earlier complete import: nothing was carried over, so what the export lacks is unknown"
		if complete != nil && complete.Imp.Tenant == imp.Tenant && complete.Imp.Platform == imp.Platform && complete.Imp.Account == imp.Account && !complete.Imp.Partial {
			res, msg = lowcode.Carry(res, lowcode.Records(complete.Imp, opt.Catalog))
		}
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeLowCodePartial, Name: model.T(scope), Message: msg})
	}
	out.Records, out.Notes = res.Records, res.Notes
	for _, n := range imp.RulesNotEvaluated {
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeLowCodeRuleNotEvaluated, Rule: n.Rule, Name: model.T(scope),
			Message: n.Rule + " was not evaluated: " + n.Reason})
	}
	for _, line := range res.Info {
		out.Notices = append(out.Notices, census.Notice{Reason: census.NoticeLowCodeInfo, Name: model.T(scope), Message: line})
	}
	return out, nil
}
