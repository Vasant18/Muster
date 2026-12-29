package report

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/safeout"
)

var csvHeader = []string{"id", "name", "kind", "tool", "owner", "owner_source", "host", "confidence",
	"capabilities", "trifecta", "findings", "score", "first_seen", "last_seen", "owasp_agentic", "owasp_mcp",
	"atlas", "registry"}

// AuditCSV is audit.csv: one row per agent, by score then ID. Every cell
// goes through safeout.CSV, so a spreadsheet runs no formula from evidence.
// Lists inside a cell are sorted and joined with ";".
func AuditCSV(s Snapshot, cat *catalog.Catalog) []byte {
	v := newView(s, cat)
	var o strings.Builder
	o.WriteString(safeout.CSVLine(model.Texts(csvHeader...)...))
	for _, a := range v.agents {
		var owner model.Text
		if ow, ok := v.owner(a); ok {
			owner = ow.Principal
		}
		var caps []string
		for _, c := range v.classes(a) {
			caps = append(caps, string(c))
		}
		var rules, agentic, mcp, atlas []string
		for _, f := range v.byAgent[a.ID] {
			if f.State != model.StateOpen {
				continue
			}
			rules = append(rules, f.Rule+":"+f.Severity.Name())
			l := v.cat.Labels(f.Rule)
			agentic = append(agentic, l.OWASPAgentic...)
			mcp = append(mcp, l.OWASPMCP...)
			atlas = append(atlas, l.MITREATLAS...)
		}
		host := model.T(string(a.Host))
		if repo, ok := v.repoOf[a.ID]; ok && a.Host == "" {
			host = repo.Prefixed("repo:")
		} else if acct, ok := v.saasOf[a.ID]; ok && a.Host == "" {
			host = acct.Prefixed("saas:")
		} else if acct, ok := v.lowcodeOf[a.ID]; ok && a.Host == "" {
			host = acct.Prefixed("lowcode:")
		} else if src, ok := v.netOf[a.ID]; ok && a.Host == "" {
			host = src.Prefixed("network:")
		} else if acct, ok := v.cloudOf[a.ID]; ok && a.Host == "" {
			host = acct.Prefixed("cloud:")
		}
		o.WriteString(safeout.CSVLine(
			model.T(string(a.ID)), a.Name, model.T(string(a.AgentKind)), model.T(a.Tool), owner,
			model.T(string(a.OwnerSource)), host, model.T(string(a.Confidence)),
			joined(caps), model.T(string(a.Verdict)), joined(rules), model.T(strconv.Itoa(v.score(a))),
			model.T(when(a.FirstSeen)), model.T(when(a.LastSeen)),
			joined(agentic), joined(mcp), joined(atlas), model.T(string(a.Registry))))
	}
	return []byte(o.String())
}

func joined(xs []string) model.Text {
	xs = slices.Clone(xs)
	slices.Sort(xs)
	return model.T(strings.Join(slices.Compact(xs), ";"))
}

func when(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
