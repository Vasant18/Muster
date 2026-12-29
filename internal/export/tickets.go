package export

import (
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/safeout"
)

// TicketColumns are the columns of tickets.csv. external_key is the finding
// ID: an import that matches on it opens a ticket once and finds it again
// in every later file, and a row with status closed says to close it.
var TicketColumns = []string{"external_key", "tenant", "status", "title", "description", "severity", "priority",
	"labels", "rule", "subject", "subject_id", "owner", "first_seen", "closed", "close_reason"}

// TicketsCSV is tickets.csv: one row per finding, same selection and order as
// SIEMJSONL, for a ticket system's CSV import. The description holds the
// explanation, the fix from the catalogue and the places in the files. Every
// cell goes through safeout.CSV, so a value is one line and none starts as a
// formula, even after spaces or quotes. A row that something was left out of
// has no place in the file; Result and the caller's notes say so.
func TicketsCSV(s report.Snapshot, d *report.Diff, cat *catalog.Catalog, o Options) Result {
	st := collect(s, d, cat, o)
	head := safeout.CSVLine(model.Texts(TicketColumns...)...)
	return st.write([]byte(head), func(it item) ([]byte, bool) {
		c := it.cells()
		sev := level(it.f.Severity)
		title := safeout.Join("", text("["+it.f.Rule+"] "+it.title+": "), c.subject)
		parts := []model.Text{}
		if !c.explanation.IsZero() {
			parts = append(parts, safeout.Join("", text("Finding: "), c.explanation))
		}
		parts = append(parts, text("Fix: "+it.fix))
		if len(c.evidence) > 0 {
			parts = append(parts, safeout.Join("", text("Evidence: "), c.evidenceList(it.evTotal)))
		}
		if a := it.f.Accepted; a != nil && it.status == statusAccepted {
			parts = append(parts, safeout.Join("", text("Accepted by "), c.acceptedBy, text(" until "+a.Expires+": "), c.acceptedWhy))
		}
		if it.status == statusClosed {
			parts = append(parts, text("Closed: "+it.reason+"."))
		}
		var closed string
		if it.status == statusClosed {
			closed = stamp(st.takenAt)
		}
		labels := append([]string{"muster", it.f.Rule, "severity-" + sev.Name(), "tenant-" + st.tenant}, it.labels...)
		row := safeout.CSVLine(
			text(string(it.f.ID)), text(st.tenant), text(it.status), title,
			safeout.Join(" ", parts...), text(sev.Name()), text(priorities[sev]),
			text(strings.Join(labels, ";")), text(it.f.Rule), c.subject, c.subjectID, c.owner,
			text(stamp(it.firstSeen())), text(closed), text(it.reason))
		return []byte(row), c.cut > 0
	}, nil)
}
