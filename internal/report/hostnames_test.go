package report_test

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
)

// Machines appear by ID in the reports. Their names are in census.json, which
// is written for other tools, and nowhere else.
func TestOnlyCensusJSONNamesAMachine(t *testing.T) {
	strs := reportworld.Plain
	out := outputs(t, strs)
	s, d := reportworld.SmallOffice(strs)
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	out["client-report.md"] = report.ClientMarkdown(s, &d, cat, report.Branding{})
	out["client-report.html"] = report.ClientHTML(s, &d, cat, report.Branding{})
	names := []string{strs.Hostname, "bob-xps", "carol-win", strs.StaleName}
	for file, b := range out {
		for _, name := range names {
			if has := strings.Contains(string(b), name); has != (file == "census.json") {
				t.Errorf("%s: holds %q is %v", file, name, has)
			}
		}
	}
}

// The client report names no record by its ID, so nothing in it can be matched
// to the technical reports of another tenant or run.
func TestClientReportShowsNoRecordID(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	id := regexp.MustCompile(`\b[a-z]{3}_[0-9a-f]{12}\b`)
	for name, b := range map[string][]byte{
		"client-report.md":   report.ClientMarkdown(s, &d, cat, report.Branding{}),
		"client-report.html": report.ClientHTML(s, &d, cat, report.Branding{}),
		"report.md":          report.Markdown(s, &d, nil),
	} {
		found := id.Find(b)
		if name == "report.md" {
			if found == nil {
				t.Fatal("the control report shows no ID, so the pattern matches nothing")
			}
			continue
		}
		if found != nil {
			t.Errorf("%s shows the ID %s", name, found)
		}
	}
}
