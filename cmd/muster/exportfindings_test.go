package main

import (
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/export"
	"github.com/Vasant18/muster/internal/model"
)

func (o *office) census(t *testing.T, name string) *census.Snapshot {
	t.Helper()
	f, err := os.Open(filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", o.slug, "snapshots", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := census.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// reportDirFirst is where the report of the first week's census goes.
func (o *office) reportDirFirst() string {
	return filepath.Join(o.ta.env["MUSTER_HOME"], "tenants", o.slug, "reports", "20270108T091244Z")
}

func jsonlIDs(t *testing.T, data []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var m struct{ ID, Status, Type, Tenant string }
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		if m.Type == "finding" {
			out[m.ID] = m.Status
		}
	}
	return out
}

func TestExportFindingsCommand(t *testing.T) {
	o := officeWorld(t, 2)
	ta := o.ta
	for kind, file := range map[string]string{"siem-jsonl": "siem-findings.jsonl", "siem-cef": "siem-findings.cef", "tickets-csv": "tickets.csv"} {
		ta.out.Reset()
		o.do(t, "export", kind, "--include", "accepted,closed")
		path := filepath.Join(o.reportDir(), file)
		if !strings.Contains(ta.out.String(), path) {
			t.Errorf("%s: stdout %q", kind, ta.out.String())
		}
		golden(t, file, read(t, path))
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", file, fi, err)
		}
	}
	for _, args := range [][]string{{"export", "siem-jsonl", "x"}, {"export", "siem-jsonl", "tickets-csv"}, {"export", "siem-jsonl", "--include", "open"},
		{"export", "siem-jsonl", "--include", "accepted,"}, {"export", "tickets-csv", "--limit", "-1"}, {"export", "tickets-csv", "--limit", "100001"}, {"export", "siem-cef", "--limit", "x"},
		{"export", "agentshield-plan", "--include", "closed"}, {"export", "--tenant", "zzz", "nope"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
	if c := ta.do("export", "--tenant", o.slug, "siem-cef"); c != exitOK {
		t.Errorf("flag before the kind: exit %d", c)
	}
}

func TestExportedFindingsKeepTheirIDAcrossCensuses(t *testing.T) {
	o := officeWorld(t, 2)
	names := o.snapshots(t)
	org := "Example " + o.slug
	first, second := o.census(t, names[0]), o.census(t, names[1])
	a := jsonlIDs(t, export.SIEMJSONL(reportSnapshot(first, org), nil, nil, export.Options{}).Data)
	b := jsonlIDs(t, export.SIEMJSONL(reportSnapshot(second, org), nil, nil, export.Options{}).Data)
	var both, wantBoth int
	for id := range a {
		if _, ok := b[id]; ok {
			both++
		}
	}
	for _, f := range first.Findings {
		for _, g := range second.Findings {
			if f.ID == g.ID && f.State == model.StateOpen && g.State == model.StateOpen {
				wantBoth++
			}
		}
	}
	if both == 0 || both != wantBoth {
		t.Fatalf("%d findings keep their ID, the censuses share %d", both, wantBoth)
	}

	// the command's closed rows are what the diff calls closed
	d, err := census.Compare(first, second)
	if err != nil {
		t.Fatal(err)
	}
	o.do(t, "export", "siem-jsonl", "--include", "closed")
	got := jsonlIDs(t, read(t, filepath.Join(o.reportDir(), "siem-findings.jsonl")))
	closed := 0
	for _, c := range d.FindingsClosed {
		if got[string(c.ID)] != "closed" {
			t.Errorf("%s was closed by the census but is %q in the export", c.ID, got[string(c.ID)])
		}
		closed++
	}
	for id, status := range got {
		if status == "closed" {
			closed--
			if _, open := b[id]; open {
				t.Errorf("%s is both open and closed", id)
			}
		}
	}
	if closed != 0 {
		t.Errorf("closed rows and closed findings differ by %d", closed)
	}
}

func TestExportOneCensusHasNothingClosed(t *testing.T) {
	o := officeWorld(t, 1)
	o.do(t, "export", "tickets-csv", "--include", "closed")
	if !strings.Contains(o.ta.err.String(), "no finding is written as closed") {
		t.Errorf("stderr: %q", o.ta.err.String())
	}
	recs, err := csv.NewReader(bytes.NewReader(read(t, filepath.Join(o.reportDirFirst(), "tickets.csv")))).ReadAll()
	if err != nil || len(recs) < 2 {
		t.Fatalf("%v %d", err, len(recs))
	}
	for _, r := range recs[1:] {
		if r[2] != "open" || r[1] != o.slug {
			t.Errorf("row %v", r)
		}
	}
	if !slices.Equal(recs[0], export.TicketColumns) {
		t.Errorf("header %v", recs[0])
	}
}

func TestExportLimitIsSaidOnStderr(t *testing.T) {
	o := officeWorld(t, 1)
	o.do(t, "export", "siem-cef", "--limit", "1")
	if !strings.Contains(o.ta.err.String(), "siem-findings.cef: ") || !strings.Contains(o.ta.err.String(), "were left out") {
		t.Errorf("stderr: %q", o.ta.err.String())
	}
}

func TestExportOptions(t *testing.T) {
	for in, want := range map[string]export.Options{"": {}, "accepted": {Accepted: true}, "closed": {Closed: true},
		"accepted,closed": {Accepted: true, Closed: true}, "closed,accepted": {Accepted: true, Closed: true}} {
		if got, ok := exportOptions(in, 7); !ok || got != (export.Options{Accepted: want.Accepted, Closed: want.Closed, Limit: 7}) {
			t.Errorf("%q: %+v %v", in, got, ok)
		}
	}
	for _, in := range []string{"open", "accepted,", ",closed", "Closed", "accepted closed"} {
		if _, ok := exportOptions(in, 0); ok {
			t.Errorf("%q was accepted", in)
		}
	}
}
