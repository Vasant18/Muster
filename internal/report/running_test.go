package report_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/report"
	"github.com/Vasant18/muster/internal/testkit/reportworld"
)

func agentTable(md string) []string {
	var rows []string
	in := false
	for _, line := range strings.Split(md, "\n") {
		switch {
		case strings.HasPrefix(line, "| Agent |"):
			in = true
		case in && strings.HasPrefix(line, "|"):
		default:
			in = false
		}
		if in {
			rows = append(rows, line)
		}
	}
	return rows
}

func TestReportsShowRunningOnlyWhereMarked(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	plain := string(report.Markdown(s, &d, nil))
	if strings.Contains(plain, "Seen running") || strings.Contains(plain, "seen running") {
		t.Fatal("a report with no agent marked mentions running")
	}

	var marked *model.Agent
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && marked == nil {
			marked = a
			a.SeenRunning = true
		}
	}
	rows := agentTable(string(report.Markdown(s, &d, nil)))
	if len(rows) < 4 || !strings.Contains(rows[0], "Seen running") {
		t.Fatalf("no column: %v", rows)
	}
	col := -1
	for i, c := range strings.Split(rows[0], "|") {
		if strings.TrimSpace(c) == "Seen running" {
			col = i
		}
	}
	yes := 0
	for _, row := range rows[2:] {
		cells := strings.Split(row, "|")
		if v := strings.TrimSpace(cells[col]); v == "yes" {
			yes++
			if !strings.Contains(row, string(marked.ID)) {
				t.Errorf("a row of another agent says running: %s", row)
			}
		} else if v != "" {
			t.Errorf("a cell says %q: %s", v, row)
		}
	}
	if yes != 1 {
		t.Fatalf("%d rows say running", yes)
	}
	if html := string(report.HTML(s, &d, nil)); !strings.Contains(html, "Seen running") {
		t.Error("the HTML report does not show it")
	}
}

func TestCensusJSONMarksRunningOnTheAgentOnly(t *testing.T) {
	s, d := reportworld.SmallOffice(reportworld.Plain)
	_ = d
	n := 0
	for _, r := range s.Records {
		if a, ok := r.(*model.Agent); ok && n == 0 {
			a.SeenRunning, n = true, 1
		}
	}
	js, err := report.CensusJSON(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	running := 0
	for _, r := range doc.Records {
		if v, ok := r["seen_running"]; ok {
			running++
			if r["kind"] != "agent" || v != true {
				t.Errorf("%v", r)
			}
		}
	}
	if running != 1 {
		t.Fatalf("%d records carry seen_running", running)
	}
}
