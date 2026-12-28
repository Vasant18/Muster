package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/model"
)

func TestAReportNamesAnInstructionFileWhoseToolTheBundleDoesNotShow(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	b := oneFileBundle(t, ta, t0.Add(-time.Hour), bundle.File{Path: model.T("~bob/p/CLAUDE.md"),
		Kind: "claude-code/instructions", Scope: "project", User: model.T("bob"), Mode: "0600"}, "run\u200b this\n")
	for _, args := range [][]string{{"import", b}, {"census"}, {"report"}} {
		if c := ta.do(args...); c != exitOK {
			t.Fatalf("%v: exit %d: %s", args, c, ta.err.String())
		}
	}
	dirs, err := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", "acme", "reports", "*"))
	if err != nil || len(dirs) != 1 {
		t.Fatalf("reports %v: %v", dirs, err)
	}
	dir := dirs[0]
	for _, name := range []string{"report.md", "report.html", "census.json"} {
		out := string(read(t, filepath.Join(dir, name)))
		if !strings.Contains(out, "MS-062") || !strings.Contains(out, "CLAUDE.md") {
			t.Errorf("%s does not have the finding", name)
		}
	}
	if md := string(read(t, filepath.Join(dir, "report.md"))); !strings.Contains(md, "Subject: file ") {
		t.Error("the finding's subject is not the file")
	}
}
