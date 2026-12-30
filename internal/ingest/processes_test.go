package ingest_test

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/procs"
)

func withList(m *maker, list string) *maker {
	m.file(procs.Path, procs.Kind, "", list)
	m.b.Manifest.Files[len(m.b.Files)-1].User = model.Text{}
	return m
}

func claudeAgent(t *testing.T, cb census.Bundle) *model.Agent {
	t.Helper()
	for _, r := range cb.Records {
		if a, ok := r.(*model.Agent); ok && a.Tool == "claude-code" {
			return a
		}
	}
	t.Fatal("no Claude Code agent in the bundle")
	return nil
}

func noteReasons(cb census.Bundle) map[string]string {
	out := map[string]string{}
	for _, n := range cb.Notes {
		if strings.HasPrefix(n.Reason, "process-list") {
			out[n.Reason] = n.Message.Raw()
		}
	}
	return out
}

func TestNothingIsRunningWithoutAProcessList(t *testing.T) {
	cb := office().read(t, model.HostID(tenant, "host-a"))
	for _, r := range cb.Records {
		if a, ok := r.(*model.Agent); ok && a.SeenRunning {
			t.Fatalf("%s is marked running and no process list was given", a.Tool)
		}
	}
	if len(noteReasons(cb)) != 0 {
		t.Fatalf("notes about a list that is not there: %v", noteReasons(cb))
	}
}

func TestAProcessListMarksTheAgentsItShows(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	for name, list := range map[string]string{
		"the program with its path": "1 root /sbin/launchd\n2 alice /Users/alice/.local/bin/claude --resume\n",
		"the server of the agent":   "1 root /sbin/launchd\n2 alice npx -y @example/files@1.0.0\n",
	} {
		cb := withList(office(), list).read(t, host)
		a := claudeAgent(t, cb)
		if !a.SeenRunning {
			t.Errorf("%s: not marked", name)
		}
		// no collector claims the list, and it is not reported as a file that could not be read
		if base := office().read(t, host); cb.FilesUnparsed != base.FilesUnparsed || cb.FilesRead != base.FilesRead+1 {
			t.Errorf("%s: files read %d unparsed %d", name, cb.FilesRead, cb.FilesUnparsed)
		}
		for _, n := range cb.Notes {
			if n.Path.Raw() == procs.Path {
				t.Errorf("%s: a note on a clean list: %+v", name, n)
			}
		}
		var cited []model.Evidence
		for _, e := range a.Evidence {
			if e.Path.Raw() == procs.Path {
				cited = append(cited, e)
			}
		}
		if len(cited) != 1 || cited[0].Line != 2 || cited[0].Source == "" {
			t.Errorf("%s: evidence %+v", name, cited)
		}
		var sources int
		for _, r := range cb.Records {
			if s, ok := r.(*model.Source); ok && s.ID == cited[0].Source && s.Format == "process-list" {
				sources++
			}
		}
		if sources != 1 {
			t.Errorf("%s: the evidence names %d process list sources", name, sources)
		}
	}
}

func TestAListThatShowsNothingLeavesTheAgentUnknown(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	lists := []string{
		"",
		"1 root /sbin/launchd\n2 alice /usr/bin/vim notes.txt\n",
		"2 alice claude\n",                              // a name, no path
		"2 bob /Users/alice/.local/bin/claude\n",        // another account
		"2 alice npx -y @example/files@1.0.0 --extra\n", // not the server's command line
	}
	for _, list := range lists {
		cb := withList(office(), list).read(t, host)
		if claudeAgent(t, cb).SeenRunning {
			t.Errorf("%q marked the agent", list)
		}
	}
	snap := take(t, withList(office(), "2 alice claude\n").read(t, host))
	for _, a := range of[*model.Agent](snap) {
		if a.SeenRunning {
			t.Error("the census marks an agent that no record showed")
		}
	}
}

func TestAnAgentIsMarkedByThisListOnly(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	a := withList(office(), "2 alice /Users/alice/.local/bin/claude\n").read(t, host)
	b := office().read(t, host)
	if !claudeAgent(t, a).SeenRunning || claudeAgent(t, b).SeenRunning {
		t.Fatal("a list marks its own bundle's agents, and a bundle without a list marks none")
	}
}

func TestLimitsReportThemselvesWithACount(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	var b strings.Builder
	b.WriteString("1 alice /Users/alice/.local/bin/claude\n")
	b.WriteString("2 alice /bin/a\x00b\n")                                        // unreadable
	b.WriteString("3 alice /x " + strings.Repeat("y", procs.MaxLineBytes) + "\n") // long
	b.WriteString("1 alice /other\n")                                             // a pid twice
	for i := range procs.MaxEntries + 40 {
		b.WriteString(strconv.Itoa(i+10) + " u /p\n")
	}
	for range procs.MaxLines {
		b.WriteString("\n")
	}
	cb := withList(office(), b.String()).read(t, host)
	got := noteReasons(cb)
	for reason, count := range map[string]string{
		procs.ReasonUnreadable: "1 lines", procs.ReasonLong: "1 lines", procs.ReasonDuplicate: "2 records",
		procs.ReasonEntries: "41 records", procs.ReasonCut: "lines after the limit",
	} {
		if !strings.Contains(got[reason], count) {
			t.Errorf("%s: %q", reason, got[reason])
		}
	}
	if claudeAgent(t, cb).SeenRunning {
		t.Error("a pid named twice with different content marked an agent")
	}
}

func TestAListCutAtCollectionSaysSo(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	m := withList(office(), "1 root /sbin/launchd\n")
	orig := int64(9_000_000)
	m.b.Manifest.Files[len(m.b.Files)-1].OrigSize = &orig
	m.b.Manifest.Files[len(m.b.Files)-1].Truncated = true
	cb := m.read(t, host)
	if !strings.Contains(noteReasons(cb)[procs.ReasonCut], "9000000 bytes") {
		t.Fatalf("%v", noteReasons(cb))
	}
	if claudeAgent(t, cb).SeenRunning {
		t.Error("a cut list marked an agent that it does not show")
	}
}

func TestTwoListsAreNotUsed(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	m := withList(withList(office(), "2 alice /Users/alice/.local/bin/claude\n"), "3 alice /Users/alice/.local/bin/claude\n")
	cb := m.read(t, host)
	if claudeAgent(t, cb).SeenRunning || !strings.Contains(noteReasons(cb)[procs.ReasonRepeated], "2 process lists") {
		t.Fatalf("%v", noteReasons(cb))
	}
}

func TestAListDroppedAtImportIsNotUsed(t *testing.T) {
	host := model.HostID(tenant, "host-a")
	m := withList(office(), "")
	m.b.Manifest.Skipped = append(m.b.Manifest.Skipped, bundle.Skipped{Path: model.T(procs.Path), Reason: model.T("dropped at import: secret-not-located")})
	if claudeAgent(t, m.read(t, host)).SeenRunning {
		t.Fatal("a dropped list marked an agent")
	}
}

// The list's text is hostile and goes nowhere: a record, note or piece of
// evidence names a line number and a count, never a process.
func TestNothingOfTheListReachesTheRecords(t *testing.T) {
	const marker = "ZZ-LIST-MARKER"
	host := model.HostID(tenant, "host-a")
	list := "2 alice /Users/alice/.local/bin/claude --name " + marker + "\n" +
		"3 " + marker + " /bin/" + marker + "\n" +
		`{"pid":4,"user":"` + marker + `","exe":"/bin/x","` + marker + `":1}` + "\n" +
		"5 u /bin/" + marker + "\x00\n"
	m := withList(office(), list)
	m.b.Manifest.Files[len(m.b.Files)-1].Path = model.T("../../etc/" + marker)
	cb := m.read(t, host)
	if !claudeAgent(t, cb).SeenRunning {
		t.Fatal("the list was not read")
	}
	out, err := json.Marshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), marker) {
		t.Fatalf("list text reached the records: %s", out)
	}
	snap := take(t, cb)
	out, _ = json.Marshal(snap)
	if strings.Contains(string(out), marker) {
		t.Fatal("list text reached the snapshot")
	}
}

func TestAnotherHostsListMarksNothingHere(t *testing.T) {
	a := withList(office(), "2 alice /Users/alice/.local/bin/claude\n").read(t, model.HostID(tenant, "host-a"))
	other := office()
	other.b.SHA256 = strings.Repeat("d", 64)
	b := other.read(t, model.HostID(tenant, "host-b"))
	snap := take(t, a, b)
	running := 0
	for _, ag := range of[*model.Agent](snap) {
		if ag.SeenRunning {
			running++
			if ag.Host != model.HostID(tenant, "host-a") {
				t.Errorf("the agent of %s is marked by the list of host-a", ag.Host)
			}
		}
	}
	if running != 1 {
		t.Fatalf("%d agents running", running)
	}
}
