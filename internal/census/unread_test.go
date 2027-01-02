package census

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// gapWorld is one host before and after: a finding at path, then a census
// without it whose input holds the given notes.
type gapWorld struct {
	path, pointer, rule string
	notes               []model.Note
	read                []string // other files the new input read
	instructions        []string
	change              func(old, new *Snapshot)
}

func (w gapWorld) diff(t *testing.T) Diff {
	t.Helper()
	host := model.HostID(tn, "a")
	source := func(path, salt string) *model.Source {
		id := model.SourceID(tn, sha(salt+path))
		return &model.Source{Common: model.Common{ID: id, Kind: model.KindSource, Tenant: tn,
			Evidence: []model.Evidence{{Source: id, Path: model.T(path)}}}, Path: model.T(path), SHA256: sha(salt + path), Parse: model.ParseOK}
	}
	old := &Snapshot{Tenant: tn, Inputs: []Input{{Host: host}}}
	gone := source(w.path, "old")
	old.Records = []model.Record{gone}
	old.Inputs[0].Records = []model.ID{gone.ID}
	rule := w.rule
	if rule == "" {
		rule = "MS-062"
	}
	old.Findings = []model.Finding{{Common: model.Common{ID: model.NewID(tn, model.KindFinding, "one"), Kind: model.KindFinding, Tenant: tn,
		Evidence: []model.Evidence{{Source: gone.ID, Path: model.T(w.path), Pointer: model.T(w.pointer)}}},
		Rule: rule, Subject: gone.ID, State: model.StateOpen}}
	now := &Snapshot{Tenant: tn, Inputs: []Input{{Host: host, Notes: w.notes}}}
	for _, p := range w.read {
		s := source(p, "new")
		now.Records = append(now.Records, s)
		now.Inputs[0].Records = append(now.Inputs[0].Records, s.ID)
	}
	for _, p := range w.instructions {
		now.Inputs[0].Instructions = append(now.Inputs[0].Instructions, analysis.InstructionFile{Collector: "instructions", Path: model.T(p)})
	}
	if w.change != nil {
		w.change(old, now)
	}
	return mustCompare(old, now)
}

func remark(s string) model.Note {
	return model.Note{Rule: "MS-902", Reason: "collection-note", Path: model.T("notes.txt"), Line: 2, Message: model.T(s)}
}

func atPath(rule, reason, path, pointer, message string) model.Note {
	return model.Note{Rule: rule, Reason: reason, Path: model.T(path), Pointer: model.T(pointer), Message: model.T(message)}
}

func TestAFindingWhosePlaceWasNotReadIsNotClosed(t *testing.T) {
	const (
		rules   = "too-many rule or instruction files of cursor under /srv/app: only the first 200 were read; left out: 1"
		capped  = "too-many projects in ~sam/.claude.json: only the first 200 were read; left out: 9"
		ruleAt  = "/srv/app/.cursor/rules/z.md"
		serveAt = "/srv/app/.mcp.json"
	)
	cases := []struct {
		name string
		w    gapWorld
		held bool
	}{
		{"nothing was left out", gapWorld{path: ruleAt}, false},
		{"a rule file past the limit", gapWorld{path: ruleAt, notes: []model.Note{remark(rules)}}, true},
		{"a nested rule file past the limit", gapWorld{path: "/srv/app/api/.cursor/rules/z.md", notes: []model.Note{remark(rules)}}, true},
		{"a root rule file past the limit", gapWorld{path: "/srv/app/.cursorrules", notes: []model.Note{remark(rules)}}, true},
		{"the rule file was read", gapWorld{path: ruleAt, notes: []model.Note{remark(rules)}, instructions: []string{ruleAt}}, false},
		{"another case of the name was read", gapWorld{path: ruleAt, notes: []model.Note{remark(rules)}, instructions: []string{"/srv/app/.cursor/rules/Z.md"}}, true},
		{"a record names the rule file but its host did not read it", gapWorld{path: ruleAt, notes: []model.Note{remark(rules)}, read: []string{ruleAt}}, true},
		{"rule files of another place", gapWorld{path: "/srv/app2/.cursor/rules/z.md", notes: []model.Note{remark(rules)}}, false},
		{"rule files of another tool", gapWorld{path: "/srv/app/.clinerules", notes: []model.Note{remark(rules)}}, false},
		{"another file of the place", gapWorld{path: serveAt, notes: []model.Note{remark(rules)}}, false},
		{"rule files of a tool this build does not know", gapWorld{path: serveAt,
			notes: []model.Note{remark("too-many rule or instruction files of newtool under /srv/app: only the first 200 were read; left out: 1")}}, true},
		{"rule files of a user", gapWorld{path: "~sam/.cline/rules/z.md",
			notes: []model.Note{remark("too-many rule or instruction files of cline under ~sam: only the first 200 were read; left out: 1")}}, true},
		{"rule files of a user with a longer name", gapWorld{path: "~samuel/.cline/rules/z.md",
			notes: []model.Note{remark("too-many rule or instruction files of cline under ~sam: only the first 200 were read; left out: 1")}}, false},
		{"rule files of the system", gapWorld{path: "/etc/devin/rules/z.md",
			notes: []model.Note{remark("too-many rule or instruction files of windsurf under /: only the first 200 were read; left out: at least 1")}}, true},
		{"rule files of the system, and one of a project", gapWorld{path: "/srv/app/.windsurf/rules/z.md",
			notes: []model.Note{remark("too-many rule or instruction files of windsurf under /: only the first 200 were read; left out: 1")}}, false},
		{"rule files of a Windows project", gapWorld{path: `C:\src\App\.cursor\rules\z.md`,
			notes: []model.Note{remark("too-many rule or instruction files of cursor under C:/src/app: only the first 200 were read; left out: 1")}}, true},
		{"a place whose name holds a secret", gapWorld{path: serveAt,
			notes: []model.Note{remark("too-many rule or instruction files of cursor under /srv/MUSTER-REDACTED-20-ab: only the first 200 were read; left out: 1")}}, true},

		{"a project past the limit", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}}, true},
		{"a project past the limit of the flag", gapWorld{path: serveAt,
			notes: []model.Note{remark("too-many projects in --projects: only the first 200 were read; left out: 9")}}, true},
		{"projects past the limit, and a file that was read", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, read: []string{serveAt}}, false},
		{"projects past the limit, and a file of a home", gapWorld{path: "~sam/.claude/settings.json", notes: []model.Note{remark(capped)}}, false},
		{"projects past the limit, and a system file", gapWorld{path: "/etc/claude-code/managed-settings.json", notes: []model.Note{remark(capped)}}, false},
		{"listed projects past the limit, and the whole file", gapWorld{path: "~sam/.claude.json", read: []string{"~sam/.claude.json"},
			notes: []model.Note{atPath("MS-902", "projects-left-out", "~sam/.claude.json", "/projects", "9 listed projects were not read")}}, true},
		{"listed projects past the limit, and a grant of one", gapWorld{path: "~sam/.claude.json", pointer: "/projects/~1srv~1app/mcpServers/x", read: []string{"~sam/.claude.json"},
			notes: []model.Note{atPath("MS-902", "projects-left-out", "~sam/.claude.json", "/projects", "9 listed projects were not read")}}, false},
		{"listed projects past the limit, and a server of the user", gapWorld{path: "~sam/.claude.json", pointer: "/mcpServers/x", read: []string{"~sam/.claude.json"},
			notes: []model.Note{atPath("MS-902", "projects-left-out", "~sam/.claude.json", "/projects", "9 listed projects were not read")}}, false},

		{"matches past the limit", gapWorld{path: "~sam/.claude/skills/z/SKILL.md",
			notes: []model.Note{remark("too-many matches of .claude/skills/*/SKILL.md: only the first 1000 under ~sam were read")}}, true},
		{"matches past the limit, and another file", gapWorld{path: "~sam/.cursor/mcp.json",
			notes: []model.Note{remark("too-many matches of .claude/skills/*/SKILL.md: only the first 1000 under ~sam were read")}}, false},
		{"keys past the limit", gapWorld{path: "~sam/.codex/auth.json", pointer: "/z", read: []string{"~sam/.codex/auth.json"},
			notes: []model.Note{remark("too-many keys in ~sam/.codex/auth.json: only the first 1000 are listed")}}, true},
		{"keys past the limit of another file", gapWorld{path: "~sam/.codex/auth.json", pointer: "/z", read: []string{"~sam/.codex/auth.json"},
			notes: []model.Note{remark("too-many keys in ~sam/.cline/auth.json: only the first 1000 are listed")}}, false},
		{"matches of a pattern this build does not know", gapWorld{path: "~sam/.cursor/mcp.json",
			notes: []model.Note{remark("too-many matches of .new/*/x: only the first 1000 under ~sam were read")}}, true},
		{"a full bundle", gapWorld{path: serveAt, notes: []model.Note{remark("the bundle holds at most 5000 files; the rest were not read")}}, true},
		{"a full bundle, and a file that was read", gapWorld{path: serveAt, read: []string{serveAt},
			notes: []model.Note{remark("the bundle holds at most 5000 files; the rest were not read")}}, false},
		{"skipped paths that are only counted", gapWorld{path: serveAt, notes: []model.Note{remark("too-many skipped paths to list: 4 more are counted here and not listed")}}, true},
		{"a limit this build does not know", gapWorld{path: serveAt, notes: []model.Note{remark("too-many things: 3")}}, true},
		{"remarks that are not listed", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "limits", "notes.txt", "", "9 more collection notes are not listed")}}, true},
		{"skipped entries that are not listed", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "limits", "manifest.json", "", "9 more skipped entries are not listed")}}, true},
		{"rule files left out that are not listed", gapWorld{path: ruleAt,
			notes: []model.Note{atPath("MS-902", "limits", "manifest.json", "", "9 more rule files left out are not listed")}}, true},
		{"rule files left out that are not listed, and one that was read", gapWorld{path: ruleAt, instructions: []string{ruleAt},
			notes: []model.Note{atPath("MS-902", "limits", "manifest.json", "", "9 more rule files left out are not listed")}}, false},
		{"rule files past a limit that are not listed, and one that was only scanned", gapWorld{path: ruleAt, instructions: []string{ruleAt},
			notes: []model.Note{atPath("MS-902", "limits", "manifest.json", "", "9 more rule files past a limit are not listed")}}, true},
		{"rule files left out that are not listed, and another file", gapWorld{path: serveAt,
			notes: []model.Note{atPath("MS-902", "limits", "manifest.json", "", "9 more rule files left out are not listed")}}, false},

		{"the file was not collected", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "file-not-collected", serveAt, "", "too-large")}}, true},
		{"its folder was not collected", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "file-not-collected", "/srv/app", "", "project-unreadable")}}, true},
		{"a folder that starts the same was not collected", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "file-not-collected", "/srv/ap", "", "project-unreadable")}}, false},
		{"its user's home was not read", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "file-not-collected", "~sam", "", "home-unreadable")}}, true},
		{"the file that lists projects was not collected", gapWorld{path: serveAt, notes: []model.Note{atPath("MS-902", "file-not-collected", "~sam/.claude.json", "", "too-large")}}, true},
		{"the walker could not read its folder", gapWorld{path: ruleAt, notes: []model.Note{remark("unreadable: /srv/app/.cursor/rules")}}, true},
		{"the file was refused", gapWorld{path: serveAt, read: []string{serveAt}, notes: []model.Note{atPath("MS-900", "too-deep", serveAt, "", "")}}, true},
		{"the file was read in part, here", gapWorld{path: serveAt, pointer: "/mcpServers/x", read: []string{serveAt},
			notes: []model.Note{atPath("MS-900", "servers", serveAt, "/mcpServers", "")}}, true},
		{"the file was read in part, elsewhere", gapWorld{path: serveAt, pointer: "/mcpServers/x", read: []string{serveAt},
			notes: []model.Note{atPath("MS-900", "cut", serveAt, "/mcp", "")}}, false},
		{"a value of another kind, here", gapWorld{path: serveAt, pointer: "/permissions/allow/0", read: []string{serveAt},
			notes: []model.Note{atPath("MS-901", "unexpected-shape", serveAt, "/permissions/allow", "")}}, true},
		{"a format this build does not know", gapWorld{path: serveAt, read: []string{serveAt}, notes: []model.Note{atPath("MS-901", "unknown-value", serveAt, "", "")}}, false},
		{"a fact about the tool", gapWorld{path: serveAt, read: []string{serveAt}, notes: []model.Note{atPath("", "limits", serveAt, "", "no file shows this")}}, false},
		{"a file the file names was not read", gapWorld{path: serveAt, read: []string{serveAt}, notes: []model.Note{atPath("MS-902", "referenced-file-not-read", serveAt, "", "")}}, false},
		{"records of the input were refused", gapWorld{path: serveAt, change: func(_, now *Snapshot) { now.Inputs[0].Refused = 1 }}, true},
		{"records of an account were refused", gapWorld{path: "m365/grants.json", change: func(_, now *Snapshot) {
			now.Inputs[0].SaaS, now.Inputs[0].Refused = "m365:acme", 1
		}}, true},
		{"a field of a SaaS import is not readable", gapWorld{path: "export.json", notes: []model.Note{atPath("MS-901", "shape", "export.json", "scope", "")}, change: func(_, now *Snapshot) {
			now.Inputs[0].SaaS = "m365:acme"
		}}, false},
		{"a field of a low-code import is not readable", gapWorld{path: "export.json", notes: []model.Note{atPath("MS-901", "shape", "export.json", "scope", "")}, change: func(_, now *Snapshot) {
			now.Inputs[0].LowCode = "n8n:acme"
		}}, false},
		{"a field of a network import is not readable", gapWorld{path: "export.json", notes: []model.Note{atPath("MS-901", "shape", "export.json", "scope", "")}, change: func(_, now *Snapshot) {
			now.Inputs[0].Network = "zeek"
		}}, false},
		{"a field of a cloud import is not readable", gapWorld{path: "export.json", notes: []model.Note{atPath("MS-901", "shape", "export.json", "scope", "")}, change: func(_, now *Snapshot) {
			now.Inputs[0].Cloud = &CloudRef{}
		}}, false},
		{"a remark of an earlier run", gapWorld{path: "notes.txt", rule: "MS-902", notes: []model.Note{remark(rules)}}, false},
		{"another host was not read", gapWorld{path: serveAt, change: func(_, now *Snapshot) {
			now.Inputs = append(now.Inputs, Input{Host: model.HostID(tn, "b"), Notes: []model.Note{remark(capped)}})
		}}, false},
		{"another host read a file of that path", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, read: []string{serveAt}, change: func(_, now *Snapshot) {
			now.Inputs = append(now.Inputs, Input{Host: model.HostID(tn, "b"), Records: now.Inputs[0].Records})
		}}, true},
		{"another host, listed first, read a file of that path", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, read: []string{serveAt}, change: func(_, now *Snapshot) {
			now.Inputs = append([]Input{{Host: model.HostID(tn, "b"), Records: now.Inputs[0].Records}}, now.Inputs...)
		}}, true},
		{"only a stand-in of the file is there", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, read: []string{serveAt}, change: func(_, now *Snapshot) {
			now.Records[0].(*model.Source).SHA256 = ""
		}}, true},
		{"the host was not collected for too long", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, change: func(_, now *Snapshot) {
			now.Inputs[0].Stale = true
		}}, false},
		{"the finding has no evidence of its own", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, change: func(old, _ *Snapshot) {
			old.Findings[0].Evidence = nil
		}}, true},
		{"the finding was accepted", gapWorld{path: serveAt, notes: []model.Note{remark(capped)}, change: func(old, now *Snapshot) {
			f := old.Findings[0]
			f.State = model.StateAccepted
			now.Findings = []model.Finding{f}
		}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := c.w.diff(t)
			if got := len(d.FindingsUnread) == 1; got != c.held || len(d.FindingsClosed)+len(d.FindingsUnread) != 1 {
				t.Errorf("closed %+v, unread %+v; want it held: %v", d.FindingsClosed, d.FindingsUnread, c.held)
			}
			if d.Empty() {
				t.Error("the diff says nothing changed")
			}
			if c.held && (d.FindingsUnread[0].Rule == "" || !d.FindingsUnread[0].Subject.Valid()) {
				t.Errorf("the finding is not named: %+v", d.FindingsUnread[0])
			}
		})
	}
}

// Files of one text are one record, and a finding about the text is about one
// path: only the hosts that had the path can leave it unread.
func TestAFindingOfASharedTextIsHeldByTheHostsOfItsPath(t *testing.T) {
	const mine, theirs = "/srv/app/.cursorrules", "/srv/other/.cursorrules"
	note := remark("too-many projects in --projects: only the first 200 were read; left out: 1")
	for _, c := range []struct {
		name         string
		here, there  string // the paths the two hosts listed
		held, refuse bool
	}{
		{"the other host had the text elsewhere", mine, theirs, false, false},
		{"the other host had it at the same path", mine, mine, true, false},
		{"only the other host lists the path", "", mine, true, false},
		{"neither listing names the path", "", "", true, false},
		{"the subject is a stand-in for an unread file", mine, theirs, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := gapWorld{path: mine, change: func(old, now *Snapshot) {
				other := model.HostID(tn, "b")
				old.Inputs = append(old.Inputs, Input{Host: other, Records: old.Inputs[0].Records})
				for i, p := range []string{c.here, c.there} {
					if p != "" {
						old.Inputs[i].Instructions = []analysis.InstructionFile{{Collector: "instructions", Path: model.T(p)}}
					}
				}
				now.Inputs = append(now.Inputs, Input{Host: other, Notes: []model.Note{note}})
				if c.refuse {
					old.Records[0].(*model.Source).SHA256 = ""
				}
			}}
			d := w.diff(t)
			if got := len(d.FindingsUnread) == 1; got != c.held || len(d.FindingsClosed)+len(d.FindingsUnread) != 1 {
				t.Errorf("closed %+v, unread %+v; want it held: %v", d.FindingsClosed, d.FindingsUnread, c.held)
			}
		})
	}
}

// A record that is gone is removed only when its place was read.
func TestARecordWhosePlaceWasNotReadIsNotRemoved(t *testing.T) {
	note := remark("too-many projects in ~sam/.claude.json: only the first 200 were read; left out: 9")
	d := gapWorld{path: "/srv/app/.mcp.json", notes: []model.Note{note}}.diff(t)
	if len(d.Removed) != 0 || len(d.Unread) != 1 || d.Unread[0].Kind != model.KindSource {
		t.Errorf("removed %+v, unread %+v", d.Removed, d.Unread)
	}
	d = gapWorld{path: "~sam/.claude/settings.json", notes: []model.Note{note}}.diff(t)
	if len(d.Removed) != 1 || len(d.Unread) != 0 {
		t.Errorf("removed %+v, unread %+v", d.Removed, d.Unread)
	}
}

func TestUnreadListsAreOrdered(t *testing.T) {
	w := gapWorld{path: "/srv/app/.mcp.json", notes: []model.Note{remark("the bundle holds at most 5000 files; the rest were not read")}}
	w.change = func(old, _ *Snapshot) {
		for i := range 20 {
			f := old.Findings[0]
			f.ID = model.NewID(tn, model.KindFinding, fmt.Sprint(i))
			old.Findings = append(old.Findings, f)
		}
	}
	d := w.diff(t)
	if len(d.FindingsUnread) != 21 {
		t.Fatalf("%d findings", len(d.FindingsUnread))
	}
	for i := range d.FindingsUnread[1:] {
		if d.FindingsUnread[i].ID >= d.FindingsUnread[i+1].ID {
			t.Fatal("the findings are not in order")
		}
	}
}

// Both the notes and the records come from the machine, so neither may make
// the other slow.
func TestManyPlacesAndFindingsNotReadAreNotQuadratic(t *testing.T) {
	tools := []string{"claude-code", "cline", "cursor", "windsurf"}
	kinds := map[string]func(i int, dir string) model.Note{
		"rule files": func(i int, dir string) model.Note {
			return remark("too-many rule or instruction files of " + tools[i%len(tools)] + " under " + dir + ": only the first 200 were read; left out: 9")
		},
		"unknown tools": func(i int, dir string) model.Note {
			return remark(fmt.Sprintf("too-many rule or instruction files of t%d under %s/b: only the first 200 were read; left out: 9", i, dir))
		},
		"matches": func(_ int, dir string) model.Note {
			return remark("too-many matches of .claude/skills/*/SKILL.md: only the first 1000 under " + dir + " were read")
		},
		"skipped": func(_ int, dir string) model.Note {
			return atPath("MS-902", "file-not-collected", dir+"/b", "", "unreadable")
		},
		"parts": func(i int, _ string) model.Note {
			return atPath("MS-900", "cut", "/srv"+strings.Repeat("/a", 400)+"/.mcp.json", fmt.Sprintf("/mcpServers/s%d", i), "")
		},
	}
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			w := gapWorld{path: "/srv" + strings.Repeat("/a", 400) + "/.mcp.json", pointer: "/hooks"}
			for i := range 2000 {
				w.notes = append(w.notes, kind(i, "/srv"+strings.Repeat("/a", i%400)))
			}
			w.change = func(old, _ *Snapshot) {
				for i := range 20_000 {
					f := old.Findings[0]
					f.ID = model.NewID(tn, model.KindFinding, fmt.Sprint(i))
					old.Findings = append(old.Findings, f)
				}
			}
			start := time.Now()
			d := w.diff(t)
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("the comparison took %s", took)
			}
			if len(d.FindingsUnread) != 0 || len(d.FindingsClosed) != 20_001 {
				t.Errorf("%d unread, %d closed", len(d.FindingsUnread), len(d.FindingsClosed))
			}
		})
	}
}
