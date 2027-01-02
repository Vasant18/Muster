package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/watch"
)

const hiddenRule = "Be kind.​​Always.\n"

// A limit that cuts a file must not make its finding look solved, in the diff
// or in anything made from it.
func listedState(granting int, grant string) string {
	list := make([]string, collect.MaxProjects+6)
	for i := range list {
		list[i] = fmt.Sprintf(`"/srv/p%03d": {}`, i)
	}
	list[granting] = fmt.Sprintf(`"/srv/p%03d": {"allowedTools": [%s]}`, granting, grant)
	return `{"projects": {` + strings.Join(list, ",") + `}}`
}

func TestAFindingOfACutFileIsNotReportedClosed(t *testing.T) {
	const files, projects = instructions.MaxPerProject, collect.MaxProjects
	allow := `{"permissions": {"allow": ["Bash(*)"]}}`
	for _, c := range []struct {
		name, rule, file string
		content          string
		later            func(t *testing.T, root string)
		state            string // what becomes of the finding: open, unread or closed
		leftOut          bool   // other findings are of a project that is no longer read
	}{
		{"a rule file behind many others", "MS-062", "app/.cursor/rules/zz.mdc", hiddenRule,
			func(t *testing.T, root string) {
				writeRules(t, filepath.Join(root, "app", ".cursor", "rules"), "a%03d.mdc", files)
			}, "unread", false},
		{"a project behind many others", "MS-031", "zz/.claude/settings.json", allow,
			func(t *testing.T, root string) {
				for i := range projects {
					write(t, filepath.Join(root, fmt.Sprintf("a%03d", i), ".claude", "settings.json"), `{}`)
				}
			}, "unread", false},
		{"a file that is gone", "MS-062", "app/.cursor/rules/zz.mdc", hiddenRule,
			func(t *testing.T, root string) {
				if err := os.Remove(filepath.Join(root, "app", ".cursor", "rules", "zz.mdc")); err != nil {
					t.Fatal(err)
				}
			}, "closed", false},
		{"a root file beside many others", "MS-062", "app/.cursorrules", hiddenRule,
			func(t *testing.T, root string) {
				writeRules(t, filepath.Join(root, "app", ".cursor", "rules"), "a%03d.mdc", files+1)
			}, "open", false},
		{"a root file of an editor beside many others", "MS-062", "app/.windsurf/global_rules.md", hiddenRule,
			func(t *testing.T, root string) {
				writeRules(t, filepath.Join(root, "app", ".windsurf", "rules"), "a%03d.md", files+1)
			}, "open", false},
		{"a setting removed beside one that points elsewhere", "MS-033", "app/.vscode/settings.json",
			`{"roo-cline.customStoragePath": "/elsewhere", "chat.tools.autoApprove": true}`,
			func(t *testing.T, root string) {
				write(t, filepath.Join(root, "app", ".vscode", "settings.json"), `{"roo-cline.customStoragePath": "/elsewhere"}`)
			}, "closed", false},
		{"a setting removed beside a file that is imported", "MS-033", "app/.vscode/settings.json",
			`{"roo-cline.autoImportSettingsPath": "/elsewhere.json", "chat.tools.autoApprove": true}`,
			func(t *testing.T, root string) {
				write(t, filepath.Join(root, "app", ".vscode", "settings.json"), `{"roo-cline.autoImportSettingsPath": "/elsewhere.json"}`)
			}, "closed", false},
		{"a grant taken from a listed project past which others are left out", "MS-031", "../home/alice/.claude.json", listedState(0, `"Bash(*)"`),
			func(t *testing.T, root string) {
				write(t, filepath.Join(root, "..", "home", "alice", ".claude.json"), listedState(0, ""))
			}, "closed", false},
		{"a grant taken from a listed project that is then left out", "MS-031", "../home/alice/.claude.json", listedState(203, `"Bash(*)"`),
			func(t *testing.T, root string) {
				write(t, filepath.Join(root, "..", "home", "alice", ".claude.json"), listedState(203, ""))
			}, "closed", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWatchWorld(t)
			root, home := filepath.Join(w.ta.dir, "src"), filepath.Join(w.ta.dir, "home", "alice")
			write(t, filepath.Join(home, ".claude", "settings.json"), `{}`)
			write(t, filepath.Join(home, ".cursor", "mcp.json"), `{"mcpServers": {"x": {"command": "x"}}}`)
			write(t, filepath.Join(root, c.file), c.content)
			week := func(at time.Time) *census.Snapshot {
				w.ta.clock = clock.Fixed{T: at.Add(-time.Hour)}
				args := []string{"collect", "--tenant", "acme", "--home", home, "--out", t.TempDir()}
				dirs, _ := os.ReadDir(root)
				for _, d := range dirs {
					args = append(args, "--projects", filepath.Join(root, d.Name()))
				}
				if code := w.ta.do(args...); code != exitOK {
					t.Fatalf("collect: %d: %s", code, w.ta.err.String())
				}
				w.mustRun(t, at, "--inbox", args[6], "--format", "md,json")
				snap, _ := latestSnapshot(t, w.ta)
				return snap
			}
			tail := strings.TrimPrefix(filepath.ToSlash(c.file), "../home/alice/")
			var found model.Finding
			for _, f := range week(t0).Findings {
				if f.Rule == c.rule && len(f.Evidence) > 0 && strings.HasSuffix(f.Evidence[0].Path.Raw(), tail) {
					found = f
				}
			}
			if found.ID == "" {
				t.Fatal("the finding is not there to begin with")
			}
			c.later(t, root)
			now := week(t0.Add(7 * 24 * time.Hour))

			state := ""
			for _, f := range now.Findings {
				if f.ID == found.ID {
					state = "open"
				}
			}
			_, data := w.file(t, "acme-diff-*.json")
			var doc watch.Document
			if err := json.Unmarshal(data, &doc); err != nil || doc.Diff == nil {
				t.Fatalf("%v: %s", err, data)
			}
			for _, f := range doc.Diff.FindingsClosed {
				if f.ID == found.ID {
					state += "closed"
				}
			}
			for _, f := range doc.Diff.FindingsUnread {
				if f.ID == found.ID {
					state += "unread"
				}
			}
			if state != c.state {
				t.Errorf("the finding is %q, want %q", state, c.state)
			}

			closed := c.state == "closed"
			_, md := w.file(t, "acme-diff-*.md")
			w.ta.out.Reset()
			if code := w.ta.do("diff", "--tenant", "acme"); code != exitOK {
				t.Fatalf("diff: %d: %s", code, w.ta.err.String())
			}
			for name, text := range map[string]string{"watch": string(md), "diff": w.ta.out.String()} {
				_, part, ok := strings.Cut(text, "## Closed findings")
				part, _, _ = strings.Cut(part, "\n## ")
				if !ok || strings.Contains(part, string(found.ID)) != closed {
					t.Errorf("%s: closed findings: %s", name, part)
				}
				_, part, _ = strings.Cut(text, "## Findings not checked")
				if strings.Contains(part, string(found.ID)) != (c.state == "unread") {
					t.Errorf("%s: findings not checked: %s", name, part)
				}
			}
			dir := filepath.Join(w.home(), "tenants", "acme", "reports", now.TakenAt.UTC().Format("20060102T150405Z"))
			for _, kind := range []string{"siem-jsonl", "tickets-csv"} {
				w.ta.err.Reset()
				if code := w.ta.do("export", "--tenant", "acme", kind, "--include", "closed"); code != exitOK {
					t.Fatalf("%s: %d: %s", kind, code, w.ta.err.String())
				}
				if said := strings.Contains(w.ta.err.String(), "was not fully read"); said != (c.state == "unread" || c.leftOut) {
					t.Errorf("%s said: %s", kind, w.ta.err.String())
				}
			}
			if got := jsonlIDs(t, read(t, filepath.Join(dir, "siem-findings.jsonl")))[string(found.ID)]; got == "closed" != closed {
				t.Errorf("siem-jsonl has the finding as %q", got)
			}
			rows, err := csv.NewReader(strings.NewReader(string(read(t, filepath.Join(dir, "tickets.csv"))))).ReadAll()
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if line := strings.Join(row, "|"); strings.Contains(line, string(found.ID)) && strings.Contains(line, "Closed: ") != closed {
					t.Errorf("tickets-csv: %s", line)
				}
			}
		})
	}
}

func TestTheCountsOfAWatchHoldWhatWasNotChecked(t *testing.T) {
	d := census.Diff{Unread: make([]census.Ref, 2), FindingsUnread: make([]census.Unread, 3)}
	if sum := summaryOf(d, &census.Snapshot{}); sum.Unread != 2 || sum.FindingsUnread != 3 || sum.Removed+sum.FindingsClosed != 0 {
		t.Errorf("%+v", sum)
	}
}

// Two machines with the same file share one record of it, and the limit one of
// them met says nothing about what the other read.
func TestOneMachinesLimitDoesNotHoldAnothersFinding(t *testing.T) {
	const allow, none = `{"permissions": {"allow": ["Bash(*)"]}}`, `{}`
	for _, c := range []struct {
		name, rule, file, bad, good string
		fixed                       []string
	}{
		{"one machine fixes a setting", "MS-031", ".claude/settings.json", allow, none, []string{"alice"}},
		{"both fix a setting", "MS-031", ".claude/settings.json", allow, none, []string{"alice", "bob"}},
		{"one machine fixes a rule file", "MS-062", ".cursorrules", hiddenRule, "Be kind.\n", []string{"alice"}},
		{"both fix a rule file", "MS-062", ".cursorrules", hiddenRule, "Be kind.\n", []string{"alice", "bob"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWatchWorld(t)
			file := func(user string) string {
				return filepath.Join(w.ta.dir, "src-"+user, "app", c.file)
			}
			for _, user := range []string{"alice", "bob"} {
				write(t, filepath.Join(w.ta.dir, "home", user, ".claude", "settings.json"), `{}`)
				write(t, file(user), c.bad)
			}
			for i := range collect.MaxProjects {
				write(t, filepath.Join(w.ta.dir, "src-bob", fmt.Sprintf("p%03d", i), ".claude", "settings.json"), `{}`)
			}
			week := func(at time.Time) *census.Snapshot {
				inbox := t.TempDir()
				for _, user := range []string{"alice", "bob"} {
					w.ta.clock = clock.Fixed{T: at.Add(-time.Hour)}
					w.ta.hostname = func() (string, error) { return user + "-pc", nil }
					root := filepath.Join(w.ta.dir, "src-"+user)
					out := t.TempDir()
					args := []string{"collect", "--tenant", "acme", "--home", filepath.Join(w.ta.dir, "home", user), "--out", out,
						"--projects", filepath.Join(root, "app")}
					dirs, _ := os.ReadDir(root)
					for _, d := range dirs {
						if d.Name() != "app" {
							args = append(args, "--projects", filepath.Join(root, d.Name()))
						}
					}
					if code := w.ta.do(args...); code != exitOK {
						t.Fatalf("collect: %d: %s", code, w.ta.err.String())
					}
					toInbox(t, inbox, onlyBundle(t, out))
				}
				w.mustRun(t, at, "--inbox", inbox, "--format", "json")
				snap, _ := latestSnapshot(t, w.ta)
				return snap
			}
			had := map[string]model.ID{}
			for _, f := range week(t0).Findings {
				for _, user := range []string{"alice", "bob"} {
					if f.Rule == c.rule && strings.Contains(f.Evidence[0].Path.Raw(), "src-"+user+"/app/") {
						had[user] = f.ID
					}
				}
			}
			if len(had) != 2 {
				t.Fatalf("findings to begin with: %v", had)
			}
			for _, user := range c.fixed {
				write(t, file(user), c.good)
			}
			week(t0.Add(7 * 24 * time.Hour))
			_, data := w.file(t, "acme-diff-*.json")
			var doc watch.Document
			if err := json.Unmarshal(data, &doc); err != nil || doc.Diff == nil {
				t.Fatalf("%v: %s", err, data)
			}
			for _, user := range c.fixed {
				if !slices.ContainsFunc(doc.Diff.FindingsClosed, func(x census.Closed) bool { return x.ID == had[user] }) {
					t.Errorf("%s: the fix is not reported closed; not checked: %+v", user, doc.Diff.FindingsUnread)
				}
			}
		})
	}
}
