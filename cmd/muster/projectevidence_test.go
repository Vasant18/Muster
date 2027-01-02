package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/watch"
)

// A project's files and state entry say nothing about another project: what is
// found in one cites its own and the user's, or a census grows with the square
// of the projects.
func TestAProjectCitesNoOtherProjectsFiles(t *testing.T) {
	const projects = 3 // the last has no files, only its entry in the state file
	w := newWatchWorld(t)
	home, src := filepath.Join(w.ta.dir, "home", "alice"), filepath.Join(w.ta.dir, "src")
	dir := func(i int) string { return filepath.ToSlash(filepath.Join(src, fmt.Sprintf("p%d", i))) }
	var list []string
	for i := range projects {
		list = append(list, fmt.Sprintf(`%q: {"allowedTools": ["Bash(*)", "WebFetch"], "mcpServers": {"db": {"command": "db-mcp"}}}`, dir(i)))
		if i == projects-1 {
			continue
		}
		// The same server in each, which the census keeps once.
		write(t, filepath.Join(dir(i), ".mcp.json"), `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}}}`)
		write(t, filepath.Join(dir(i), ".claude", "settings.local.json"), `{"enableAllProjectMcpServers": true}`)
		write(t, filepath.Join(dir(i), "CLAUDE.md"), fmt.Sprintf("Project %d.\n", i))
	}
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ",")+`}}`)
	write(t, filepath.Join(home, ".claude", "settings.json"), `{}`)
	out := t.TempDir()
	if c := w.ta.do("collect", "--tenant", "acme", "--home", home, "--out", out); c != exitOK {
		t.Fatalf("collect: %d: %s", c, w.ta.err.String())
	}
	w.mustRun(t, t0, onlyBundle(t, out), "--format", "json")
	snap, _ := latestSnapshot(t, w.ta)

	at := map[model.ID]int{} // the project of each project context
	for _, r := range snap.Records {
		if c, ok := r.(*model.Context); ok && !c.Project.IsZero() {
			for i := range projects {
				if strings.HasSuffix(c.Project.Raw(), fmt.Sprintf("/src/p%d", i)) {
					at[c.ID] = i
				}
			}
		}
	}
	if len(at) != projects {
		t.Fatalf("%d project contexts", len(at))
	}
	cited := map[model.ID][]string{} // by context: the files of its capabilities and findings
	check := func(context model.ID, what string, ev []model.Evidence) {
		i, ok := at[context]
		if !ok {
			return
		}
		for _, e := range ev {
			p := e.Path.Raw()
			cited[context] = append(cited[context], p)
			if at := e.Pointer.Raw(); strings.HasPrefix(at, "/projects/") && !strings.Contains(at, fmt.Sprintf("~1src~1p%d/", i)) {
				t.Errorf("%s of project %d cites the entry %s", what, i, at)
			}
			if rest, in := strings.CutPrefix(p, filepath.ToSlash(src)+"/"); in && !strings.HasPrefix(rest, fmt.Sprintf("p%d/", i)) {
				t.Errorf("%s of project %d cites %s", what, i, rest)
			}
		}
	}
	rules := map[string]bool{}
	for _, r := range snap.Records {
		if c, ok := r.(*model.Capability); ok {
			check(c.Context, "a capability", c.Evidence)
		}
	}
	for _, f := range snap.Findings {
		if _, ok := at[f.Subject]; ok {
			rules[f.Rule] = true
			check(f.Subject, f.Rule, f.Evidence)
		}
	}
	if !rules["MS-001"] || !rules["MS-030"] {
		t.Errorf("findings of a project: %v", rules)
	}
	for id, i := range at {
		if !slices.ContainsFunc(cited[id], func(p string) bool { return strings.HasSuffix(p, "/.claude.json") }) {
			t.Errorf("project %d does not cite the state file", i)
		}
		if i == projects-1 {
			continue
		}
		for _, own := range []string{"/.mcp.json", "/.claude/settings.local.json"} {
			if !slices.Contains(cited[id], dir(i)+own) {
				t.Errorf("project %d does not cite its %s", i, own)
			}
		}
	}
}

// A project whose entry is still read and whose files are no longer collected
// keeps what its files showed as not checked.
func TestAFindingOfAProjectWhoseFilesAreLeftOutIsNotClosed(t *testing.T) {
	w := newWatchWorld(t)
	home, src := filepath.Join(w.ta.dir, "home", "alice"), filepath.Join(w.ta.dir, "src")
	app := filepath.ToSlash(filepath.Join(src, "app"))
	write(t, filepath.Join(home, ".claude", "settings.json"), `{}`)
	write(t, filepath.Join(app, ".mcp.json"), `{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "pkg"]}}}`)
	write(t, filepath.Join(app, ".claude", "settings.local.json"), `{"enableAllProjectMcpServers": true}`)
	entry := func(dir string) string { return fmt.Sprintf(`%q: {"allowedTools": ["Read"]}`, dir) }
	state := filepath.Join(home, ".claude.json")
	write(t, state, `{"projects": {`+entry(app)+`}}`)
	week := func(at time.Time) *census.Snapshot {
		w.ta.clock = clock.Fixed{T: at.Add(-time.Hour)}
		out := t.TempDir()
		if c := w.ta.do("collect", "--tenant", "acme", "--home", home, "--out", out); c != exitOK {
			t.Fatalf("collect: %d: %s", c, w.ta.err.String())
		}
		w.mustRun(t, at, onlyBundle(t, out), "--format", "json")
		snap, _ := latestSnapshot(t, w.ta)
		return snap
	}
	var found model.ID
	for _, f := range week(t0).Findings {
		if f.Rule == "MS-033" && f.Subject.Kind() == model.KindContext {
			found = f.ID
		}
	}
	if found == "" {
		t.Fatal("the finding is not there to begin with")
	}
	var list []string
	for i := range collect.MaxProjects {
		list = append(list, entry(filepath.ToSlash(filepath.Join(src, fmt.Sprintf("p%03d", i)))))
	}
	write(t, state, `{"projects": {`+strings.Join(append(list, entry(app)), ",")+`}}`)
	week(t0.Add(7 * 24 * time.Hour))

	_, data := w.file(t, "acme-diff-*.json")
	var doc watch.Document
	if err := json.Unmarshal(data, &doc); err != nil || doc.Diff == nil {
		t.Fatalf("%v: %s", err, data)
	}
	if slices.ContainsFunc(doc.Diff.FindingsClosed, func(c census.Closed) bool { return c.ID == found }) {
		t.Error("the finding is reported closed")
	}
	if !slices.ContainsFunc(doc.Diff.FindingsUnread, func(u census.Unread) bool { return u.ID == found }) {
		t.Errorf("the finding is not among those not checked: %+v", doc.Diff.FindingsUnread)
	}
}
