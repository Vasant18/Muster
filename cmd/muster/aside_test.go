package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/watch"
)

// A remark on what a collector never reads says nothing about the file it is
// written on, so what is taken out of that file is reported removed.
func TestARemarkOnWhatIsNeverReadDoesNotHoldItsFile(t *testing.T) {
	for _, c := range []struct{ name, file, before, after string }{
		{"a tool approved for JetBrains agents", ".jetbrains/acp.json",
			`{"default_mcp_settings": {"idea_mcp_allowed_tools": ["a", "b"]}}`,
			`{"default_mcp_settings": {"idea_mcp_allowed_tools": ["a"]}}`},
		{"a hook of a Goose plugin", ".agents/plugins/p/hooks/hooks.json",
			`{"hooks": {"Stop": [{"hooks": [{"command": "a"}, {"command": "b"}]}]}}`,
			`{"hooks": {"Stop": [{"hooks": [{"command": "a"}]}]}}`},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWatchWorld(t)
			home := filepath.Join(w.ta.dir, "home", "alice")
			week := func(at time.Time, content string) {
				write(t, filepath.Join(home, c.file), content)
				w.ta.clock = clock.Fixed{T: at.Add(-time.Hour)}
				out := t.TempDir()
				if code := w.ta.do("collect", "--tenant", "acme", "--home", home, "--out", out); code != exitOK {
					t.Fatalf("collect: %d: %s", code, w.ta.err.String())
				}
				w.mustRun(t, at, onlyBundle(t, out), "--format", "json")
			}
			week(t0, c.before)
			week(t0.Add(7*24*time.Hour), c.after)

			_, data := w.file(t, "acme-diff-*.json")
			var doc watch.Document
			if err := json.Unmarshal(data, &doc); err != nil || doc.Diff == nil {
				t.Fatalf("%v: %s", err, data)
			}
			if d := doc.Diff; len(d.Removed) == 0 || len(d.Unread)+len(d.FindingsUnread) != 0 {
				t.Errorf("removed %+v, not checked %+v %+v", d.Removed, d.Unread, d.FindingsUnread)
			}
		})
	}
}
