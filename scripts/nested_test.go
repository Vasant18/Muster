package scripts

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
)

// Every collector reads the same nested rules and instruction files, each once.
func TestScriptBundleReadsNestedRules(t *testing.T) {
	w := bare(t)
	repo, outside := filepath.Join(w.root, "repo"), t.TempDir()
	rule := func(path, text string) { put(t, filepath.Join(w.root, filepath.FromSlash(path)), text+"\n") }

	wanted := map[string]string{
		"repo/.github/instructions/a.instructions.md": "copilot file",
		"repo/.cursor/rules/top.mdc":                  "top",
		"repo/.cursor/rules/team/b.mdc":               "one folder in",
		"repo/.cursor/rules/team/web/c.mdc":           "two folders in",
		"repo/web/.cursor/rules/d.mdc":                "one level down",
		"repo/packages/api/.cursor/rules/e.mdc":       "two levels down",
		"shared/.cursor/rules/s.mdc":                  "beside the homes",
	}
	for path, text := range wanted {
		rule(path, text)
	}
	for _, path := range []string{
		"repo/.github/instructions/notes.md",
		"repo/.cursor/rules/a/b/c/deep.mdc",
		"repo/a/b/c/.cursor/rules/deep.mdc",
		"repo/node_modules/.cursor/rules/x.mdc",
		"repo/node_modules/dep/.cursor/rules/y.mdc",
		"repo/web/node_modules/.cursor/rules/z.mdc",
		"alice/Documents/.cursor/rules/h.mdc",
		"alice/Documents/work/.cursor/rules/i.mdc",
	} {
		rule(path, "not read: "+path)
	}
	put(t, filepath.Join(outside, ".cursor", "rules", "l.mdc"), "not read: behind a link\n")
	symlink(t, outside, filepath.Join(repo, "linked"))
	// A package that is its own project too, the home, and the folder that holds it.
	put(t, filepath.Join(w.home, ".claude.json"), state(repo, filepath.Join(repo, "packages", "api"), w.home, w.root))

	var want *bundle.Bundle
	for _, tw := range collectors(t) {
		t.Run(tw.name, func(t *testing.T) {
			b, _, _ := w.collect(t, tw, "--home", w.home)
			var got, expected []string
			for i, f := range b.Manifest.Files {
				// A sub-project keeps its own rules, though its parent is listed first.
				if api := filepath.ToSlash(filepath.Join(repo, "packages", "api")); strings.HasSuffix(f.Path.Raw(), "/e.mdc") && f.Project.Raw() != api {
					t.Errorf("e.mdc belongs to %q, want %q", f.Project.Raw(), api)
				}
				if f.Kind == "cursor/rules" || f.Kind == "copilot/instructions" {
					rel := strings.TrimPrefix(f.Path.Raw(), filepath.ToSlash(w.root)+"/")
					got = append(got, rel+" = "+strings.TrimSpace(string(b.Files[i])))
				}
			}
			for path, text := range wanted {
				expected = append(expected, path+" = "+text)
			}
			slices.Sort(got)
			slices.Sort(expected)
			if !slices.Equal(got, expected) {
				t.Errorf("read\n%s\nwant\n%s\n%s", strings.Join(got, "\n"), strings.Join(expected, "\n"), b.Notes.Raw())
			}
			if want == nil {
				want = b
			} else {
				sameBundle(t, tw.name, b, want)
			}
		})
	}
}
