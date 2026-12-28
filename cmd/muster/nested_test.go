package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/bundle"
)

func TestCollectReadsNestedRulesOnce(t *testing.T) {
	ta := newTestApp(t)
	root := filepath.Join(ta.dir, "root")
	home, repo := filepath.Join(root, "alice"), filepath.Join(root, "repo")
	wanted := []string{
		"repo/.github/instructions/a.instructions.md",
		"repo/.cursor/rules/team/b.mdc",
		"repo/.cursor/rules/team/web/c.mdc",
		"repo/web/.cursor/rules/d.mdc",
		"repo/packages/api/.cursor/rules/e.mdc",
		"shared/.cursor/rules/s.mdc",
	}
	for _, path := range slices.Concat(wanted, []string{
		"repo/.github/instructions/notes.md",
		"repo/.cursor/rules/a/b/c/deep.mdc",
		"repo/a/b/c/.cursor/rules/deep.mdc",
		"repo/node_modules/.cursor/rules/x.mdc",
		"repo/node_modules/dep/.cursor/rules/y.mdc",
		"alice/Documents/.cursor/rules/h.mdc",
		"alice/Documents/work/.cursor/rules/i.mdc",
	}) {
		write(t, filepath.Join(root, filepath.FromSlash(path)), "rule\n")
	}
	var projects []string
	for _, p := range []string{repo, filepath.Join(repo, "packages", "api"), home, root} {
		projects = append(projects, `"`+filepath.ToSlash(p)+`": {}`)
	}
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(projects, ", ")+"}}\n")
	key, out := filepath.Join(ta.dir, "collect.key"), filepath.Join(ta.dir, "out")
	write(t, key, strings.Repeat("k", 32))
	if c := ta.do("collect", "--home", home, "--out", out, "--key", key); c != exitOK {
		t.Fatalf("exit %d: %s", c, ta.err.String())
	}
	b, _, err := bundle.ReadFile(onlyBundle(t, out), bundle.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range b.Manifest.Files {
		// A sub-project keeps its own rules, though its parent is listed first.
		if api := filepath.ToSlash(filepath.Join(repo, "packages", "api")); strings.HasSuffix(f.Path.Raw(), "/e.mdc") && f.Project.Raw() != api {
			t.Errorf("e.mdc belongs to %q, want %q", f.Project.Raw(), api)
		}
		if f.Kind == "cursor/rules" || f.Kind == "copilot/instructions" {
			got = append(got, strings.TrimPrefix(f.Path.Raw(), filepath.ToSlash(root)+"/"))
		}
	}
	slices.Sort(got)
	slices.Sort(wanted)
	if !slices.Equal(got, wanted) {
		t.Errorf("read %q, want %q", got, wanted)
	}
}
