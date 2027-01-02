package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
)

// A project whose entry grants something has its files read however many are
// listed before it, and the ones left out are named.
func TestAGrantingProjectPastTheLimitIsCollected(t *testing.T) {
	const listed, granting = collect.MaxProjects + 105, collect.MaxProjects + 3
	ta := newTestApp(t)
	ta.initAcme(t)
	home, src := filepath.Join(ta.dir, "home", "alice"), filepath.Join(ta.dir, "src")
	dir := func(i int) string { return filepath.ToSlash(filepath.Join(src, fmt.Sprintf("p%03d", i))) }
	var list []string
	for i := range listed {
		entry := `{}`
		if i == granting {
			entry = `{"allowedTools": ["Bash(*)"]}`
		}
		list = append(list, fmt.Sprintf(`%q: %s`, dir(i), entry))
	}
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ",")+`}}`)
	for _, i := range []int{granting, listed - 1} {
		write(t, filepath.Join(dir(i), ".claude", "settings.local.json"), `{}`)
	}
	// Left out by the state file, but asked for by name.
	named := dir(listed - 2)
	write(t, filepath.Join(named, ".mcp.json"), `{"mcpServers": {}}`)

	b := collectAs(t, ta, "--home", home, "--projects", named)
	if got := under(b, dir(granting)); !slices.Contains(got, ".claude/settings.local.json") {
		t.Errorf("the granting project gave %v", got)
	}
	if got := under(b, dir(listed-1)); len(got) != 0 {
		t.Errorf("a quiet project past the limit gave %v", got)
	}
	out := skippedFor(b, "project-left-out")
	if len(out) != maxNamedProjects || slices.Contains(out, named) || slices.Contains(out, dir(granting)) || !slices.Contains(out, dir(collect.MaxProjects)) {
		t.Errorf("%d named: %v", len(out), out[:min(len(out), 3)])
	}
	want := fmt.Sprintf("only the first %d were read; left out: %d\n", collect.MaxProjects, listed-collect.MaxProjects)
	if !strings.Contains(b.Notes.Raw(), want) {
		t.Errorf("no %q in %s", want, b.Notes.Raw())
	}
}

// The limit on the projects whose files are read holds however many grant
// something; the rest are named and counted.
func TestAtMostTheProjectLimitOfGrantingProjectsIsCollected(t *testing.T) {
	const quiet, granting = 2, collect.MaxProjects + 3
	ta := newTestApp(t)
	ta.initAcme(t)
	home, src := filepath.Join(ta.dir, "home", "alice"), filepath.Join(ta.dir, "src")
	dir := func(i int) string { return filepath.ToSlash(filepath.Join(src, fmt.Sprintf("p%03d", i))) }
	var list []string
	for i := range quiet + granting {
		entry := `{}`
		if i >= quiet {
			entry = `{"allowedTools": ["Bash(*)"]}`
		}
		list = append(list, fmt.Sprintf(`%q: %s`, dir(i), entry))
		write(t, filepath.Join(dir(i), ".claude", "settings.local.json"), `{}`)
	}
	write(t, filepath.Join(home, ".claude.json"), `{"projects": {`+strings.Join(list, ",")+`}}`)

	b := collectAs(t, ta, "--home", home)
	var read, want []string
	for i := range quiet + granting {
		if len(under(b, dir(i))) > 0 {
			read = append(read, dir(i))
		}
		if i >= quiet && i < quiet+collect.MaxProjects {
			want = append(want, dir(i))
		}
	}
	if !slices.Equal(read, want) {
		t.Errorf("%d projects gave files, want the first %d that grant something", len(read), collect.MaxProjects)
	}
	left := []string{dir(0), dir(1), dir(quiet + collect.MaxProjects), dir(quiet + collect.MaxProjects + 1), dir(quiet + collect.MaxProjects + 2)}
	if out := skippedFor(b, "project-left-out"); !slices.Equal(slices.Sorted(slices.Values(out)), left) {
		t.Errorf("named %v", out)
	}
	note := fmt.Sprintf("only the first %d were read; left out: %d\n", collect.MaxProjects, len(left))
	if !strings.Contains(b.Notes.Raw(), note) {
		t.Errorf("no %q in %s", note, b.Notes.Raw())
	}
}
