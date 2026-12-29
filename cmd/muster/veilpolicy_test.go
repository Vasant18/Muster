package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"
)

func TestExportVeilPolicy(t *testing.T) {
	o := officeWorld(t, 2)
	ta := o.ta
	o.do(t, "export", "veil-policy")
	dir := o.reportDir()
	want := []string{"veil-seed-authz.draft.toml", "veil-seed-policy.draft.toml"}
	if got := files(t, dir); !slices.Equal(got, want) {
		t.Fatalf("wrote %v, want %v", got, want)
	}
	for _, name := range want {
		if !strings.Contains(ta.out.String(), filepath.Join(dir, name)) {
			t.Errorf("stdout does not name %s:\n%s", name, ta.out.String())
		}
		text := read(t, filepath.Join(dir, name))
		if !strings.HasPrefix(string(text), "# DRAFT from Muster census 20") || !strings.Contains(strings.SplitN(string(text), "\n", 2)[0], "; review before use") {
			t.Errorf("%s: first line is not the draft header: %.80s", name, text)
		}
		var v map[string]any
		if err := toml.Unmarshal(text, &v); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, args := range [][]string{{"export", "veil-policy", "x"}, {"export", "veil"}} {
		if c := ta.do(args...); c != exitUsage {
			t.Errorf("%v: exit %d", args, c)
		}
	}
}

func TestNoSnapshotVeilPolicy(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	if c := ta.do("export", "veil-policy"); c != exitRefused || !strings.Contains(ta.err.String(), "muster census") {
		t.Errorf("exit %d: %s", c, ta.err.String())
	}
}
