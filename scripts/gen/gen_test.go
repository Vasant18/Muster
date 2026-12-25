package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
)

// TestGeneratedUpToDate fails when the scripts' generated data differs from
// what go generate ./scripts writes from the catalogue.
func TestGeneratedUpToDate(t *testing.T) {
	r, err := catalog.RedactionRules()
	if err != nil {
		t.Fatal(err)
	}
	a, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{unixScript, windowsScript} {
		b, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := splice(name, string(b), r, a)
		if err != nil {
			t.Fatal(err)
		}
		if want != string(b) {
			t.Errorf("%s is out of date: run go generate ./scripts", name)
		}
	}
}

func TestSpliceRefusesBadMarkers(t *testing.T) {
	r, _ := catalog.RedactionRules()
	a, _ := catalog.AllowlistRules()
	for _, s := range []string{"no markers\n", beginMarker + "\n" + beginMarker + "\n" + endMarker + "\n", endMarker + "\n" + beginMarker + "\n"} {
		if _, err := splice(unixScript, s, r, a); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

// TestScriptsMatchAllowlist holds the scripts to the allowlist three ways:
// the generated data is current, the kit copies the binary embeds are the
// same bytes, and the shell script's --list prints exactly the lines the
// binary's --list prints for the same homes and projects.
func TestScriptsMatchAllowlist(t *testing.T) {
	a, err := catalog.AllowlistRules()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{unixScript, windowsScript} {
		b, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range a.Entries {
			line := strings.Join(allowFields(e), "\t")
			if name == windowsScript {
				line = strings.TrimPrefix(psList(allowFields(e)), "@(")
			}
			if !strings.Contains(string(b), line) {
				t.Errorf("%s does not carry %s", name, e.Path)
			}
		}
		kit, err := os.ReadFile(filepath.Join("..", kitDir, name))
		if err != nil || string(kit) != string(b) {
			t.Errorf("%s: the kit copy differs: run go generate ./scripts", name)
		}
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	homes := []string{"/home/alice", "/Users/bob/", "/tmp/with space"}
	projects := []string{"/src/app", "/src/other/"}
	for _, goos := range []string{"darwin", "linux"} {
		args := []string{filepath.Join("..", unixScript), "--list", "--os", goos}
		for _, h := range homes {
			args = append(args, "--home", h)
		}
		for _, p := range projects {
			args = append(args, "--projects", p)
		}
		out, err := exec.Command("sh", args...).Output()
		if err != nil {
			t.Fatalf("%s: %v", goos, err)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
		want := a.ListLines(goos, homes, projects, false)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the script lists %d paths, the binary %d", goos, len(got), len(want))
			for i := range min(len(got), len(want)) {
				if got[i] != want[i] {
					t.Errorf("first difference: %q vs %q", got[i], want[i])
					break
				}
			}
		}
	}
}
