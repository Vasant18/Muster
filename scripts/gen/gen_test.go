package main

import (
	"os"
	"path/filepath"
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
	for _, name := range []string{unixScript, windowsScript} {
		b, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatal(err)
		}
		want, err := splice(name, string(b), r)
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
	for _, s := range []string{"no markers\n", beginMarker + "\n" + beginMarker + "\n" + endMarker + "\n", endMarker + "\n" + beginMarker + "\n"} {
		if _, err := splice(unixScript, s, r); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
