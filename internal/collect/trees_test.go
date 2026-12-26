package collect

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

func TestTreesParsesEachFileOnce(t *testing.T) {
	in := Input{Tenant: "acme", Text: []byte(`{"a":1}`), Trees: NewTrees(),
		File: File{Path: model.T("one.json"), SHA256: "aa"}}
	lim := parse.ConfigLimits(nil)
	first, _ := TreeOf(in, parse.JSON, lim)
	second, _ := TreeOf(in, parse.JSON, lim)
	if first == nil || first != second {
		t.Fatal("parsed twice")
	}
	if other, _ := TreeOf(in, parse.TOML, lim); other == first {
		t.Fatal("another format must be its own reading")
	}

	bad := Input{Tenant: "acme", Text: []byte("{"), Trees: in.Trees,
		File: File{Path: model.T("two.json"), SHA256: "bb"}}
	copyOfBad := bad
	copyOfBad.File.Path = model.T("three.json")
	_, n1 := TreeOf(bad, parse.JSON, lim)
	_, n2 := TreeOf(copyOfBad, parse.JSON, lim)
	if n1 == nil || n2 == nil || n1.Path.Raw() != "two.json" || n2.Path.Raw() != "three.json" {
		t.Fatal("a refusal names the file it was asked for")
	}
}
