package redact

import (
	"testing"

	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// Shorthands for the shared test token recipes.
var (
	vectors   = tokens.Shapes
	fill      = tokens.Fill
	fillAlpha = tokens.Alpha
)

// allTokens returns one minimum-length token of every shape.
func allTokens(seed int) []string {
	var out []string
	for _, name := range mustEngine(nil).Shapes() {
		out = append(out, tokens.Shapes[name].Good(seed))
	}
	return out
}

func mustEngine(t testing.TB) *Engine {
	e, err := Default()
	if err != nil {
		if t == nil {
			panic(err)
		}
		t.Fatal(err)
	}
	return e
}

func testKey(t testing.TB) Key {
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	k, err := NewKey(b)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
