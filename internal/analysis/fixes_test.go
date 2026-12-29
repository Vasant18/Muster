package analysis

import (
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
)

func TestEveryRuleHasAPlainMeaning(t *testing.T) {
	if err := catalog.PlainError(); err != nil {
		t.Fatal(err)
	}
	for _, r := range Rules {
		if _, ok := catalog.PlainMeaning(r.ID); !ok {
			t.Errorf("%s has no plain meaning in the catalogue", r.ID)
		}
	}
}
