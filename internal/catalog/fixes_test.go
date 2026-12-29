package catalog

import (
	"os"
	"testing"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func TestFixText(t *testing.T) {
	if err := FixesError(); err != nil {
		t.Fatal(err)
	}
	if s, ok := FixText("MS-001"); !ok || s == "" {
		t.Fatal("MS-001 has no fix text")
	}
	if _, ok := FixText("MS-999"); ok {
		t.Fatal("an unknown rule has fix text")
	}
	if _, ok := FixText("x\nMS-001"); ok {
		t.Fatal("a lookup by a made-up key succeeded")
	}
}

func TestFixesDataIsChecked(t *testing.T) {
	bad := [][]byte{
		[]byte(`{"schema":"muster.fixes/2.0","version":"1","rules":{}}`),
		[]byte(`{"schema":"muster.fixes/1.0","rules":{}}`),
		[]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{"ms-1":"x"}}`),
		[]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{"MS-001":""}}`),
		[]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{"MS-001":"a\nb"}}`),
		[]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{"MS-001":"a\u202eb"}}`),
		[]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{},"extra":1}`),
	}
	for _, b := range bad {
		if _, err := parseFixes(b); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}

func TestFixesFollowTheirSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/fixes.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := fixesData.ReadFile("data/fixes.json")
	if err := schema.Validate(b); err != nil {
		t.Fatal(err)
	}
	if schema.Validate([]byte(`{"schema":"muster.fixes/1.0","version":"1","rules":{"ms-1":"x"}}`)) == nil {
		t.Fatal("a rule key that is not a rule ID passed the schema")
	}
}
