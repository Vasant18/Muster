package catalog

import (
	"strings"
	"testing"
)

func TestPlainMeaning(t *testing.T) {
	if err := PlainError(); err != nil {
		t.Fatal(err)
	}
	if s, ok := PlainMeaning("MS-001"); !ok || s == "" {
		t.Fatal("MS-001 has no plain meaning")
	}
	if _, ok := PlainMeaning("MS-999"); ok {
		t.Fatal("an unknown rule has a meaning")
	}
}

func TestPlainMeaningsAreWords(t *testing.T) {
	jargon := []string{"MCP", "trifecta", "CEL", "JSON", "YAML", "TOML", "CVE", "OAuth", "regex", "OWASP", "MITRE", "MS-"}
	for rule, s := range plain {
		if !strings.HasSuffix(s, ".") {
			t.Errorf("%s: no full stop", rule)
		}
		for _, j := range jargon {
			if strings.Contains(s, j) {
				t.Errorf("%s: %q uses %q", rule, s, j)
			}
		}
	}
}

func TestPlainDataIsChecked(t *testing.T) {
	bad := [][]byte{
		[]byte(`{"schema":"muster.plain/2.0","version":"1","rules":{}}`),
		[]byte(`{"schema":"muster.plain/1.0","rules":{}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{"ms-1":"x"}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{"MS-001":""}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{"MS-001":"a\nb"}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{"MS-001":"a\u202eb"}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{"MS-001":"caf\u00e9."}}`),
		[]byte(`{"schema":"muster.plain/1.0","version":"1","rules":{},"extra":1}`),
	}
	for _, b := range bad {
		if _, err := parsePlain(b); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}
