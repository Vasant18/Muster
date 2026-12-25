package schemacheck

import (
	"os"
	"path/filepath"
	"testing"
)

const doc = `{
 "$defs": {"id": {"type": "string", "pattern": "^a_[0-9]$"}},
 "type": "object", "additionalProperties": false, "required": ["id"],
 "properties": {
  "id": {"$ref": "#/$defs/id"},
  "n": {"type": "integer", "minimum": 0, "maximum": 9},
  "s": {"type": "string", "maxLength": 3, "format": "date"},
  "e": {"enum": ["x", "y"]},
  "o": {"oneOf": [{"type": "string"}, {"type": "integer"}]},
  "two": {"oneOf": [{"type": "integer"}, {"type": "number"}]},
  "m": {"type": "object", "additionalProperties": {"type": "string"}}
 }
}`

func TestValidate(t *testing.T) {
	s, err := Compile([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate([]byte(`{"id":"a_1","n":3,"e":"x","o":1,"m":{"k":"v"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`, `{"id":"b_1"}`, `{"id":"a_1","n":1.5}`, `{"id":"a_1","n":10}`, `{"id":"a_1","n":-1}`,
		`{"id":"a_1","s":"2026-01-01"}`, `{"id":"a_1","e":"z"}`, `{"id":"a_1","o":true}`,
		`{"id":"a_1","x":1}`, `{"id":"a_1","two":1}`, `{"id":"a_1","m":{"k":1}}`, `[]`,
	} {
		if s.Validate([]byte(bad)) == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestUnknownKeywordRefused(t *testing.T) {
	if _, err := Compile([]byte(`{"type":"string","if":{}}`)); err == nil {
		t.Fatal("unknown keyword compiled")
	}
}

func TestEveryFormatSchemaCompiles(t *testing.T) {
	files, _ := filepath.Glob("../../../docs/architecture/formats/*.schema.json")
	if len(files) < 9 {
		t.Fatalf("found %d schemas", len(files))
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(b); err != nil {
			t.Errorf("%s: %v", filepath.Base(f), err)
		}
	}
}
