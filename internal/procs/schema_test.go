package procs

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func recordSchema(t *testing.T) *schemacheck.Schema {
	t.Helper()
	b, err := os.ReadFile("../../docs/architecture/formats/process-record.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestJSONFixturesMatchTheSchema(t *testing.T) {
	s := recordSchema(t)
	raw, err := os.ReadFile("testdata/windows.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		n++
		if err := s.Validate(line); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
	if n != 4 {
		t.Fatalf("%d lines", n)
	}
}

// What the schema accepts and the reader accepts agree on the fields they both state.
func TestSchemaAndReaderAgreeOnTheFields(t *testing.T) {
	s := recordSchema(t)
	for line, want := range map[string]bool{
		`{"pid":1,"exe":"/x"}`:                                          true,
		`{"pid":4294967295,"args":["x"]}`:                               true,
		`{"pid":1,"user":null,"exe":"/x","k":1}`:                        true,
		`{"pid":0,"exe":"/x"}`:                                          false,
		`{"pid":4294967296,"exe":"/x"}`:                                 false,
		`{"pid":"1","exe":"/x"}`:                                        false,
		`{"pid":1.5,"exe":"/x"}`:                                        false,
		`{"exe":"/x"}`:                                                  false,
		`{"pid":1,"user":"","exe":"/x"}`:                                false,
		`{"pid":1,"user":"` + strings.Repeat("u", 65) + `","exe":"/x"}`: false,
		`{"pid":1,"args":"x"}`:                                          false,
		`{"pid":1,"args":[1]}`:                                          false,
	} {
		schemaOK := s.Validate([]byte(line)) == nil
		readerOK := len(Parse([]byte(line+"\n")).Entries) == 1
		if schemaOK != want || (want && !readerOK) || (!schemaOK && readerOK) {
			t.Errorf("%s: schema %v reader %v want %v", line, schemaOK, readerOK, want)
		}
	}
}
