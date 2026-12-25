package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
)

// ErrRecord is returned for a record that cannot be decoded. Its messages
// never repeat input bytes: a hostile file could otherwise put text in a log.
var ErrRecord = errors.New("model: record does not match the census schema")

// DecodeRecord reads one record, choosing its type by "kind". Unknown fields,
// a wrong ID prefix and an unknown kind are refused.
func DecodeRecord(b []byte) (Record, error) {
	var head struct {
		Kind Kind `json:"kind"`
		ID   ID   `json:"id"`
	}
	if err := json.Unmarshal(b, &head); err != nil {
		return nil, ErrRecord
	}
	r := New(head.Kind)
	if r == nil {
		return nil, fmt.Errorf("%w: unknown kind", ErrRecord)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(r); err != nil {
		return nil, fmt.Errorf("%w: %s fields", ErrRecord, head.Kind)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data", ErrRecord)
	}
	if head.ID.Kind() != head.Kind {
		return nil, fmt.Errorf("%w: %s id", ErrRecord, head.Kind)
	}
	return r, nil
}

// volatile fields change from one collection to the next without the thing
// itself changing, so they stay out of the record hash. Evidence sources are
// content-addressed: one edit to a shared config file would otherwise change
// every record learned from it.
var volatile = []string{"hash", "first_seen", "last_seen", "collected_at", "seen_running"}

// RecordHash is the SHA-256 (hex) of the record's canonical JSON without the
// volatile fields: keys sorted, no insignificant whitespace, numbers as written.
func RecordHash(r Record) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return "", err
	}
	for _, k := range volatile {
		delete(m, k)
	}
	if ev, ok := m["evidence"].([]any); ok {
		for _, e := range ev {
			if em, ok := e.(map[string]any); ok {
				delete(em, "source")
			}
		}
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return "", err
	}
	sum := sha256.Sum256(bytes.TrimSuffix(out.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:]), nil
}

// SetHash computes and stores the record hash.
func SetHash(r Record) error {
	h, err := RecordHash(r)
	if err != nil {
		return err
	}
	r.Rec().Hash = h
	return nil
}

// Schema is a parsed schema string: "muster.<kind>/<major>.<minor>".
type Schema struct {
	Kind         string
	Major, Minor int
}

func (s Schema) String() string {
	return "muster." + s.Kind + "/" + strconv.Itoa(s.Major) + "." + strconv.Itoa(s.Minor)
}

var schemaPattern = regexp.MustCompile(`^muster\.([a-z][a-z-]{0,30})/(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$`)

// ErrSchema is returned for a schema string that is malformed or names
// another kind. ErrNewerSchema is returned when the major version is newer
// than this build reads; the command maps it to exit code 3.
var (
	ErrSchema      = errors.New("model: not a Muster schema string")
	ErrNewerSchema = errors.New("model: newer schema")
)

// ParseSchema parses a schema string.
func ParseSchema(s string) (Schema, error) {
	m := schemaPattern.FindStringSubmatch(s)
	if m == nil {
		return Schema{}, ErrSchema
	}
	major, _ := strconv.Atoi(m[2])
	minor, _ := strconv.Atoi(m[3])
	return Schema{Kind: m[1], Major: major, Minor: minor}, nil
}

// NewerSchemaError says a file was written by a newer Muster.
type NewerSchemaError struct {
	Kind  string
	Major int
}

func (e *NewerSchemaError) Error() string {
	return fmt.Sprintf("this %s was written by a newer Muster (schema %d.x); upgrade Muster to read it", e.Kind, e.Major)
}

func (e *NewerSchemaError) Unwrap() error { return ErrNewerSchema }

// CheckSchema accepts s when it names kind with a major version this build
// reads (1..major). A newer minor is accepted: minors only add optional fields.
func CheckSchema(s, kind string, major int) (Schema, error) {
	sc, err := ParseSchema(s)
	if err != nil {
		return Schema{}, err
	}
	if sc.Kind != kind {
		return Schema{}, fmt.Errorf("%w: expected a %s", ErrSchema, kind)
	}
	if sc.Major > major {
		return Schema{}, &NewerSchemaError{Kind: kind, Major: sc.Major}
	}
	if sc.Major < 1 {
		return Schema{}, fmt.Errorf("%w: major 0", ErrSchema)
	}
	return sc, nil
}
