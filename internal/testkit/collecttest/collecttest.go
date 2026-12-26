// Package collecttest holds what every collector's tests share: building a
// bundle input from bytes, and checking that what a collector returned is
// well formed and carries no file text outside model.Text. It is imported by
// tests only.
package collecttest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"regexp"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// Tenant is the tenant slug the helpers use.
const Tenant = "acme"

// Host is the host ID the helpers use.
var Host = model.HostID(Tenant, "host-a")

// Spec describes one bundle file for Input.
type Spec struct {
	Path, Kind, Scope, User, Project string
	Siblings                         []string
	Metadata                         bool
	Mode                             string
	JSONKeys                         []string
}

// Input builds the collector input for a file with the given bytes.
func Input(t testing.TB, s Spec, body []byte) collect.Input {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append([]byte(s.Path), body...))
	return collect.Input{Tenant: Tenant, Host: Host, Text: body, Catalog: cat, File: collect.File{
		Path: model.T(s.Path), Kind: s.Kind, Scope: s.Scope, User: model.T(s.User), Project: model.T(s.Project),
		SHA256: hex.EncodeToString(h[:]), Size: int64(len(body)), Mode: s.Mode, Metadata: s.Metadata,
		JSONKeys: model.Texts(s.JSONKeys...), Siblings: model.Texts(s.Siblings...)}}
}

// Relate gives every input the others as its related files.
func Relate(ins []collect.Input) {
	for i := range ins {
		ins[i].Related = nil
		for j := range ins {
			if i != j {
				ins[i].Related = append(ins[i].Related, ins[j])
			}
		}
	}
}

// plain is what a string field that is not model.Text may hold: names of
// constants, digests, dates and IDs. File text never fits (spaces, quotes,
// angle brackets, control characters).
var plain = regexp.MustCompile(`^[A-Za-z0-9_.:/#@+=,-]{0,200}$`)

var (
	textType = reflect.TypeOf(model.Text{})
	idType   = reflect.TypeOf(model.ID(""))
	timeType = reflect.TypeOf(time.Time{})
)

// Check fails the test when a record or note is malformed: an invalid ID, a
// record that does not survive its own JSON, or a plain string field that
// holds anything but a constant-looking value. Anything a file wrote must be
// in a model.Text, which every output sanitises.
func Check(t testing.TB, recs []model.Record, notes []model.Note) {
	t.Helper()
	for _, r := range recs {
		if r == nil {
			t.Error("nil record")
			continue
		}
		id := r.RecordID()
		if !id.Valid() || id.Kind() != r.RecordKind() {
			t.Errorf("bad id %q for %s", id, r.RecordKind())
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Errorf("%s does not marshal: %v", id, err)
			continue
		}
		if _, err := model.DecodeRecord(b); err != nil {
			t.Errorf("%s does not decode: %v", id, err)
		}
		walk(t, reflect.ValueOf(r), string(r.RecordKind()))
	}
	for i := range notes {
		walk(t, reflect.ValueOf(notes[i]), "note")
	}
}

func walk(t testing.TB, v reflect.Value, at string) {
	t.Helper()
	switch v.Type() {
	case textType, timeType:
		return
	case idType:
		if s := v.String(); s != "" && !model.ID(s).Valid() {
			t.Errorf("%s: bad id value", at)
		}
		return
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			walk(t, v.Elem(), at)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			walk(t, v.Field(i), at+"."+v.Type().Field(i).Name)
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			walk(t, v.Index(i), at)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			walk(t, k, at+".key")
			walk(t, v.MapIndex(k), at)
		}
	case reflect.String:
		if s := v.String(); !plain.MatchString(s) {
			t.Errorf("%s holds text that is not a constant: %d bytes", at, len(s))
		}
	}
}
