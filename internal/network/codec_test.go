package network

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func sampleImport(t testing.TB) *Import {
	t.Helper()
	dns := dnsTSV(
		[6]string{epoch(10, 0, 1), "10.20.1.5", "api.anthropic.com", "NOERROR", "-", "300"},
		[6]string{epoch(10, 0, 9), "10.20.1.6", "api.openai.com", "NXDOMAIN", "-", "-"},
	)
	imp, _, err := Read([]File{textFile(ZeekDNS, dns)}, opts(t, "zeek:edge"))
	if err != nil {
		t.Fatal(err)
	}
	return imp
}

func TestNetworkImportSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/network-import.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	imp := sampleImport(t)
	enc, err := Encode(imp)
	if err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(bytes.NewReader(enc))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	if err := s.Validate(raw.Bytes()); err != nil {
		t.Fatalf("stored import breaks its schema: %v\n%s", err, raw.String())
	}
	back, err := Decode(enc)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := Encode(back)
	if !bytes.Equal(enc, again) {
		t.Fatal("decode then encode changed the import")
	}
}

func TestNetworkImportRecordsListVersion(t *testing.T) {
	imp := sampleImport(t)
	if imp.AIDomainsVersion == "" || imp.AIDomainsVersion != builtinList(t).Version {
		t.Fatalf("list version %q", imp.AIDomainsVersion)
	}
}

func TestNetworkImportDecodeRefuses(t *testing.T) {
	imp := sampleImport(t)
	enc, _ := Encode(imp)
	zr, _ := gzip.NewReader(bytes.NewReader(enc))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	mutate := func(from, to string) []byte {
		s := strings.Replace(raw.String(), from, to, 1)
		if s == raw.String() {
			t.Fatalf("no %q in stored import", from)
		}
		return gz(t, []byte(s))
	}
	cases := map[string][]byte{
		"major":        mutate(`"schema":"muster.network-import/1.0"`, `"schema":"muster.network-import/2.0"`),
		"unknown":      mutate(`"tenant":"acme"`, `"tenant":"acme","extra":1`),
		"tenant":       mutate(`"tenant":"acme"`, `"tenant":"Acme Corp"`),
		"not gzip":     []byte("{}"),
		"not json":     gz(t, []byte("nope")),
		"client index": mutate(`"client":0`, `"client":9`),
	}
	for name, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
	if _, err := Decode(gz(t, append(raw.Bytes(), []byte(`{"a":1}`)...))); err == nil {
		t.Error("trailing data decoded")
	}
}

func TestNetworkImportStoresOnlyAggregates(t *testing.T) {
	imp := sampleImport(t)
	enc, _ := Encode(imp)
	zr, _ := gzip.NewReader(bytes.NewReader(enc))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	for _, bad := range []string{"CK", "Cx1", "10.20.0.53"} {
		if strings.Contains(raw.String(), bad) {
			t.Errorf("stored import holds %q", bad)
		}
	}
}

func TestNetworkOverlapRefused(t *testing.T) {
	a := sampleImport(t)
	a.Window = &Window{Start: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC)}
	b := sampleImport(t)
	b.Files[0].SHA256 = strings.Repeat("a", 64)
	b.Window = &Window{Start: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)}
	_, err := b.CheckAgainst([]*Import{a})
	var re *RefusedError
	if !errors.As(err, &re) || re.Code != CodeOverlap {
		t.Fatalf("want overlap, got %v", err)
	}
	b.Window.Start = time.Date(2027, 1, 6, 12, 0, 0, 0, time.UTC)
	if _, err := b.CheckAgainst([]*Import{a}); err == nil {
		t.Fatal("a window starting inside the earlier one must still overlap")
	}
	b.Window.Start = time.Date(2027, 1, 7, 0, 0, 1, 0, time.UTC)
	a.Window.End = time.Date(2027, 1, 6, 0, 0, 0, 0, time.UTC)
	if rel, err := b.CheckAgainst([]*Import{a}); err != nil || rel != Fresh {
		t.Fatalf("separate windows: %v %v", rel, err)
	}
	other := sampleImport(t)
	other.Source = "zeek:other"
	other.Window = a.Window
	b.Window.Start = a.Window.Start
	if _, err := b.CheckAgainst([]*Import{other}); err != nil {
		t.Fatalf("another source must not clash: %v", err)
	}
}

func TestNetworkSameFilesAreNoOp(t *testing.T) {
	a := sampleImport(t)
	b := sampleImport(t)
	a.Window = &Window{Start: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 7, 0, 0, 0, 0, time.UTC)}
	b.Window = a.Window
	if rel, err := b.CheckAgainst([]*Import{a}); err != nil || rel != AlreadyImported {
		t.Fatalf("same files: %v %v", rel, err)
	}
}

func FuzzNetworkImportDecode(f *testing.F) {
	imp := sampleImport(f)
	enc, _ := Encode(imp)
	f.Add(enc)
	f.Add(gz(f, []byte(`{"schema":"muster.network-import/1.0"}`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := Decode(b)
		if err != nil {
			return
		}
		if _, err := json.Marshal(got); err != nil {
			t.Fatal(err)
		}
		if _, err := Encode(got); err != nil {
			t.Fatalf("decoded import does not encode: %v", err)
		}
	})
}
