package saas

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

// The checks below back the tests of the same name in read_test.go,
// records_test.go and codec_test.go, which call them so that the property is
// tested for every vendor and every kind.

func isRefusal(err error) bool {
	var re *RefusedError
	return errors.As(err, &re) && errors.Is(err, ErrRefused)
}

func checkMalformedEveryKind(t *testing.T) {
	t.Helper()
	for _, k := range allKinds {
		v, _ := VendorOf(k)
		for name, data := range map[string]string{
			"utf-16":           "\xff\xfei\x00d\x00",
			"html":             "<!DOCTYPE html><html><body>Sign in</body></html>",
			"zip":              "PK\x03\x04rest",
			"empty":            "  \n",
			"json syntax":      `[{"id":`,
			"header twice":     "id,ID\n1,2\n",
			"duplicate member": `[{"id":"a","id":"b"}]`,
			"bad quoting":      "id,x\n\"a,b\n",
			"not an object":    `[1,2]`,
		} {
			_, _, err := readFor(v, accountFor(v), File{Name: "x", Kind: k, Data: []byte(data), ModTime: older})
			if !isRefusal(err) {
				t.Errorf("%s %s: %v", k, name, err)
			}
		}
	}
}

func checkLimitsEveryKind(t *testing.T) {
	t.Helper()
	var rows strings.Builder
	rows.WriteString("Id\n")
	for i := 0; i <= MaxRows; i++ {
		fmt.Fprintf(&rows, "%d\n", i)
	}
	cell := strings.Repeat("a", MaxString+1)
	for _, k := range allKinds {
		v, _ := VendorOf(k)
		_, _, err := readFor(v, accountFor(v), File{Name: "r.csv", Kind: k, Data: []byte(rows.String()), ModTime: older})
		if !isRefusal(err) || !strings.Contains(err.Error(), "more than 100000 rows") {
			t.Errorf("%s rows: %v", k, err)
		}
		_, _, err = readFor(v, accountFor(v), File{Name: "c.json", Kind: k, Data: []byte(`[{"id":"` + cell + `"}]`), ModTime: older})
		if !isRefusal(err) || !strings.Contains(err.Error(), "is over 65536 bytes") {
			t.Errorf("%s string: %v", k, err)
		}
		_, _, err = readFor(v, accountFor(v), File{Name: "c.csv", Kind: k, Data: []byte("id\n" + cell + "\n"), ModTime: older})
		if !isRefusal(err) || !strings.Contains(err.Error(), "65537 bytes; the limit is 65536") {
			t.Errorf("%s cell: %v", k, err)
		}
	}
	for _, vc := range vendorCases() {
		k := allKinds[0]
		for _, c := range allKinds {
			if v, _ := VendorOf(c); v == vc.vendor {
				k = c
			}
		}
		_, _, err := readFor(vc.vendor, vc.account, File{Name: "big", Kind: k, Data: make([]byte, MaxFileBytes+1), ModTime: older})
		if !isRefusal(err) || !strings.Contains(err.Error(), fmt.Sprintf("%d bytes; the limit is %d", MaxFileBytes+1, MaxFileBytes)) {
			t.Errorf("%s file size: %v", vc.name, err)
		}
		many := make([]File, MaxFiles+1)
		for i := range many {
			many[i] = file(k, fmt.Sprintf("id\n%d\n", i))
		}
		_, _, err = readFor(vc.vendor, vc.account, many...)
		if !isRefusal(err) || !strings.Contains(err.Error(), "33 files; the limit is 32") {
			t.Errorf("%s files: %v", vc.name, err)
		}
	}
}

func checkPartialEveryVendor(t *testing.T) {
	t.Helper()
	for _, vc := range vendorCases() {
		if _, _, err := readFor(vc.vendor, vc.account, vc.set("x")...); err != nil {
			t.Errorf("%s: a complete set was refused: %v", vc.name, err)
		}
		if vc.partial == nil {
			continue
		}
		_, _, err := readFor(vc.vendor, vc.account, vc.partial()...)
		if !isRefusal(err) || !strings.Contains(err.Error(), "partial") {
			t.Errorf("%s: a partial set was not refused: %v", vc.name, err)
			continue
		}
		imp, _, err := Read(vc.partial(), Options{Tenant: "acme", Vendor: vc.vendor, Account: vc.account, Now: now, Partial: true})
		if err != nil || !imp.Partial || !imp.Files[0].Partial {
			t.Errorf("%s: --partial: %v %+v", vc.name, err, imp)
		}
	}
}

func checkWrongKindEveryVendor(t *testing.T) {
	t.Helper()
	for _, vc := range vendorCases() {
		files, want := vc.wrongKind()
		imp, _ := mustRead(t, vc.vendor, vc.account, files...)
		if imp.Files[0].Rows != want {
			t.Errorf("%s: %d rows, want %d", vc.name, imp.Files[0].Rows, want)
		}
		got, flagged := 0, 0
		imp.Rows.each(func(w Where, _ any) {
			got++
			if len(w.Unreadable) > 0 {
				flagged++
			}
		})
		if got < want || flagged == 0 {
			t.Errorf("%s: %d typed rows (%d flagged), want %d: an element was dropped or not flagged", vc.name, got, flagged, want)
		}
	}
}

func checkOrderEveryVendor(t *testing.T) {
	t.Helper()
	for _, vc := range vendorCases() {
		files := vc.set("zz")
		rev := make([]File, len(files))
		for i, f := range files {
			rev[len(files)-1-i] = f
		}
		a, _ := mustRead(t, vc.vendor, vc.account, files...)
		b, _ := mustRead(t, vc.vendor, vc.account, rev...)
		if marshal(t, a) != marshal(t, b) {
			t.Errorf("%s: file order changed the import", vc.name)
		}
		if canonical(t, recordsOf(t, a)) != canonical(t, recordsOf(t, b)) {
			t.Errorf("%s: file order changed the records", vc.name)
		}
	}
}

func checkIDsStableEveryVendor(t *testing.T) {
	t.Helper()
	for _, vc := range vendorCases() {
		imp, _ := mustRead(t, vc.vendor, vc.account, vc.set("zz")...)
		first := recordsOf(t, imp)
		if len(first.Records) < 3 {
			t.Fatalf("%s: %d records", vc.name, len(first.Records))
		}
		again, _ := mustRead(t, vc.vendor, vc.account, vc.set("zz")...)
		if canonical(t, first) != canonical(t, recordsOf(t, again)) {
			t.Errorf("%s: the same import gave different records", vc.name)
		}
		other := *imp
		other.Tenant = "other"
		ids := map[string]bool{}
		for _, r := range first.Records {
			ids[string(r.RecordID())] = true
		}
		for _, r := range recordsOf(t, &other).Records {
			if ids[string(r.RecordID())] {
				t.Errorf("%s: a %s has the same ID in two tenants", vc.name, r.RecordKind())
			}
		}
	}
}

func checkKeepsOnlyReadFieldsEveryVendor(t *testing.T) {
	t.Helper()
	eng, key := testKey(t)
	secret := "ghp_" + strings.Repeat("Q", 36)
	plain := "hunter2" + strings.Repeat("x", 24)
	for _, vc := range vendorCases() {
		for _, s := range []string{secret, plain} {
			imp, _ := mustRead(t, vc.vendor, vc.account, vc.set(s)...)
			if strings.Contains(marshal(t, imp), s) {
				t.Errorf("%s: an unread value is in the import", vc.name)
			}
			out, _, err := Encode(imp, eng, key)
			if err != nil {
				t.Fatalf("%s: %v", vc.name, err)
			}
			zr, _ := gzip.NewReader(bytes.NewReader(out))
			var raw bytes.Buffer
			raw.ReadFrom(zr)
			if strings.Contains(raw.String(), s) {
				t.Errorf("%s: an unread value reached the stored file", vc.name)
			}
			for _, r := range recordsOf(t, imp).Records {
				if strings.Contains(marshal(t, r), s) {
					t.Errorf("%s: an unread value is in a %s record", vc.name, r.RecordKind())
				}
			}
		}
	}
}

func checkStoredEveryVendor(t *testing.T) {
	t.Helper()
	eng, key := testKey(t)
	sb, err := os.ReadFile("../../docs/architecture/formats/saas-import.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	for _, vc := range vendorCases() {
		imp, _ := mustRead(t, vc.vendor, vc.account, vc.set("zz")...)
		out, _, err := Encode(imp, eng, key)
		if err != nil {
			t.Fatalf("%s: %v", vc.name, err)
		}
		back, err := Decode(out)
		if err != nil {
			t.Fatalf("%s: %v", vc.name, err)
		}
		if marshal(t, imp) != marshal(t, back) {
			t.Errorf("%s: the round trip changed the import", vc.name)
		}
		if err := schema.Validate([]byte(marshal(t, imp))); err != nil {
			t.Errorf("%s: the stored form does not follow saas-import.schema.json: %v", vc.name, err)
		}
		if !strings.Contains(imp.FileName(), "-"+vc.vendor+"-") {
			t.Errorf("%s: %s", vc.name, imp.FileName())
		}
	}
}
