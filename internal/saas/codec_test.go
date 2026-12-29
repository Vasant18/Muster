package saas

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func testKey(t *testing.T) (*redact.Engine, redact.Key) {
	t.Helper()
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	k, err := redact.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return eng, k
}

func sample(t *testing.T) *Import {
	t.Helper()
	imp, _ := msOK(t,
		file(EntraGrants, "Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope\ng1,c1,AllPrincipals,,"+graph+",Mail.Read Mail.Send\n"),
		file(EntraUsers, "Id,UserPrincipalName,AccountEnabled\nu1,a@acme.example,True\n"))
	return imp
}

func gz(t *testing.T, raw string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(raw))
	w.Close()
	return b.Bytes()
}

func TestStoredImportRoundTripAndSchema(t *testing.T) {
	checkStoredEveryVendor(t)
	eng, key := testKey(t)
	imp := sample(t)
	out, n, err := Encode(imp, eng, key)
	if err != nil || n != 0 {
		t.Fatalf("encode: %v, %d replaced", err, n)
	}
	back, err := Decode(out)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(imp)
	b, _ := json.Marshal(back)
	if string(a) != string(b) {
		t.Errorf("round trip changed the import:\n%s\n%s", a, b)
	}
	sb, err := os.ReadFile("../../docs/architecture/formats/saas-import.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(a); err != nil {
		t.Errorf("the stored form does not follow saas-import.schema.json: %v", err)
	}
	if !strings.HasSuffix(imp.FileName(), ".json.gz") || !strings.Contains(imp.FileName(), "-microsoft-") {
		t.Errorf("file name %q", imp.FileName())
	}
	if imp.FileName() != sample(t).FileName() {
		t.Error("the same set must give the same file name")
	}
}

func TestSaasImportKeepsOnlyReadFields(t *testing.T) {
	checkKeepsOnlyReadFieldsEveryVendor(t)
	eng, key := testKey(t)
	secret := "ghp_" + strings.Repeat("Z", 36)
	csv := "Id,AppId,DisplayName,client_secret\nsp1,app1,Tool " + secret + ",hunter2" + strings.Repeat("x", 20) + "\n"
	imp, _ := msOK(t, file(EntraServicePrincipals, csv))
	out, n, err := Encode(imp, eng, key)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Error("a token in a kept name was not replaced")
	}
	zr, _ := gzip.NewReader(bytes.NewReader(out))
	var raw bytes.Buffer
	raw.ReadFrom(zr)
	for _, leak := range []string{secret, "hunter2"} {
		if strings.Contains(raw.String(), leak) {
			t.Errorf("%q reached the stored file", leak)
		}
	}
	if !strings.Contains(raw.String(), "client_secret") {
		t.Error("the name of the unread column should be listed")
	}
}

func TestStoredImportRefusals(t *testing.T) {
	eng, key := testKey(t)
	good, _, err := Encode(sample(t), eng, key)
	if err != nil {
		t.Fatal(err)
	}
	zr, _ := gzip.NewReader(bytes.NewReader(good))
	var rawBuf bytes.Buffer
	rawBuf.ReadFrom(zr)
	raw := rawBuf.String()

	if _, err := Decode([]byte("not gzip")); !errors.Is(err, ErrStored) {
		t.Errorf("not gzip: %v", err)
	}
	if _, err := Decode(gz(t, "{")); !errors.Is(err, ErrStored) {
		t.Errorf("not JSON: %v", err)
	}
	newer := strings.Replace(raw, `"muster.saas-import/1.0"`, `"muster.saas-import/2.0"`, 1)
	if _, err := Decode(gz(t, newer)); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer major: %v", err)
	}
	other := strings.Replace(raw, `"muster.saas-import/1.0"`, `"muster.census/1.0"`, 1)
	if _, err := Decode(gz(t, other)); err == nil {
		t.Error("another kind of file was read as an import")
	}
	for name, mut := range map[string]string{
		"unknown field":   strings.Replace(raw, `"partial":false,"files"`, `"partial":false,"extra":1,"files"`, 1),
		"file index":      strings.Replace(raw, `"file":0`, `"file":9`, 1),
		"consent type":    strings.Replace(raw, `"AllPrincipals"`, `"Everyone"`, 1),
		"vendor":          strings.Replace(raw, `"vendor":"microsoft"`, `"vendor":"salesforce"`, 1),
		"tenant":          strings.Replace(raw, `"tenant":"acme"`, `"tenant":"A C M E"`, 1),
		"trailing":        raw + `{}`,
		"kind and vendor": strings.Replace(raw, `"kind":"entra-users"`, `"kind":"google-users"`, 1),
	} {
		if mut == raw {
			t.Fatalf("%s: the mutation did not change the file", name)
		}
		if _, err := Decode(gz(t, mut)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	bomb := bytes.Repeat([]byte{' '}, MaxStoredBytes+10)
	if _, err := Decode(gz(t, string(bomb))); !errors.Is(err, ErrStored) {
		t.Errorf("a file that inflates past the limit: %v", err)
	}
}
