package cloud

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
)

var (
	now   = time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	older = now.Add(-48 * time.Hour)
)

// secretValue is a token-shaped value built at run time.
func secretValue() string { return "ghp_" + strings.Repeat("aB3dE5gH7j", 3) + "k9LmN1" }

func testKey(t testing.TB) redact.Key {
	t.Helper()
	k, err := redact.NewKey([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func testEngine(t testing.TB) *redact.Engine {
	t.Helper()
	e, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func testCatalog(t testing.TB) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func opts(t testing.TB, p Provider, account string) Options {
	t.Helper()
	return Options{Tenant: "acme", Provider: p, Account: account, Now: now, Catalog: testCatalog(t), Engine: testEngine(t), Key: testKey(t)}
}

// fixture reads testdata/<dir>/<kind>.json with @SECRET@ replaced.
func fixture(t testing.TB, dir string, k Kind) File {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", dir, string(k)+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return File{Name: string(k) + ".json", Kind: k, Data: []byte(strings.ReplaceAll(string(b), "@SECRET@", secretValue())), ModTime: older}
}

func fixtures(t testing.TB, dir string, kinds ...Kind) []File {
	var out []File
	for _, k := range kinds {
		out = append(out, fixture(t, dir, k))
	}
	return out
}

func file(k Kind, text string) File {
	return File{Name: string(k) + ".json", Kind: k, Data: []byte(text), ModTime: older}
}

// replace returns files with one kind's text changed; the old text must be there.
func replace(t testing.TB, files []File, k Kind, from, to string) []File {
	t.Helper()
	out := append([]File(nil), files...)
	for i, f := range out {
		if f.Kind == k {
			if !strings.Contains(string(f.Data), from) {
				t.Fatalf("%s has no %q", k, from)
			}
			out[i].Data = []byte(strings.ReplaceAll(string(f.Data), from, to))
			return out
		}
	}
	t.Fatalf("no %s file", k)
	return nil
}

func without(files []File, kinds ...Kind) []File {
	var out []File
outer:
	for _, f := range files {
		for _, k := range kinds {
			if f.Kind == k {
				continue outer
			}
		}
		out = append(out, f)
	}
	return out
}

func refusedWith(t testing.TB, err error, code string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || !errors.Is(err, ErrRefused) {
		t.Fatalf("want a refusal with %q, got %v", code, err)
	}
	if re.Code != code || !strings.Contains(err.Error(), code) {
		t.Fatalf("want %q, got %v", code, err)
	}
}

func readOK(t testing.TB, files []File, o Options) (*Import, []string) {
	t.Helper()
	imp, notices, err := Read(files, o)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

func equalImports(a, b *Import) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func roundTrip(t testing.TB, imp *Import) (*Import, error) {
	gz, _, err := Encode(imp, testEngine(t), testKey(t))
	if err != nil {
		return nil, err
	}
	return Decode(gz)
}
