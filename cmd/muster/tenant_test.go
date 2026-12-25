package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/tenant"
)

func (ta *testApp) tenantKey(t *testing.T) []byte {
	t.Helper()
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	k, err := tn.Key()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (ta *testApp) initAcme(t *testing.T) {
	t.Helper()
	if c := ta.do("tenant", "init", "acme", "--name", "Acme Example"); c != exitOK {
		t.Fatalf("init %d %s", c, ta.err.String())
	}
}

func (ta *testApp) kit(t *testing.T) string {
	t.Helper()
	out := filepath.Join(ta.dir, "kits")
	before, _ := filepath.Glob(filepath.Join(out, "kit-*"))
	if c := ta.do("tenant", "kit", "--out", out); c != exitOK {
		t.Fatalf("kit %d %s", c, ta.err.String())
	}
	after, _ := filepath.Glob(filepath.Join(out, "kit-*"))
	for _, d := range after {
		if !slices.Contains(before, d) {
			return d
		}
	}
	t.Fatal("no new kit")
	return ""
}

func TestKitContainsOnlyListed(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	bin := filepath.Dir(must(ta.exe()))
	for _, n := range []string{"muster-linux-amd64", "muster-windows-amd64.exe"} {
		os.WriteFile(filepath.Join(bin, n), []byte("release "+n), 0o755)
	}
	os.WriteFile(filepath.Join(bin, "muster-plan9-386"), []byte("not a release name"), 0o755)
	dir := ta.kit(t)
	if filepath.Base(dir) != "kit-acme-20270108T091244Z" {
		t.Fatalf("kit name %s", filepath.Base(dir))
	}
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"README.txt", "SHA256SUMS", "collect-unix.sh", "collect-windows.ps1", "collect.key", "muster-linux-amd64", "muster-windows-amd64.exe"}
	if !slices.Equal(names, want) {
		t.Fatalf("kit members %v, want %v", names, want)
	}
	if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("kit directory mode %v", fi.Mode())
	}
	key := ta.tenantKey(t)
	kb, _ := os.ReadFile(filepath.Join(dir, "collect.key"))
	if fi, _ := os.Lstat(filepath.Join(dir, "collect.key")); string(kb) != string(key) || fi.Mode().Perm() != 0o600 {
		t.Errorf("collect.key mode %v, same key %v", fi.Mode(), string(kb) == string(key))
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	for _, n := range want {
		if n == "SHA256SUMS" {
			continue
		}
		b, _ := os.ReadFile(filepath.Join(dir, n))
		d := sha256.Sum256(b)
		if !strings.Contains(string(sums), hex.EncodeToString(d[:])+"  "+n+"\n") {
			t.Errorf("SHA256SUMS has no line for %s", n)
		}
	}
	for _, n := range []string{"collect-unix.sh", "collect-windows.ps1"} {
		b, _ := os.ReadFile(filepath.Join(dir, n))
		src, _ := os.ReadFile(filepath.Join("..", "..", "scripts", n))
		if string(b) != string(src) {
			t.Errorf("%s differs from scripts/%s", n, n)
		}
	}
	readme, _ := os.ReadFile(filepath.Join(dir, "README.txt"))
	if !strings.Contains(string(readme), "collect --tenant acme") || !strings.Contains(string(readme), "Delete this directory") {
		t.Errorf("README:\n%s", readme)
	}
	keyLeaks(t, key, string(readme), ta.out.String(), ta.err.String())
}

func TestKitWithoutReleaseBinariesCarriesThisBuild(t *testing.T) {
	ta := newTestApp(t)
	ta.goos, ta.goarch = "darwin", "arm64"
	ta.initAcme(t)
	dir := ta.kit(t)
	b, err := os.ReadFile(filepath.Join(dir, "muster-darwin-arm64"))
	if err != nil || string(b) != "not really a binary" {
		t.Fatalf("%v %q", err, b)
	}
	ta.goos, ta.goarch = "plan9", "386"
	if c := ta.do("tenant", "kit", "--out", filepath.Join(ta.dir, "k2")); c != exitRefused {
		t.Fatalf("a build with no release name made a kit: %d", c)
	}
}

func must(s string, err error) string {
	if err != nil {
		panic(err)
	}
	return s
}

// TestRotateKey: after a rotation, a bundle made with the old key before it
// still imports, one made with the old key after it is refused, and the new
// kit's key works.
func TestRotateKey(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	oldKit := ta.kit(t)
	oldID := tenant.KeyID(ta.tenantKey(t))
	collect := func(kit, out string, at time.Time) string {
		ta.clock = clock.Fixed{T: at}
		if c := ta.do("collect", "--home", home, "--out", out, "--key", filepath.Join(kit, "collect.key")); c != exitOK {
			t.Fatalf("collect %d %s", c, ta.err.String())
		}
		return onlyBundle(t, out)
	}
	before := collect(oldKit, filepath.Join(ta.dir, "b1"), t0)
	ta.clock = clock.Fixed{T: t0.Add(time.Hour)}
	ta.out.Reset()
	if c := ta.do("tenant", "rotate-key"); c != exitOK {
		t.Fatalf("rotate %d %s", c, ta.err.String())
	}
	newID := strings.TrimSpace(strings.TrimPrefix(ta.out.String(), "collection key "))
	if newID == oldID || newID != tenant.KeyID(ta.tenantKey(t)) {
		t.Fatalf("new key id %q old %q", newID, oldID)
	}
	h, _ := ta.home()
	tn, _ := h.Open("acme")
	if m, err := tn.Mode("keys/collection.key." + oldID); err != nil || m.Perm() != 0o400 {
		t.Errorf("old key kept with mode %v %v", m, err)
	}
	if m, err := tn.Mode("keys/rotations.log"); err != nil || m.Perm() != 0o600 {
		t.Errorf("rotations.log mode %v %v", m, err)
	}
	tn.Close()
	h.Close()
	after := collect(oldKit, filepath.Join(ta.dir, "b2"), t0.Add(2*time.Hour))
	if c := ta.do("import", after); c != exitRefused || !strings.Contains(ta.err.String(), "rotated-key") {
		t.Fatalf("old key after rotation: exit %d %s", c, ta.err.String())
	}
	if c := ta.do("import", before); c != exitOK {
		t.Fatalf("old key before rotation: exit %d %s", c, ta.err.String())
	}
	newKit := ta.kit(t)
	fresh := collect(newKit, filepath.Join(ta.dir, "b3"), t0.Add(3*time.Hour))
	if c := ta.do("import", fresh); c != exitOK {
		t.Fatalf("new key: exit %d %s", c, ta.err.String())
	}
}

func TestImportRefusals(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	out := filepath.Join(ta.dir, "out")
	if c := ta.do("collect", "--home", home, "--out", out, "--tenant", "other"); c != exitOK {
		t.Fatal(ta.err.String())
	}
	if c := ta.do("import", onlyBundle(t, out)); c != exitRefused || !strings.Contains(ta.err.String(), "wrong-tenant") {
		t.Fatalf("another tenant's bundle: %d %s", c, ta.err.String())
	}
	b := onlyBundle(t, out)
	data, _ := os.ReadFile(b)
	data[len(data)/2] ^= 1
	os.WriteFile(b, data, 0o600)
	if c := ta.do("import", b); c != exitRefused {
		t.Fatalf("a changed bundle: %d", c)
	}
	if c := ta.do("import"); c != exitUsage {
		t.Fatalf("no bundle: %d", c)
	}
}

// keyLeaks fails if the key, raw or in hex, is in any of the texts.
func keyLeaks(t *testing.T, key []byte, texts ...string) {
	t.Helper()
	h := hex.EncodeToString(key)
	for _, s := range texts {
		if strings.Contains(s, string(key)) || strings.Contains(s, h[:16]) || strings.Contains(strings.ToLower(s), h[16:32]) {
			t.Error("the collection key is in the output")
		}
	}
}

// TestCLINoKeyOnArgv: no flag or variable takes a key itself. A key put
// where a path belongs is refused and never echoed, and the tenant commands
// never print the key.
func TestCLINoKeyOnArgv(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	key := ta.tenantKey(t)
	ta.kit(t)
	ta.do("tenant", "rotate-key")
	keyLeaks(t, key, ta.out.String(), ta.err.String())
	keyLeaks(t, ta.tenantKey(t), ta.out.String(), ta.err.String())

	hexKey := hex.EncodeToString(key)
	for _, args := range [][]string{
		{"collect", "--key", hexKey, "--home", ta.dir, "--out", ta.dir},
		{"collect", "--key=" + hexKey, "--home", ta.dir, "--out", ta.dir},
		{"collect", "--key-hex", hexKey},
		{"collect", "--secret", hexKey},
		{"tenant", "kit", "--key", hexKey},
		{"import", "--key", hexKey, "x.muster.tgz"},
	} {
		ta.out.Reset()
		ta.err.Reset()
		c := ta.do(args...)
		if c == exitOK {
			t.Errorf("%v: accepted", args[:2])
		}
		if strings.Contains(ta.out.String()+ta.err.String(), hexKey[:16]) {
			t.Errorf("%v: the value was echoed", args[:2])
		}
	}
	ta.env["MUSTER_COLLECT_KEY"] = hexKey
	ta.out.Reset()
	ta.err.Reset()
	if c := ta.do("collect", "--home", ta.dir, "--out", ta.dir); c != exitRefused {
		t.Errorf("a key in MUSTER_COLLECT_KEY: exit %d", c)
	}
	if strings.Contains(ta.out.String()+ta.err.String(), hexKey[:16]) {
		t.Error("MUSTER_COLLECT_KEY was echoed")
	}
	for _, c := range commands() {
		if strings.Contains(c.usage, "--key ") && !strings.Contains(c.usage, "--key FILE") {
			t.Errorf("%s takes a key that is not a file", c.name)
		}
	}
}
