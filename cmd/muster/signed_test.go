package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/seal"
)

// signedKit makes a kit with --signed and returns its directory.
func (ta *testApp) signedKit(t *testing.T) string {
	t.Helper()
	out := filepath.Join(ta.dir, "signed-kits")
	before, _ := filepath.Glob(filepath.Join(out, "kit-*"))
	// A kit's folder is named for the second it was made.
	was := ta.clock
	ta.clock = clock.Fixed{T: t0.Add(-time.Duration(len(before)+1) * time.Minute)}
	c := ta.do("tenant", "kit", "--signed", "--out", out)
	ta.clock = was
	if c != exitOK {
		t.Fatalf("kit --signed %d %s", c, ta.err.String())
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

func (ta *testApp) at(tm time.Time) { ta.clock = clock.Fixed{T: tm} }

func firstOf(t *testing.T, dir, pattern string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(dir, pattern))
	if len(m) != 1 {
		t.Fatalf("%s in %s: %v", pattern, dir, m)
	}
	return m[0]
}

// collectSealed collects the fixture home with a signed kit's files.
func (ta *testApp) collectSealed(t *testing.T, home, kit, out string, tm time.Time, extra ...string) string {
	t.Helper()
	ta.at(tm)
	args := append([]string{"collect", "--home", home, "--out", out, "--key", filepath.Join(kit, "collect.key"),
		"--seal-to", filepath.Join(kit, "bundle-recipient.pub"), "--sign-key", filepath.Join(kit, "bundle-signing.key")}, extra...)
	if c := ta.do(args...); c != exitOK {
		t.Fatalf("collect %d %s", c, ta.err.String())
	}
	return firstOf(t, out, "*.muster.sealed")
}

func (ta *testApp) collectPlain(t *testing.T, home, kit, out string, tm time.Time) string {
	t.Helper()
	ta.at(tm)
	if c := ta.do("collect", "--home", home, "--out", out, "--key", filepath.Join(kit, "collect.key")); c != exitOK {
		t.Fatalf("collect %d %s", c, ta.err.String())
	}
	return firstOf(t, out, "*.muster.tgz")
}

func (ta *testApp) storedBundles(t *testing.T, slug string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(ta.env["MUSTER_HOME"], "tenants", slug, "bundles", "hst_*", "*.muster.tgz"))
	return m
}

func (ta *testApp) tenantFile(slug, name string) string {
	return filepath.Join(ta.env["MUSTER_HOME"], "tenants", slug, name)
}

func (ta *testApp) importAt(tm time.Time, args ...string) int {
	ta.at(tm)
	ta.out.Reset()
	ta.err.Reset()
	return ta.do(append([]string{"import"}, args...)...)
}

func (ta *testApp) requireSigned(t *testing.T, slug string) {
	t.Helper()
	ta.mspSettings(t, slug, "require_signed_bundles", true)
}

func loadKitKeys(t *testing.T, kit string) (*sign.PrivateKey, *kem.PublicKey) {
	t.Helper()
	sk, err := os.ReadFile(filepath.Join(kit, "bundle-signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := seal.ParseKitSigning(sk)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := os.ReadFile(filepath.Join(kit, "bundle-recipient.pub"))
	if err != nil {
		t.Fatal(err)
	}
	to, err := seal.ParseRecipientPublic(rk)
	if err != nil {
		t.Fatal(err)
	}
	return signer, to
}

// sealFile seals the bytes of a plain bundle by hand and writes the result
// under the sealed name of the plain one, with no .sha256 file.
func sealFile(t *testing.T, dir, plainPath string, p seal.Params) string {
	t.Helper()
	plain, err := os.ReadFile(plainPath)
	if err != nil {
		t.Fatal(err)
	}
	data, err := seal.Seal(plain, p)
	if err != nil {
		t.Fatal(err)
	}
	return putSealed(t, dir, strings.TrimSuffix(filepath.Base(plainPath), ".muster.tgz")+".muster.sealed", data)
}

func putSealed(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSealedRoundTripImports(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	plain := ta.collectPlain(t, home, kit, filepath.Join(ta.dir, "plain"), t0)
	out := filepath.Join(ta.dir, "sealed")
	sealed := ta.collectSealed(t, home, kit, out, t0)

	if got := filepath.Base(sealed); got != strings.TrimSuffix(filepath.Base(plain), ".muster.tgz")+".muster.sealed" {
		t.Errorf("sealed name %s", got)
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*.muster.tgz*")); len(m) != 0 {
		t.Errorf("collect also left a plain bundle: %v", m)
	}
	data, _ := os.ReadFile(sealed)
	if d := sha256.Sum256(data); !strings.Contains(ta.out.String(), hex.EncodeToString(d[:])) {
		t.Errorf("collect did not print the digest of the sealed file: %s", ta.out.String())
	}
	side, err := os.ReadFile(sealed + ".sha256")
	if err != nil || !bytes.Equal(side, bundle.Sidecar(hex.EncodeToString(func() []byte { d := sha256.Sum256(data); return d[:] }()), filepath.Base(sealed))) {
		t.Errorf("the .sha256 file beside the sealed bundle: %q %v", side, err)
	}
	if fi, _ := os.Stat(sealed); fi.Mode().Perm() != 0o600 {
		t.Errorf("sealed bundle mode %v", fi.Mode())
	}

	if c := ta.importAt(t0.Add(time.Hour), sealed); c != exitOK {
		t.Fatalf("import %d %s", c, ta.err.String())
	}
	stored := ta.storedBundles(t, "acme")
	if len(stored) != 1 || !strings.HasSuffix(stored[0], ".muster.tgz") {
		t.Fatalf("stored %v", stored)
	}
	a, _ := os.ReadFile(stored[0])
	b, _ := os.ReadFile(plain)
	if !bytes.Equal(a, b) {
		t.Error("the bundle stored from a sealed one is not byte for byte the bundle collect makes without sealing")
	}
	if !strings.Contains(ta.out.String(), "signed by ") {
		t.Errorf("the output does not name the signer: %s", ta.out.String())
	}
	if c := ta.do("census"); c != exitOK && c != exitFindings {
		t.Errorf("census %d %s", c, ta.err.String())
	}
}

func TestPlainBundlesStillImportWhenSigningIsNotRequired(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t) // a tenant that has the keys, and does not require them
	bin := ta.collectPlain(t, home, kit, filepath.Join(ta.dir, "plain"), t0)
	if c := ta.importAt(t0, bin); c != exitOK {
		t.Fatalf("binary bundle %d %s", c, ta.err.String())
	}
	script := scriptBundleOf(t, ta, "~bob/.claude.json", "claude-code/state", "{}\n")
	if c := ta.importAt(t0, script); c != exitOK {
		t.Fatalf("script bundle %d %s", c, ta.err.String())
	}
	if len(ta.storedBundles(t, "acme")) != 2 {
		t.Errorf("stored %v", ta.storedBundles(t, "acme"))
	}
	// The same for a tenant made before sealed bundles existed.
	old := newTestApp(t)
	old.initAcme(t)
	if c := old.importAt(t0, scriptBundleOf(t, old, "~bob/.claude.json", "claude-code/state", "{}\n")); c != exitOK {
		t.Fatalf("a tenant with no keys: %d %s", c, old.err.String())
	}
}

func TestRequireSignedRefusesEveryBadBundle(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	ta.requireSigned(t, "acme")
	plain := ta.collectPlain(t, home, kit, filepath.Join(ta.dir, "plain"), t0)
	signer, to := loadKitKeys(t, kit)
	params := func(m func(*seal.Params)) seal.Params {
		q := seal.Params{Tenant: "acme", Signer: signer, To: to, At: t0}
		if m != nil {
			m(&q)
		}
		return q
	}
	stranger, _ := sign.Generate(suite.MLDSA65Ed25519)
	elsewhere, _ := kem.Generate(suite.XWing)
	weakSig, _ := sign.Generate(suite.Ed25519)
	weakKEM, _ := kem.Generate(suite.X25519)
	all := suite.Policy{Sigs: []suite.Sig{suite.Ed25519, suite.MLDSA65Ed25519}, KEMs: []suite.KEM{suite.X25519, suite.XWing}, AEADs: []suite.AEAD{suite.AES256GCMStream}}
	good := sealFile(t, filepath.Join(ta.dir, "good"), plain, params(nil))
	goodBytes, _ := os.ReadFile(good)
	hdr, err := seal.ParseHeader(goodBytes)
	if err != nil {
		t.Fatal(err)
	}

	tamper := func(at int) func(string) string {
		return func(dir string) string {
			b := bytes.Clone(goodBytes)
			b[at] ^= 0x01
			return putSealed(t, dir, filepath.Base(good), b)
		}
	}
	cases := []struct {
		name string
		make func(dir string) string
		want string
	}{
		{"a plain bundle", func(string) string { return plain }, "unsigned"},
		{"a bundle a collection script wrote", func(string) string {
			return scriptBundleOf(t, ta, "~bob/.claude.json", "claude-code/state", "{}\n")
		}, "unsigned"},
		{"a signer the tenant does not know", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.Signer = stranger }))
		}, "unknown-signer"},
		{"a recipient key the tenant does not have", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.To = elsewhere.Public() }))
		}, "unknown-recipient"},
		{"another tenant's bundle", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.Tenant = "other" }))
		}, "wrong-tenant"},
		{"an older signature scheme", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.Signer, q.Policy = weakSig, all }))
		}, "downgrade"},
		{"an older key wrapping", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.To, q.Policy = weakKEM.Public(), all }))
		}, "downgrade"},
		{"a changed signature", tamper(hdr.SigOffset() + 10), "bad-signature"},
		{"a changed header", tamper(40), "bad-signature"},
		{"a changed ciphertext", tamper(len(goodBytes) - 20), "tampered"},
		{"a bundle sealed before it was collected", func(d string) string {
			return sealFile(t, d, plain, params(func(q *seal.Params) { q.At = t0.Add(-time.Hour) }))
		}, "bad-time"},
		{"a truncated bundle", func(d string) string {
			return putSealed(t, d, filepath.Base(good), goodBytes[:len(goodBytes)-100])
		}, "tampered"},
		{"a bundle with bytes after it", func(d string) string {
			return putSealed(t, d, filepath.Base(good), append(bytes.Clone(goodBytes), 0))
		}, "tampered"},
		{"a name that is not the manifest's time", func(d string) string {
			return putSealed(t, d, "acme-alice-mbp-20260101T000000Z.muster.sealed", goodBytes)
		}, "name-mismatch"},
		{"a name that is not a bundle name", func(d string) string {
			return putSealed(t, d, "report.muster.sealed", goodBytes)
		}, "bad-name"},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := c.make(filepath.Join(ta.dir, "case", strings.Repeat("x", i+1)))
			if code := ta.importAt(t0.Add(time.Hour), path); code != exitRefused || !strings.Contains(ta.err.String(), "refused: "+c.want) {
				t.Fatalf("exit %d, want refusal %q: %s", code, c.want, ta.err.String())
			}
			if n := len(ta.storedBundles(t, "acme")); n != 0 {
				t.Errorf("%d bundles stored", n)
			}
			if strings.Contains(ta.err.String()+ta.out.String(), "other") && c.want == "wrong-tenant" {
				t.Errorf("another tenant's name reached the output: %s", ta.err.String())
			}
		})
	}
	// And the bundle that was good all along is accepted.
	if code := ta.importAt(t0.Add(time.Hour), good); code != exitOK {
		t.Fatalf("the good bundle: %d %s", code, ta.err.String())
	}
}

func TestClaimsSignedAndFailsIsAlwaysRefused(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	plain := ta.collectPlain(t, home, kit, filepath.Join(ta.dir, "plain"), t0)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "sealed"), t0)
	data, _ := os.ReadFile(sealed)
	for _, at := range []int{20, 100, len(data) / 2, len(data) - 1} {
		b := bytes.Clone(data)
		b[at] ^= 0x10
		path := putSealed(t, filepath.Join(ta.dir, "bad", string(rune('a'+at%20))), filepath.Base(sealed), b)
		if c := ta.importAt(t0.Add(time.Hour), path); c != exitRefused {
			t.Errorf("a changed byte %d: exit %d", at, c)
		}
	}
	renamed := putSealed(t, filepath.Join(ta.dir, "renamed"), filepath.Base(sealed), mustRead(t, plain))
	if c := ta.importAt(t0.Add(time.Hour), renamed); c != exitRefused || !strings.Contains(ta.err.String(), "sealed-malformed") {
		t.Errorf("a plain bundle under a sealed name: %d %s", c, ta.err.String())
	}
	stranger, _ := sign.Generate(suite.MLDSA65Ed25519)
	_, to := loadKitKeys(t, kit)
	path := sealFile(t, filepath.Join(ta.dir, "stranger"), plain, seal.Params{Tenant: "acme", Signer: stranger, To: to, At: t0})
	if c := ta.importAt(t0.Add(time.Hour), path); c != exitRefused || !strings.Contains(ta.err.String(), "unknown-signer") {
		t.Errorf("an unknown signer when signing is not required: %d %s", c, ta.err.String())
	}
	if n := len(ta.storedBundles(t, "acme")); n != 0 {
		t.Errorf("%d bundles stored", n)
	}
	// The plain bundle of the same host still imports, and then so does the sealed one.
	if c := ta.importAt(t0.Add(time.Hour), plain); c != exitOK {
		t.Errorf("plain: %d %s", c, ta.err.String())
	}
}

func TestEveryRegionTamperAtImportIsRefusedAndStoresNothing(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	ta.requireSigned(t, "acme")
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "sealed"), t0)
	data, _ := os.ReadFile(sealed)
	h, err := seal.ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	var positions []int
	for i := 0; i < 70; i++ {
		positions = append(positions, i)
	}
	for i := 70; i < len(data); i += max(1, len(data)/150) {
		positions = append(positions, i)
	}
	positions = append(positions, len(data)-1, len(data)-2, h.SigOffset(), h.CipherOffset()-1, h.CipherOffset())
	for _, at := range positions {
		b := bytes.Clone(data)
		b[at] ^= 0x01
		path := putSealed(t, filepath.Join(ta.dir, "t", "d"), filepath.Base(sealed), b)
		if c := ta.importAt(t0.Add(time.Hour), path); c != exitRefused {
			t.Fatalf("a changed bit at byte %d of %d: exit %d %s", at, len(data), c, ta.err.String())
		}
		os.Remove(path)
	}
	if n := len(ta.storedBundles(t, "acme")); n != 0 {
		t.Errorf("%d bundles stored", n)
	}
}

func TestSealedBombRefused(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	signer, to := loadKitKeys(t, kit)
	m := bundle.Manifest{Tenant: "acme", BundleKind: "host", Collector: bundle.Collector{Kind: "binary", Version: model.T("1"), Catalog: model.T("1"), Redaction: model.T("textual/1")},
		CollectionKeyID: "none", CollectedAt: t0.Format(time.RFC3339),
		Host:   bundle.Host{Hostname: model.T("bob"), OS: "linux"},
		Limits: bundle.ManifestLimits{MaxFile: 1 << 20, MaxFiles: 10, MaxDepth: 4},
		Files: []bundle.File{{Path: model.T("~bob/a"), Kind: "claude-code/state", Scope: "user", Mode: "0600"},
			{Path: model.T("~bob/b"), Kind: "claude-code/state", Scope: "user", Mode: "0600"}}}
	var buf bytes.Buffer
	if _, err := bundle.Write(&buf, m, []byte("n\n"), [][]byte{make([]byte, 8<<20), {}}); err != nil {
		t.Fatal(err)
	}
	data, err := seal.Seal(buf.Bytes(), seal.Params{Tenant: "acme", Signer: signer, To: to, At: t0})
	if err != nil {
		t.Fatal(err)
	}
	path := putSealed(t, filepath.Join(ta.dir, "bomb"), "acme-bob-20270108T091244Z.muster.sealed", data)
	if c := ta.importAt(t0, path); c != exitRefused || !strings.Contains(ta.err.String(), "compression-ratio") {
		t.Fatalf("%d %s", c, ta.err.String())
	}
	if !strings.Contains(ta.err.String(), "limit") || !strings.ContainsAny(ta.err.String(), "0123456789") {
		t.Errorf("the refusal gives no counts: %s", ta.err.String())
	}
	// An oversize file is refused with its size before it is read.
	big := filepath.Join(ta.dir, "big", "acme-bob-20270108T091244Z.muster.sealed")
	os.MkdirAll(filepath.Dir(big), 0o700)
	f, _ := os.Create(big)
	f.Truncate(seal.FileLimit(seal.MaxPlain) + 1)
	f.Close()
	if c := ta.importAt(t0, big); c != exitRefused || !strings.Contains(ta.err.String(), "total-size") || !strings.Contains(ta.err.String(), "limit") {
		t.Errorf("an oversize file: %d %s", c, ta.err.String())
	}
}

func TestReplayedOlderBundleRefused(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	ta.requireSigned(t, "acme")
	older := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s1"), t0)
	newer := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s2"), t0.Add(2*time.Hour))
	later := t0.Add(3 * time.Hour)
	if c := ta.importAt(later, newer); c != exitOK {
		t.Fatalf("newer: %d %s", c, ta.err.String())
	}
	if c := ta.importAt(later, older); c != exitRefused || !strings.Contains(ta.err.String(), "refused: replayed") {
		t.Fatalf("older after newer: %d %s", c, ta.err.String())
	}
	if len(ta.storedBundles(t, "acme")) != 1 {
		t.Errorf("stored %v", ta.storedBundles(t, "acme"))
	}
	// The mark is the newest signed bundle, so the newer one again is only "already imported".
	if c := ta.importAt(later, newer); c != exitOK || !strings.Contains(ta.err.String(), "already imported") {
		t.Errorf("the same bundle twice: %d %s", c, ta.err.String())
	}
	// An older bundle the tenant already holds is not a replay: nothing changes.
	held := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s3"), t0.Add(4*time.Hour))
	last := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s4"), t0.Add(5*time.Hour))
	if c := ta.importAt(t0.Add(6*time.Hour), held, last); c != exitOK {
		t.Fatalf("two more: %d %s", c, ta.err.String())
	}
	before := len(ta.storedBundles(t, "acme"))
	if c := ta.importAt(t0.Add(6*time.Hour), held); c != exitOK || !strings.Contains(ta.err.String(), "already imported") {
		t.Errorf("an older bundle already held: %d %s", c, ta.err.String())
	}
	if n := len(ta.storedBundles(t, "acme")); n != before {
		t.Errorf("stored %d, was %d", n, before)
	}
	// A damaged mark never lets an older bundle through.
	ta.mspTenantDo(t, "acme", func(tn tenantFiles) {
		h, _ := filepath.Glob(ta.tenantFile("acme", "bundles/hst_*/signed-latest"))
		if len(h) != 1 {
			t.Fatalf("marks %v", h)
		}
		rel, _ := filepath.Rel(ta.tenantFile("acme", ""), h[0])
		if err := tn.WriteFile(filepath.ToSlash(rel), []byte("damaged\n")); err != nil {
			t.Fatal(err)
		}
	})
	if c := ta.importAt(later, older); c != exitRefused || !strings.Contains(ta.err.String(), "ledger-unreadable") {
		t.Errorf("a damaged mark: %d %s", c, ta.err.String())
	}
}

func TestReplayIsNotCheckedWhenSigningIsNotRequired(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	older := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s1"), t0)
	newer := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s2"), t0.Add(2*time.Hour))
	for _, p := range []string{newer, older} {
		if c := ta.importAt(t0.Add(3*time.Hour), p); c != exitOK {
			t.Fatalf("%s: %d %s", filepath.Base(p), c, ta.err.String())
		}
	}
}

func TestImportOrderDoesNotDecide(t *testing.T) {
	var results []string
	for _, reverse := range []bool{false, true} {
		ta := newTestApp(t)
		var p planted
		home, _ := fixtureHome(t, ta.dir, &p)
		ta.initAcme(t)
		kit := ta.signedKit(t)
		ta.requireSigned(t, "acme")
		var files []string
		for i := range 3 {
			files = append(files, ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s", string(rune('a'+i))), t0.Add(time.Duration(i)*time.Hour)))
		}
		if reverse {
			slices.Reverse(files)
		}
		c := ta.importAt(t0.Add(5*time.Hour), files...)
		var names []string
		for _, s := range ta.storedBundles(t, "acme") {
			names = append(names, filepath.Base(s))
		}
		slices.Sort(names)
		results = append(results, strings.Join(append(names, string(rune('0'+c))), ","))
		if c != exitOK || len(names) != 3 {
			t.Errorf("reverse %v: exit %d, stored %v, %s", reverse, c, names, ta.err.String())
		}
	}
	// The host name and time are in the bundle names, and the names are the same up to the folder.
	if results[0] != results[1] {
		t.Errorf("the order of the arguments changed the result:\n%s\n%s", results[0], results[1])
	}
}

func TestSealedNameMustMatchTheManifest(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	data := mustRead(t, sealed)
	for name, file := range map[string]string{
		"another host": "acme-bob-mbp-20270108T091244Z.muster.sealed",
		"another time": "acme-alice-mbp-20270108T091245Z.muster.sealed",
		"upper case":   "acme-Alice-mbp-20270108T091244Z.muster.sealed",
	} {
		path := putSealed(t, filepath.Join(ta.dir, "n", name), file, data)
		if c := ta.importAt(t0, path); c != exitRefused || !strings.Contains(ta.err.String(), "refused: "+map[bool]string{true: "name-mismatch", false: "bad-name"}[name != "upper case"]) {
			t.Errorf("%s: %d %s", name, c, ta.err.String())
		}
	}
	if n := len(ta.storedBundles(t, "acme")); n != 0 {
		t.Errorf("%d bundles stored", n)
	}
	if c := ta.importAt(t0, sealed); c != exitOK {
		t.Errorf("under its own name: %d %s", c, ta.err.String())
	}
}

func TestSealedBundleFromTheFutureRefused(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	if c := ta.importAt(t0.Add(-48*time.Hour), sealed); c != exitRefused || !strings.Contains(ta.err.String(), "from-the-future") {
		t.Fatalf("%d %s", c, ta.err.String())
	}
	if c := ta.importAt(t0.Add(-23*time.Hour), sealed); c != exitOK {
		t.Fatalf("within a day: %d %s", c, ta.err.String())
	}
}

func TestSealedKeysRotate(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	ta.requireSigned(t, "acme")
	oldKit := ta.signedKit(t)
	before := ta.collectSealed(t, home, oldKit, filepath.Join(ta.dir, "b1"), t0)
	ta.at(t0.Add(time.Hour))
	if c := ta.do("tenant", "rotate-key"); c != exitOK {
		t.Fatalf("rotate %d %s", c, ta.err.String())
	}
	after := ta.collectSealed(t, home, oldKit, filepath.Join(ta.dir, "b2"), t0.Add(2*time.Hour))
	if c := ta.importAt(t0.Add(3*time.Hour), after); c != exitRefused || !strings.Contains(ta.err.String(), "rotated-key") {
		t.Fatalf("an old kit after the rotation: %d %s", c, ta.err.String())
	}
	if c := ta.importAt(t0.Add(3*time.Hour), before); c != exitOK {
		t.Fatalf("a bundle sealed before the rotation: %d %s", c, ta.err.String())
	}
	newKit := ta.signedKit(t)
	fresh := ta.collectSealed(t, home, newKit, filepath.Join(ta.dir, "b3"), t0.Add(4*time.Hour))
	if c := ta.importAt(t0.Add(5*time.Hour), fresh); c != exitOK {
		t.Fatalf("a new kit: %d %s", c, ta.err.String())
	}
	// The new kit seals to a new recipient key; the old one is kept and 0400.
	oldPub, _ := os.ReadFile(filepath.Join(oldKit, "bundle-recipient.pub"))
	newPub, _ := os.ReadFile(filepath.Join(newKit, "bundle-recipient.pub"))
	if bytes.Equal(oldPub, newPub) {
		t.Error("the new kit seals to the old recipient key")
	}
	olds, _ := filepath.Glob(ta.tenantFile("acme", "keys/bundle-recipient.key.*"))
	if len(olds) != 1 {
		t.Fatalf("old recipient keys %v", olds)
	}
	if fi, _ := os.Stat(olds[0]); fi.Mode().Perm() != 0o400 {
		t.Errorf("old recipient key mode %v", fi.Mode())
	}
	// Deleting a signer's file ends it for good, even for a bundle sealed before the rotation.
	pubs, _ := filepath.Glob(ta.tenantFile("acme", "keys/signers/*.pub"))
	if len(pubs) != 2 {
		t.Fatalf("signers %v", pubs)
	}
	sub, _ := os.ReadFile(oldKit + "/bundle-signing.key")
	signer, _ := seal.ParseKitSigning(sub)
	os.Remove(ta.tenantFile("acme", "keys/signers/"+signer.Public().ID().String()+".pub"))
	other := filepath.Join(ta.dir, "again")
	os.MkdirAll(other, 0o700)
	data, _ := os.ReadFile(before)
	copyTo := putSealed(t, other, filepath.Base(before), data)
	os.RemoveAll(filepath.Dir(ta.storedBundles(t, "acme")[0]))
	if c := ta.importAt(t0.Add(6*time.Hour), copyTo); c != exitRefused || !strings.Contains(ta.err.String(), "unknown-signer") {
		t.Errorf("a deleted signer: %d %s", c, ta.err.String())
	}
}

func TestSettingReadAsRequiredWhenItsValueIsOfTheWrongKind(t *testing.T) {
	for name, value := range map[string]string{"a string": `"false"`, "a number": `0`, "an array": `[false]`} {
		ta := newTestApp(t)
		ta.initAcme(t)
		ta.mspTenantDo(t, "acme", func(tn tenantFiles) {
			cur, _ := tn.ReadFile("tenant.toml", 1<<20)
			tn.WriteFile("tenant.toml", append(cur, []byte("require_signed_bundles = "+value+"\n")...))
		})
		script := scriptBundleOf(t, ta, "~bob/.claude.json", "claude-code/state", "{}\n")
		if c := ta.importAt(t0, script); c != exitRefused || !strings.Contains(ta.err.String(), "unsigned") || !strings.Contains(ta.err.String(), "require_signed_bundles") {
			t.Errorf("%s: %d %s", name, c, ta.err.String())
		}
	}
}

func TestUnreadableSettingsFailClosed(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	script := scriptBundleOf(t, ta, "~bob/.claude.json", "claude-code/state", "{}\n")
	for name, body := range map[string]string{"text that is not TOML": "require_signed_bundles = \n", "a key set twice": "require_signed_bundles = false\nrequire_signed_bundles = true\n"} {
		ta.mspTenantDo(t, "acme", func(tn tenantFiles) { tn.WriteFile("tenant.toml", []byte(body)) })
		if c := ta.importAt(t0, script); c != exitRefused || !strings.Contains(ta.err.String(), "settings-unreadable") {
			t.Errorf("%s: %d %s", name, c, ta.err.String())
		}
	}
	if n := len(ta.storedBundles(t, "acme")); n != 0 {
		t.Errorf("%d bundles stored", n)
	}
}

func TestScanIsNotRefusedItsOwnUnsignedBundle(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	fixtureHome(t, ta.dir, &p)
	if c := ta.do("scan"); c != exitOK && c != exitFindings {
		t.Fatalf("scan %d %s", c, ta.err.String())
	}
	ta.mspSettings(t, "local", "require_signed_bundles", true)
	ta.at(t0.Add(time.Hour))
	ta.err.Reset()
	if c := ta.do("scan"); c != exitOK && c != exitFindings {
		t.Fatalf("scan of a tenant that requires signing: %d %s", c, ta.err.String())
	}
	if n := len(ta.storedBundles(t, "local")); n != 2 {
		t.Errorf("stored %v", ta.storedBundles(t, "local"))
	}
}

func TestSealedForAnotherTenantRefused(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	if c := ta.do("tenant", "init", "globex", "--name", "Globex"); c != exitOK {
		t.Fatal(ta.err.String())
	}
	ta.env["MUSTER_TENANT"] = "globex"
	kit := ta.signedKit(t)
	delete(ta.env, "MUSTER_TENANT")
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "g"), t0, "--tenant", "globex")
	// Under a name that fits acme, so the name is not what refuses it.
	renamed := filepath.Join(ta.dir, "acme-named", strings.Replace(filepath.Base(sealed), "globex-", "acme-", 1))
	data, _ := os.ReadFile(sealed)
	putSealed(t, filepath.Dir(renamed), filepath.Base(renamed), data)
	ta.env["MUSTER_TENANT"] = "acme"
	before := treeOf(t, ta.tenantFile("acme", ""))
	if c := ta.importAt(t0, renamed); c != exitRefused || !strings.Contains(ta.err.String(), "wrong-tenant") {
		t.Fatalf("%d %s", c, ta.err.String())
	}
	if strings.Contains(ta.err.String()+ta.out.String(), "globex") {
		t.Errorf("the other tenant's name reached the output: %s", ta.err.String())
	}
	if after := treeOf(t, ta.tenantFile("acme", "")); !slices.Equal(before, after) {
		t.Errorf("the tenant's folder changed:\n%v\n%v", before, after)
	}
}

func treeOf(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil {
			rel, _ := filepath.Rel(root, p)
			if fi, e := d.Info(); e == nil && fi.Mode().IsRegular() {
				b, _ := os.ReadFile(p)
				d := sha256.Sum256(b)
				rel += " " + hex.EncodeToString(d[:4])
			}
			out = append(out, rel)
		}
		return nil
	})
	return out
}

func TestKitSignedMembers(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	ents, _ := os.ReadDir(kit)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"README.txt", "SHA256SUMS", "bundle-recipient.pub", "bundle-signing.key", "collect-unix.sh", "collect-windows.ps1", "collect.key", "muster-" + ta.goos + "-" + ta.goarch}
	if ta.goos == "windows" {
		want[len(want)-1] += ".exe"
	}
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("kit members %v, want %v", names, want)
	}
	for _, n := range []string{"bundle-signing.key", "bundle-recipient.pub"} {
		if fi, _ := os.Lstat(filepath.Join(kit, n)); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", n, fi.Mode())
		}
	}
	sums, _ := os.ReadFile(filepath.Join(kit, "SHA256SUMS"))
	for _, n := range []string{"bundle-signing.key", "bundle-recipient.pub"} {
		b, _ := os.ReadFile(filepath.Join(kit, n))
		d := sha256.Sum256(b)
		if !strings.Contains(string(sums), hex.EncodeToString(d[:])+"  "+n+"\n") {
			t.Errorf("SHA256SUMS has no line for %s", n)
		}
	}
	signer, to := loadKitKeys(t, kit)
	if !strings.Contains(ta.err.String(), signer.Public().ID().String()) || !strings.Contains(ta.err.String(), to.ID().String()) {
		t.Errorf("the kit command does not name the keys: %s", ta.err.String())
	}
	readme, _ := os.ReadFile(filepath.Join(kit, "README.txt"))
	for _, w := range []string{"muster.sealed", "bundle-signing.key", "plain bundle"} {
		if !strings.Contains(string(readme), w) {
			t.Errorf("README does not say %q", w)
		}
	}
	// A second kit has its own signer, and the same recipient key.
	kit2 := ta.signedKit(t)
	signer2, to2 := loadKitKeys(t, kit2)
	if signer2.Public().ID() == signer.Public().ID() || to2.ID() != to.ID() {
		t.Error("a second kit does not have its own signing key and the tenant's recipient key")
	}
	if pubs, _ := filepath.Glob(ta.tenantFile("acme", "keys/signers/*.pub")); len(pubs) != 2 {
		t.Errorf("signers kept %v", pubs)
	}
	// A kit with no flag has neither file, and the tenant makes no keys for it.
	ta2 := newTestApp(t)
	ta2.initAcme(t)
	plain := ta2.kit(t)
	for _, n := range []string{"bundle-signing.key", "bundle-recipient.pub"} {
		if _, err := os.Lstat(filepath.Join(plain, n)); err == nil {
			t.Errorf("a kit without --signed holds %s", n)
		}
	}
	if _, err := os.Lstat(ta2.tenantFile("acme", "keys/bundle-recipient.key")); err == nil {
		t.Error("a kit without --signed made a recipient key")
	}
}

func TestKitNeverCarriesThePrivateKey(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	text, err := os.ReadFile(ta.tenantFile("acme", "keys/bundle-recipient.key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := seal.ParseRecipientPrivate(text)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := priv.Bytes()
	forms := [][]byte{text, raw, []byte(base64.StdEncoding.EncodeToString(raw)), []byte(hex.EncodeToString(raw))}
	ents, _ := os.ReadDir(kit)
	for _, e := range ents {
		b, _ := os.ReadFile(filepath.Join(kit, e.Name()))
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Errorf("%s holds the tenant's recipient private key", e.Name())
			}
		}
	}
	for _, f := range forms {
		if bytes.Contains(ta.out.Bytes(), f) || bytes.Contains(ta.err.Bytes(), f) {
			t.Error("the private key is in the output")
		}
	}
	pub, _ := os.ReadFile(filepath.Join(kit, "bundle-recipient.pub"))
	if p, err := seal.ParseRecipientPublic(pub); err != nil || p.ID() != priv.Public().ID() {
		t.Errorf("the kit's public key is not the tenant's: %v", err)
	}
}

func TestPrivateKeysAreNeverPrinted(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	secrets := [][]byte{}
	sk, _ := os.ReadFile(filepath.Join(kit, "bundle-signing.key"))
	signer, _ := seal.ParseKitSigning(sk)
	secrets = append(secrets, sk, signer.Bytes(), []byte(hex.EncodeToString(signer.Bytes())), []byte(base64.StdEncoding.EncodeToString(signer.Bytes())))
	rk, _ := os.ReadFile(ta.tenantFile("acme", "keys/bundle-recipient.key"))
	priv, _ := seal.ParseRecipientPrivate(rk)
	raw, _ := priv.Bytes()
	secrets = append(secrets, rk, raw, []byte(hex.EncodeToString(raw)), []byte(base64.StdEncoding.EncodeToString(raw)))
	var all []byte
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	all = append(all, ta.out.Bytes()...)
	all = append(all, ta.err.Bytes()...)
	ta.importAt(t0, sealed)
	all = append(all, ta.out.Bytes()...)
	all = append(all, ta.err.Bytes()...)
	ta.out.Reset()
	ta.err.Reset()
	ta.do("verify", sealed)
	ta.do("tenant", "rotate-key")
	all = append(all, ta.out.Bytes()...)
	all = append(all, ta.err.Bytes()...)
	data, _ := os.ReadFile(sealed)
	all = append(all, data...)
	for _, v := range p.probes() {
		if bytes.Contains(all, []byte(v)) {
			t.Errorf("a planted secret is in what collect and import wrote")
		}
	}
	for _, s := range secrets {
		if bytes.Contains(all, s) {
			t.Error("a private key is in the output or in the sealed bundle")
		}
	}
	// Nothing of the bundle but the tenant is readable in the sealed file.
	for _, w := range []string{"alice", ".claude", "bundle.json", "settings.json"} {
		if bytes.Contains(data, []byte(w)) {
			t.Errorf("%q is in the sealed bundle", w)
		}
	}
}

func TestCollectSealingNeedsBothKeysAndNeverFallsBack(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	out := filepath.Join(ta.dir, "out")
	pub, key := filepath.Join(kit, "bundle-recipient.pub"), filepath.Join(kit, "bundle-signing.key")
	run := func(args ...string) int {
		ta.err.Reset()
		return ta.do(append([]string{"collect", "--home", home, "--out", out, "--key", filepath.Join(kit, "collect.key")}, args...)...)
	}
	noBundle := func(what string) {
		t.Helper()
		if m, _ := filepath.Glob(filepath.Join(out, "*")); len(m) != 0 {
			t.Errorf("%s: wrote %v", what, m)
		}
	}
	if c := run("--seal-to", pub); c != exitUsage {
		t.Errorf("only --seal-to: %d %s", c, ta.err.String())
	}
	noBundle("only --seal-to")
	if c := run("--sign-key", key); c != exitUsage {
		t.Errorf("only --sign-key: %d", c)
	}
	noBundle("only --sign-key")

	wrongKind := filepath.Join(ta.dir, "wrong.key")
	os.WriteFile(wrongKind, mustRead(t, pub), 0o600)
	loose := filepath.Join(ta.dir, "loose.key")
	os.WriteFile(loose, mustRead(t, key), 0o600)
	os.Chmod(loose, 0o644)
	link := filepath.Join(ta.dir, "link.key")
	os.Symlink(key, link)
	huge := filepath.Join(ta.dir, "huge.key")
	os.WriteFile(huge, bytes.Repeat([]byte("A"), seal.MaxKeyFile+10), 0o600)
	weakPriv, _ := sign.Generate(suite.Ed25519)
	weakFile := filepath.Join(ta.dir, "weak.key")
	os.WriteFile(weakFile, seal.EncodeKitSigning(weakPriv), 0o600)
	weakKEM, _ := kem.Generate(suite.X25519)
	weakPub := filepath.Join(ta.dir, "weak.pub")
	os.WriteFile(weakPub, seal.EncodeRecipientPublic(weakKEM.Public()), 0o644)
	for name, args := range map[string][]string{
		"a public key as a signing key":  {"--seal-to", pub, "--sign-key", wrongKind},
		"a signing key as a public key":  {"--seal-to", key, "--sign-key", key},
		"a private key others can read":  {"--seal-to", pub, "--sign-key", loose},
		"a link":                         {"--seal-to", pub, "--sign-key", link},
		"a file over the limit":          {"--seal-to", huge, "--sign-key", key},
		"a missing file":                 {"--seal-to", pub, "--sign-key", filepath.Join(ta.dir, "none")},
		"a signature scheme that is old": {"--seal-to", pub, "--sign-key", weakFile},
		"a key wrapping that is old":     {"--seal-to", weakPub, "--sign-key", key},
	} {
		c := run(args...)
		if c != exitRefused {
			t.Errorf("%s: exit %d %s", name, c, ta.err.String())
		}
		if strings.Contains(ta.err.String(), ta.dir) {
			t.Errorf("%s: the message names a path: %s", name, ta.err.String())
		}
		noBundle(name)
	}
	if run("--seal-to", pub, "--sign-key", link); !strings.Contains(ta.err.String(), "key-not-regular") {
		t.Errorf("a link: %s", ta.err.String())
	}
	// A flag wins over its variable.
	ta.env["MUSTER_SEAL_TO"], ta.env["MUSTER_SIGN_KEY"] = wrongKind, wrongKind
	if c := run("--seal-to", pub, "--sign-key", key); c != exitOK {
		t.Fatalf("flags over variables: %d %s", c, ta.err.String())
	}
	os.RemoveAll(out)
	// The variables name files, as for the collection key.
	ta.env["MUSTER_SEAL_TO"], ta.env["MUSTER_SIGN_KEY"] = pub, key
	if c := run(); c != exitOK {
		t.Fatalf("variables: %d %s", c, ta.err.String())
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*.muster.sealed")); len(m) != 1 {
		t.Errorf("variables: %v", m)
	}
	delete(ta.env, "MUSTER_SEAL_TO")
	delete(ta.env, "MUSTER_SIGN_KEY")
	// Next to the binary, as collect.key is.
	bin := filepath.Dir(must(ta.exe()))
	os.WriteFile(filepath.Join(bin, "bundle-recipient.pub"), mustRead(t, pub), 0o600)
	os.WriteFile(filepath.Join(bin, "bundle-signing.key"), mustRead(t, key), 0o600)
	os.RemoveAll(out)
	ta.at(t0.Add(time.Hour))
	if c := run(); c != exitOK {
		t.Fatalf("next to the binary: %d %s", c, ta.err.String())
	}
	if m, _ := filepath.Glob(filepath.Join(out, "*.muster.sealed")); len(m) != 1 {
		t.Errorf("next to the binary: %v", m)
	}
	os.Remove(filepath.Join(bin, "bundle-recipient.pub"))
	os.RemoveAll(out)
	if c := run(); c != exitUsage {
		t.Errorf("a signing key next to the binary and no recipient key: %d %s", c, ta.err.String())
	}
	// --list reads nothing of this.
	os.Remove(filepath.Join(bin, "bundle-signing.key"))
	if c := ta.do("collect", "--list", "--home", home); c != exitOK {
		t.Errorf("--list %d", c)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSealingIsAfterRedaction(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	data := mustRead(t, sealed)
	signer, _ := loadKitKeys(t, kit)
	rk := mustRead(t, ta.tenantFile("acme", "keys/bundle-recipient.key"))
	priv, _ := seal.ParseRecipientPrivate(rk)
	tr := seal.Trust{Tenant: "acme",
		Signer:    func(sign.KeyID) (*sign.PublicKey, time.Time, error) { return signer.Public(), time.Time{}, nil },
		Recipient: func(sign.KeyID) (*kem.PrivateKey, time.Time, error) { return priv, time.Time{}, nil }}
	plain, _, err := seal.Open(data, tr)
	if err != nil {
		t.Fatal(err)
	}
	b, err := bundle.Read(bytes.NewReader(plain), bundle.DefaultLimits())
	if err != nil {
		t.Fatalf("what was sealed is not a bundle: %v", err)
	}
	if len(b.Files) == 0 {
		t.Fatal("the bundle holds no files, so the check below shows nothing")
	}
	for _, v := range p.probes() {
		for i, f := range b.Files {
			if bytes.Contains(f, []byte(v)) {
				t.Errorf("a planted secret is in file %d of the bundle that was sealed: it was sealed before it was redacted", i)
			}
		}
		if strings.Contains(b.Notes.Raw(), v) {
			t.Error("a planted secret is in the notes of the sealed bundle")
		}
	}
}

func TestVerifyReadsASealedBundleWithoutTheTenantsKeys(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	ta.out.Reset()
	ta.err.Reset()
	if c := ta.do("verify", sealed); c != exitOK {
		t.Fatalf("%d %s", c, ta.err.String())
	}
	signer, to := loadKitKeys(t, kit)
	for _, w := range []string{"muster.sealed/1.0", "acme", signer.Public().ID().String(), to.ID().String(), "ML-DSA-65+Ed25519", "MLKEM768-X25519", "import"} {
		if !strings.Contains(ta.out.String(), w) {
			t.Errorf("verify does not say %q:\n%s", w, ta.out.String())
		}
	}
	if strings.Contains(ta.out.String(), ".claude") || strings.Contains(ta.out.String(), "files") {
		t.Error("verify printed something that was inside the encrypted part")
	}
	ta.out.Reset()
	if c := ta.do("verify", "--json", sealed); c != exitOK {
		t.Fatalf("%d", c)
	}
	var m map[string]any
	if err := json.Unmarshal(ta.out.Bytes(), &m); err != nil || m["schema"] != "muster.sealed/1.0" || m["tenant"] != "acme" {
		t.Errorf("json %v %v", err, m)
	}
	// A changed ciphertext, a wrong .sha256 and a link are refused.
	data := mustRead(t, sealed)
	data[len(data)-3] ^= 1
	bad := putSealed(t, filepath.Join(ta.dir, "bad"), filepath.Base(sealed), data)
	if c := ta.do("verify", bad); c != exitRefused {
		t.Errorf("a changed ciphertext: %d", c)
	}
	os.WriteFile(sealed+".sha256", []byte(strings.Repeat("0", 64)+"  x\n"), 0o600)
	if c := ta.do("verify", sealed); c != exitRefused {
		t.Errorf("a wrong .sha256: %d", c)
	}
}

func TestSealedImportChecksItsSidecar(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sealed := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "s"), t0)
	os.WriteFile(sealed+".sha256", []byte(strings.Repeat("0", 64)+"  x\n"), 0o600)
	if c := ta.importAt(t0, sealed); c != exitRefused || !strings.Contains(ta.err.String(), "digest-mismatch") {
		t.Errorf("%d %s", c, ta.err.String())
	}
	os.Remove(sealed + ".sha256")
	if c := ta.importAt(t0, sealed); c != exitOK || !strings.Contains(ta.err.String(), "no .sha256") {
		t.Errorf("without a sidecar: %d %s", c, ta.err.String())
	}
}

func TestNoSigningKeyOnArgv(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	sk := mustRead(t, filepath.Join(kit, "bundle-signing.key"))
	for _, args := range [][]string{
		{"collect", "--sign-key", string(sk), "--seal-to", string(sk), "--home", ta.dir, "--out", ta.dir},
		{"collect", "--sign-key-pem", string(sk)},
		{"tenant", "kit", "--signing-key", string(sk)},
	} {
		ta.out.Reset()
		ta.err.Reset()
		if c := ta.do(args...); c == exitOK {
			t.Errorf("%v: accepted", args[:2])
		}
		if strings.Contains(ta.out.String()+ta.err.String(), "MUSTER KIT SIGNING KEY") {
			t.Errorf("%v: the value was echoed", args[:2])
		}
	}
}

func TestWatchTakesSealedBundlesFromAnInbox(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	ta.requireSigned(t, "acme")
	inbox := filepath.Join(ta.dir, "inbox")
	os.Mkdir(inbox, 0o700)
	for i, at := range []time.Time{t0.Add(-2 * time.Hour), t0.Add(-time.Hour)} {
		b := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, fmt.Sprintf("w%d", i)), at)
		for _, f := range []string{b, b + ".sha256"} {
			if err := os.Rename(f, filepath.Join(inbox, filepath.Base(f))); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The same inbox is read again on the next run and nothing is refused.
	for i, at := range []time.Time{t0, t0.Add(time.Hour)} {
		ta.at(at)
		ta.err.Reset()
		if c := ta.do("watch", "--tenant", "acme", "--out", filepath.Join(ta.dir, "watch-out"), "--inbox", inbox); c != exitOK {
			t.Fatalf("run %d: exit %d: %s", i, c, ta.err.String())
		}
		if n := len(ta.storedBundles(t, "acme")); n != 2 {
			t.Fatalf("run %d: %d stored: %s", i, n, ta.err.String())
		}
	}
	if !strings.Contains(ta.err.String(), "already imported") {
		t.Errorf("the second run: %s", ta.err.String())
	}
	// What is imported already does not take a place from what is not.
	b := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "w2"), t0.Add(90*time.Minute))
	for _, f := range []string{b, b + ".sha256"} {
		if err := os.Rename(f, filepath.Join(inbox, filepath.Base(f))); err != nil {
			t.Fatal(err)
		}
	}
	was := inboxMax
	inboxMax = 1
	defer func() { inboxMax = was }()
	ta.at(t0.Add(2 * time.Hour))
	ta.err.Reset()
	if c := ta.do("watch", "--tenant", "acme", "--out", filepath.Join(ta.dir, "watch-out"), "--inbox", inbox); c != exitOK {
		t.Errorf("a full inbox: exit %d: %s", c, ta.err.String())
	}
	if n := len(ta.storedBundles(t, "acme")); n != 3 {
		t.Errorf("%d stored: %s", n, ta.err.String())
	}
}

func TestInboxOrderOfSealedNames(t *testing.T) {
	sealedName := func(host string, at time.Time) string { return bundle.SealedName(bundle.Name("acme", host, at)) }
	a := sealedName("a", t0.Add(-time.Hour))
	b := bundle.Name("acme", "b", t0.Add(-2*time.Hour))
	later := sealedName("a", t0.Add(48*time.Hour))
	// The order among equals moves with the time; a date after now stays last.
	for i := range 40 {
		got := inTurns([]string{later, a, b}, t0.Add(time.Duration(i)*time.Second))
		if len(got) != 3 || got[2] != later || !slices.Contains(got[:2], a) || !slices.Contains(got[:2], b) {
			t.Fatalf("order at +%ds: %v", i, got)
		}
	}
}

func TestMarkThatCannotBeWrittenStopsASigningTenant(t *testing.T) {
	ta := newTestApp(t)
	ta.initAcme(t)
	h, err := ta.home()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	tn, code := ta.openTenant(h, "acme")
	if code != exitOK {
		t.Fatal(code, ta.err.String())
	}
	defer tn.Close()
	host := model.HostID("acme", "locator")
	dir := ta.tenantFile("acme", filepath.Join("bundles", string(host)))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "signed-latest"), []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := strings.Repeat("ab", 32)
	if c := ta.markSigned(tn, host, t0, true, sum); c == exitOK {
		t.Error("a signing tenant went on without a mark")
	}
	if c := ta.markSigned(tn, host, t0, false, sum); c != exitOK {
		t.Errorf("a tenant that does not require signing: %d", c)
	}
}

func TestForgedDateFromAnotherKitCanBeUndone(t *testing.T) {
	ta := newTestApp(t)
	var p planted
	home, _ := fixtureHome(t, ta.dir, &p)
	ta.initAcme(t)
	kit := ta.signedKit(t)
	other := ta.signedKit(t)
	ta.requireSigned(t, "acme")
	signer, _ := loadKitKeys(t, other)
	id := signer.Public().ID().String()

	forged := ta.collectSealed(t, home, other, filepath.Join(ta.dir, "forged"), t0.Add(20*time.Hour))
	if c := ta.importAt(t0, forged); c != exitOK || !strings.Contains(ta.out.String(), "signed by "+id) {
		t.Fatalf("forged: %d %s %s", c, ta.out.String(), ta.err.String())
	}
	stored := ta.storedBundles(t, "acme")
	if len(stored) != 1 {
		t.Fatalf("stored %v", stored)
	}
	real := ta.collectSealed(t, home, kit, filepath.Join(ta.dir, "real"), t0.Add(time.Hour))
	if c := ta.importAt(t0.Add(2*time.Hour), real); c != exitRefused || !strings.Contains(ta.err.String(), "refused: replayed") {
		t.Fatalf("real after forged: %d %s", c, ta.err.String())
	}

	for _, f := range []string{
		ta.tenantFile("acme", "keys/signers/"+id+".pub"),
		stored[0], stored[0] + ".sha256",
		filepath.Join(filepath.Dir(stored[0]), "signed-latest"),
	} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if c := ta.importAt(t0.Add(3*time.Hour), real); c != exitOK || !strings.Contains(ta.out.String(), "imported ") {
		t.Fatalf("real after the undo: %d %s", c, ta.err.String())
	}
	if c := ta.importAt(t0.Add(3*time.Hour), forged); c != exitRefused || !strings.Contains(ta.err.String(), "unknown-signer") {
		t.Errorf("forged after the undo: %d %s", c, ta.err.String())
	}
	if c := ta.do("census", "--tenant", "acme"); c != exitOK {
		t.Errorf("census after the undo: %d %s", c, ta.err.String())
	}
}

func TestUnclearSigningSettingIsSaid(t *testing.T) {
	const said = "is not a plain true or false above the first table"
	for name, c := range map[string]struct {
		lines string
		odd   bool
	}{
		"plain":          {"require_signed_bundles = true\n", false},
		"other capitals": {"Require_Signed_Bundles = true\n", true},
		"a text":         {"require_signed_bundles = \"yes\"\n", true},
	} {
		ta := newTestApp(t)
		var p planted
		home, _ := fixtureHome(t, ta.dir, &p)
		ta.initAcme(t)
		bundle := ta.collectPlain(t, home, ta.signedKit(t), filepath.Join(ta.dir, "out"), t0)
		ta.mspTenantDo(t, "acme", func(tn tenantFiles) {
			cur, err := tn.ReadFile("tenant.toml", 1<<20)
			if err != nil {
				t.Fatal(err)
			}
			if err := tn.WriteFile("tenant.toml", append([]byte(c.lines), cur...)); err != nil {
				t.Fatal(err)
			}
		})
		if code := ta.importAt(t0.Add(time.Hour), bundle); code != exitRefused {
			t.Errorf("%s: %d %s", name, code, ta.err.String())
		}
		if got := strings.Contains(ta.err.String(), said); got != c.odd {
			t.Errorf("%s: said %v: %s", name, got, ta.err.String())
		}
	}
}
