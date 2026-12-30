package seal

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

var at = time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC)

// keys are made at run time; nothing here is a stored key.
type keys struct {
	sig  *sign.PrivateKey
	rcpt *kem.PrivateKey
}

func newKeys(t testing.TB) keys {
	t.Helper()
	s, err := sign.Generate(suite.MLDSA65Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	r, err := kem.Generate(suite.XWing)
	if err != nil {
		t.Fatal(err)
	}
	return keys{s, r}
}

func (k keys) trust(tenant string) Trust {
	sid, rid := k.sig.Public().ID(), k.rcpt.Public().ID()
	return Trust{
		Tenant: tenant,
		Signer: func(id sign.KeyID) (*sign.PublicKey, time.Time, error) {
			if id == sid {
				return k.sig.Public(), time.Time{}, nil
			}
			return nil, time.Time{}, ErrUnknownKey
		},
		Recipient: func(id sign.KeyID) (*kem.PrivateKey, time.Time, error) {
			if id == rid {
				return k.rcpt, time.Time{}, nil
			}
			return nil, time.Time{}, ErrUnknownKey
		},
	}
}

func (k keys) params(tenant string) Params {
	return Params{Tenant: tenant, Signer: k.sig, To: k.rcpt.Public(), At: at}
}

func sample(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i/7)
	}
	return b
}

func mustSeal(t testing.TB, k keys, plain []byte) []byte {
	t.Helper()
	out, err := Seal(plain, k.params("acme"))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func reasonOf(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func wantRefused(t *testing.T, what string, plain []byte, err error, reasons ...string) {
	t.Helper()
	if err == nil || plain != nil {
		t.Errorf("%s: accepted", what)
		return
	}
	if !errors.Is(err, ErrRefused) {
		t.Errorf("%s: not a refusal: %v", what, err)
		return
	}
	for _, r := range reasons {
		if reasonOf(err) == r || r == "*" {
			return
		}
	}
	t.Errorf("%s: reason %q, want one of %v (%v)", what, reasonOf(err), reasons, err)
}

func TestRoundTrip(t *testing.T) {
	k := newKeys(t)
	for _, n := range []int{0, 1, 100, 65535, 65536, 65537, 300000} {
		plain := sample(n)
		data := mustSeal(t, k, plain)
		got, h, err := Open(data, k.trust("acme"))
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if !bytes.Equal(got, plain) {
			t.Errorf("%d bytes: the plain bundle differs", n)
		}
		if h.Tenant != "acme" || h.Signer != k.sig.Public().ID() || h.Recipient != k.rcpt.Public().ID() ||
			h.SealedAt != at.Unix() || h.PlainSize != uint64(n) || h.Sig != suite.MLDSA65Ed25519 ||
			h.KEM != suite.XWing || h.AEAD != suite.AES256GCMStream || h.Major != 1 || h.Minor != 0 {
			t.Errorf("%d bytes: header %+v", n, h)
		}
	}
}

func TestSealingTwiceGivesDifferentBytes(t *testing.T) {
	k := newKeys(t)
	a, b := mustSeal(t, k, sample(500)), mustSeal(t, k, sample(500))
	if bytes.Equal(a, b) {
		t.Error("two seals of one bundle are equal")
	}
}

func TestSealRefusesWeakSuites(t *testing.T) {
	k := newKeys(t)
	weakSig, _ := sign.Generate(suite.Ed25519)
	weakKEM, _ := kem.Generate(suite.X25519)
	if _, err := Seal(sample(10), Params{Tenant: "acme", Signer: weakSig, To: k.rcpt.Public(), At: at}); err == nil {
		t.Error("sealed with a signature scheme the default policy refuses")
	}
	if _, err := Seal(sample(10), Params{Tenant: "acme", Signer: k.sig, To: weakKEM.Public(), At: at}); err == nil {
		t.Error("sealed to a key encapsulation the default policy refuses")
	}
	for name, p := range map[string]Params{
		"no tenant":  {Signer: k.sig, To: k.rcpt.Public(), At: at},
		"bad tenant": {Tenant: "Acme", Signer: k.sig, To: k.rcpt.Public(), At: at},
		"no signer":  {Tenant: "acme", To: k.rcpt.Public(), At: at},
		"no key":     {Tenant: "acme", Signer: k.sig, At: at},
		"no time":    {Tenant: "acme", Signer: k.sig, To: k.rcpt.Public()},
	} {
		if _, err := Seal(sample(10), p); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
}

// region is a named byte range of a container.
type region struct {
	name       string
	start, end int
}

func regions(t *testing.T, data []byte) []region {
	t.Helper()
	h, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	o := h.offsets
	return []region{
		{"magic", 0, 8}, {"major", 8, 9}, {"minor", 9, 10},
		{"sig suite", 10, 12}, {"kem suite", 12, 14}, {"aead suite", 14, 16},
		{"tenant length", 16, 17}, {"tenant", 17, o.signer},
		{"signer id", o.signer, o.recipient}, {"recipient id", o.recipient, o.sealedAt},
		{"sealed at", o.sealedAt, o.plainSize}, {"plain size", o.plainSize, o.wrappedLen},
		{"wrapped length", o.wrappedLen, o.wrapped}, {"wrapped key", o.wrapped, o.cipherSize},
		{"cipher size", o.cipherSize, o.digest}, {"cipher sha256", o.digest, o.extLen},
		{"extension length", o.extLen, o.ext}, {"extension", o.ext, o.sig},
		{"signature", o.sig, o.cipher}, {"ciphertext", o.cipher, len(data)},
	}
}

func TestEveryRegionTamperRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(70000))
	allowed := map[string][]string{
		"magic":            {ReasonMalformed},
		"major":            {ReasonNewerSchema, ReasonMalformed},
		"minor":            {ReasonBadSignature},
		"sig suite":        {ReasonDowngrade, ReasonUnsupportedSuite},
		"kem suite":        {ReasonDowngrade, ReasonUnsupportedSuite},
		"aead suite":       {ReasonUnsupportedSuite, ReasonDowngrade},
		"tenant length":    {"*"},
		"tenant":           {ReasonWrongTenant, ReasonMalformed},
		"signer id":        {ReasonUnknownSigner},
		"recipient id":     {ReasonBadSignature},
		"sealed at":        {ReasonBadSignature, ReasonMalformed},
		"plain size":       {ReasonMalformed, ReasonTooLarge},
		"wrapped length":   {"*"},
		"wrapped key":      {ReasonBadSignature},
		"cipher size":      {ReasonMalformed, ReasonTooLarge},
		"cipher sha256":    {ReasonBadSignature},
		"extension length": {ReasonMalformed, ReasonTooLarge, ReasonBadSignature},
		"extension":        {ReasonBadSignature},
		"signature":        {ReasonBadSignature},
		"ciphertext":       {ReasonTampered},
	}
	for _, r := range regions(t, data) {
		if r.end <= r.start {
			if r.name != "extension" {
				t.Errorf("region %s is empty", r.name)
			}
			continue
		}
		for _, i := range []int{r.start, (r.start + r.end) / 2, r.end - 1} {
			for _, mask := range []byte{0x01, 0x80, 0xff} {
				bad := bytes.Clone(data)
				bad[i] ^= mask
				plain, _, err := Open(bad, k.trust("acme"))
				wantRefused(t, r.name, plain, err, allowed[r.name]...)
			}
		}
	}
}

func TestEveryByteOfTheHeaderAndSignatureIsSigned(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(3000))
	h, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < h.offsets.cipher; i++ {
		bad := bytes.Clone(data)
		bad[i] ^= 0x01
		if plain, _, err := Open(bad, k.trust("acme")); err == nil || plain != nil {
			t.Fatalf("a change at byte %d of %d was accepted", i, h.offsets.cipher)
		}
	}
}

func TestEverySampledCiphertextByteIsAuthenticated(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(150000))
	h, _ := ParseHeader(data)
	for i := h.offsets.cipher; i < len(data); i += 997 {
		bad := bytes.Clone(data)
		bad[i] ^= 0x04
		plain, _, err := Open(bad, k.trust("acme"))
		wantRefused(t, "ciphertext byte", plain, err, ReasonTampered)
	}
}

func TestTruncatedRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(2000))
	h, _ := ParseHeader(data)
	for n := 0; n < len(data); n++ {
		if n > h.offsets.cipher+16 && n%53 != 0 {
			continue
		}
		plain, _, err := Open(data[:n], k.trust("acme"))
		if n == 0 {
			wantRefused(t, "empty", plain, err, ReasonMalformed)
			continue
		}
		wantRefused(t, "cut", plain, err, ReasonMalformed, ReasonTampered, ReasonTooLarge)
	}
	plain, _, err := Open(data[:len(data)-1], k.trust("acme"))
	wantRefused(t, "last byte missing", plain, err, ReasonTampered)
}

func TestTrailingDataRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(2000))
	for _, extra := range [][]byte{{0}, {1, 2, 3}, bytes.Repeat([]byte{0}, 4096)} {
		plain, _, err := Open(append(bytes.Clone(data), extra...), k.trust("acme"))
		wantRefused(t, "trailing", plain, err, ReasonTampered)
	}
}

func TestOversizeRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(5000))
	tr := k.trust("acme")
	tr.MaxPlain = 4000
	plain, _, err := Open(data, tr)
	wantRefused(t, "over the caller's limit", plain, err, ReasonTooLarge)
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(re.Detail, "5000") || !strings.Contains(re.Detail, "4000") {
		t.Errorf("the refusal does not give its counts: %+v", re)
	}
	if got := FileLimit(4000); got < 4000+HeaderAllowance {
		t.Errorf("file limit %d", got)
	}

	h, _ := ParseHeader(data)
	big := bytes.Clone(data)
	big[h.offsets.plainSize] = 0x7f
	plain, _, err = Open(big, k.trust("acme"))
	wantRefused(t, "a plain size over the bundle limit", plain, err, ReasonTooLarge)
	if !errors.As(err, &re) || re.Detail == "" {
		t.Errorf("no counts: %+v", re)
	}
}

func allocated(f func()) uint64 {
	var a, b runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&a)
	f()
	runtime.ReadMemStats(&b)
	return b.TotalAlloc - a.TotalAlloc
}

func TestLengthFieldsAreBoundedBeforeAllocation(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(2000))
	h, _ := ParseHeader(data)
	lie := func(off, n int, fill byte) []byte {
		bad := bytes.Clone(data)
		for i := 0; i < n; i++ {
			bad[off+i] = fill
		}
		return bad
	}
	for name, bad := range map[string][]byte{
		"a wrapped key of 65535 bytes": lie(h.offsets.wrappedLen, 2, 0xff),
		"a cipher size of 2^64-1":      lie(h.offsets.cipherSize, 8, 0xff),
		"a plain size of 2^63":         flip(data, h.offsets.plainSize),
		"an extension of 65535 bytes":  lie(h.offsets.extLen, 2, 0xff),
	} {
		var plain []byte
		var err error
		n := allocated(func() { plain, _, err = Open(bad, k.trust("acme")) })
		if plain != nil || err == nil {
			t.Errorf("%s: accepted", name)
		}
		if n > 1<<20 {
			t.Errorf("%s: %d bytes allocated", name, n)
		}
	}
}

func TestWrongTenantRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(500))
	plain, _, err := Open(data, k.trust("other"))
	wantRefused(t, "another tenant", plain, err, ReasonWrongTenant)
	if strings.Contains(err.Error(), "acme") {
		t.Errorf("the refusal names the bundle's tenant: %v", err)
	}
}

func TestUnknownSignerRefused(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	data := mustSeal(t, other, sample(500))
	tr := k.trust("acme")
	tr.Recipient = other.trust("acme").Recipient
	plain, _, err := Open(data, tr)
	wantRefused(t, "an unknown signer", plain, err, ReasonUnknownSigner)
}

func TestWrongSignerKeyRefused(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	data := mustSeal(t, k, sample(500))
	tr := k.trust("acme")
	tr.Signer = func(id sign.KeyID) (*sign.PublicKey, time.Time, error) {
		return other.sig.Public(), time.Time{}, nil
	}
	plain, _, err := Open(data, tr)
	wantRefused(t, "another key behind the id", plain, err, ReasonBadSignature)

	weak, _ := sign.Generate(suite.Ed25519)
	tr.Signer = func(id sign.KeyID) (*sign.PublicKey, time.Time, error) {
		return weak.Public(), time.Time{}, nil
	}
	plain, _, err = Open(data, tr)
	wantRefused(t, "a key of another scheme behind the id", plain, err, ReasonBadSignature)
}

func TestWrongRecipientRefused(t *testing.T) {
	k, other := newKeys(t), newKeys(t)
	data := mustSeal(t, k, sample(500))
	tr := k.trust("acme")
	tr.Recipient = func(sign.KeyID) (*kem.PrivateKey, time.Time, error) { return nil, time.Time{}, ErrUnknownKey }
	plain, _, err := Open(data, tr)
	wantRefused(t, "no key for the recipient", plain, err, ReasonUnknownRecipient)

	tr.Recipient = func(sign.KeyID) (*kem.PrivateKey, time.Time, error) { return other.rcpt, time.Time{}, nil }
	plain, _, err = Open(data, tr)
	wantRefused(t, "another private key behind the id", plain, err, ReasonCannotOpen)
}

// resign rebuilds a container with a changed header, signed by k, over the
// same ciphertext.
func resign(t *testing.T, k keys, data []byte, change func(*Header)) []byte {
	t.Helper()
	h, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	cipher := data[h.offsets.cipher:]
	change(h)
	head := h.encode()
	sig, err := k.sig.Sign(Purpose, head)
	if err != nil {
		t.Fatal(err)
	}
	return append(append(head, sig...), cipher...)
}

func TestDowngradeRefused(t *testing.T) {
	k := newKeys(t)
	weakSig, _ := sign.Generate(suite.Ed25519)
	weakKEM, _ := kem.Generate(suite.X25519)
	all := suite.Policy{
		Sigs: []suite.Sig{suite.Ed25519, suite.MLDSA65Ed25519}, KEMs: []suite.KEM{suite.X25519, suite.XWing},
		AEADs: []suite.AEAD{suite.AES256GCMStream},
	}
	for name, c := range map[string]struct {
		signer *sign.PrivateKey
		to     *kem.PrivateKey
	}{
		"an older signature scheme": {weakSig, k.rcpt},
		"an older key wrapping":     {k.sig, weakKEM},
		"both older":                {weakSig, weakKEM},
	} {
		data, err := Seal(sample(500), Params{Tenant: "acme", Signer: c.signer, To: c.to.Public(), At: at, Policy: all})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		tr := Trust{
			Tenant: "acme",
			Signer: func(sign.KeyID) (*sign.PublicKey, time.Time, error) { return c.signer.Public(), time.Time{}, nil },
			Recipient: func(sign.KeyID) (*kem.PrivateKey, time.Time, error) {
				return c.to, time.Time{}, nil
			},
		}
		plain, _, err := Open(data, tr)
		wantRefused(t, name, plain, err, ReasonDowngrade)
		tr.Policy = all
		plain, _, err = Open(data, tr)
		wantRefused(t, name+" under a policy that would allow it", plain, err, ReasonDowngrade)
	}
	// A policy can narrow the default and never widen it.
	tr := k.trust("acme")
	tr.Policy = suite.Policy{Sigs: []suite.Sig{suite.MLDSA87Ed25519}, KEMs: []suite.KEM{suite.XWing}, AEADs: []suite.AEAD{suite.AES256GCMStream}}
	plain, _, err := Open(mustSeal(t, k, sample(10)), tr)
	wantRefused(t, "a policy of the tenant that is narrower", plain, err, ReasonDowngrade)
}

func TestUnknownSuiteRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(500))
	for name, change := range map[string]func(*Header){
		"signature": func(h *Header) { h.Sig = 0x7777 },
		"kem":       func(h *Header) { h.KEM = 0x7777 },
		"cipher":    func(h *Header) { h.AEAD = 0x7777 },
	} {
		bad := resign(t, k, data, change)
		plain, _, err := Open(bad, k.trust("acme"))
		wantRefused(t, name, plain, err, ReasonUnsupportedSuite)
	}
}

func TestNewerMajorRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(100))
	plain, _, err := Open(resign(t, k, data, func(h *Header) { h.Major = 2 }), k.trust("acme"))
	wantRefused(t, "major 2", plain, err, ReasonNewerSchema)
	plain, _, err = Open(resign(t, k, data, func(h *Header) { h.Major = 0 }), k.trust("acme"))
	wantRefused(t, "major 0", plain, err, ReasonMalformed)
}

func TestNewerMinorIsReadAndItsExtensionCounted(t *testing.T) {
	k := newKeys(t)
	p := k.params("acme")
	p.Minor, p.Extension = 3, []byte("a field of a later version")
	data, err := Seal(sample(300), p)
	if err != nil {
		t.Fatal(err)
	}
	plain, h, err := Open(data, k.trust("acme"))
	if err != nil || len(plain) != 300 {
		t.Fatalf("%v", err)
	}
	if h.Minor != 3 || h.UnreadExtension != len(p.Extension) {
		t.Errorf("minor %d, %d bytes of extension reported unread", h.Minor, h.UnreadExtension)
	}
	// An extension of this version's own minor is not allowed to hold bytes.
	p.Minor = 0
	if _, err := Seal(sample(10), p); err == nil {
		t.Error("sealed an extension under minor 0")
	}
	bad := resign(t, k, data, func(h *Header) { h.Minor = 0 })
	plain, _, err = Open(bad, k.trust("acme"))
	wantRefused(t, "bytes in the extension of minor 0", plain, err, ReasonMalformed)
}

func TestBindingsHold(t *testing.T) {
	k := newKeys(t)
	a, b := mustSeal(t, k, sample(4000)), mustSeal(t, k, sample(4000))
	ha, hb := mustHeader(t, a), mustHeader(t, b)
	// B's header, signed, over A's ciphertext: the digest matches, the key does not.
	spliced := resign(t, k, b, func(h *Header) {
		h.CipherSHA256 = ha.CipherSHA256
	})
	spliced = append(spliced[:hb.offsets.cipher+0:hb.offsets.cipher+0], a[ha.offsets.cipher:]...)
	plain, _, err := Open(spliced, k.trust("acme"))
	wantRefused(t, "a ciphertext from another seal", plain, err, ReasonTampered)

	// A signed header for another tenant over the same wrapped key and stream:
	// both are bound to the context, so neither opens.
	moved := resign(t, k, a, func(h *Header) { h.Tenant = "other" })
	plain, _, err = Open(moved, k.trust("other"))
	wantRefused(t, "a header moved to another tenant", plain, err, ReasonCannotOpen)

	later := resign(t, k, a, func(h *Header) { h.SealedAt++ })
	plain, _, err = Open(later, k.trust("acme"))
	wantRefused(t, "a header with another time", plain, err, ReasonCannotOpen)
}

func mustHeader(t *testing.T, data []byte) *Header {
	t.Helper()
	h, err := ParseHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestNothingIsDecryptedBeforeTheSignatureAndDigestPass(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(5000))
	h := mustHeader(t, data)
	for name, bad := range map[string][]byte{
		"a changed signature":  flip(data, h.offsets.sig+10),
		"a changed header":     flip(data, h.offsets.recipient+3),
		"a changed ciphertext": flip(data, h.offsets.cipher+100),
		"a cut ciphertext":     data[:len(data)-5],
		"trailing bytes":       append(bytes.Clone(data), 9),
	} {
		tr := k.trust("acme")
		calls := 0
		inner := tr.Recipient
		tr.Recipient = func(id sign.KeyID) (*kem.PrivateKey, time.Time, error) {
			calls++
			return inner(id)
		}
		if plain, _, err := Open(bad, tr); err == nil || plain != nil {
			t.Errorf("%s: accepted", name)
		}
		if calls != 0 {
			t.Errorf("%s: the recipient key was asked for before the checks passed", name)
		}
	}
}

func flip(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 1
	return out
}

func TestRetiredKeys(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(500))
	before, after := at.Add(-time.Hour), at.Add(time.Hour)
	for name, c := range map[string]struct {
		signer, recipient time.Time
		reason            string
	}{
		"a signer retired before sealing":     {before, time.Time{}, ReasonRotatedKey},
		"a recipient retired before sealing":  {time.Time{}, before, ReasonRotatedKey},
		"a signer retired after sealing":      {after, time.Time{}, ""},
		"a recipient retired after sealing":   {time.Time{}, after, ""},
		"a signer retired at the same second": {at, time.Time{}, ""},
	} {
		tr := k.trust("acme")
		s, r := tr.Signer, tr.Recipient
		tr.Signer = func(id sign.KeyID) (*sign.PublicKey, time.Time, error) {
			key, _, err := s(id)
			return key, c.signer, err
		}
		tr.Recipient = func(id sign.KeyID) (*kem.PrivateKey, time.Time, error) {
			key, _, err := r(id)
			return key, c.recipient, err
		}
		plain, _, err := Open(data, tr)
		if c.reason == "" {
			if err != nil || len(plain) != 500 {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		wantRefused(t, name, plain, err, c.reason)
	}
}

func TestNothingOfTheBundleIsInTheClear(t *testing.T) {
	k := newKeys(t)
	secretish := "marker-" + hex.EncodeToString(sample(12))
	plain := []byte(`{"host":{"hostname":"alice-mbp"},"path":"~alice/.claude/settings.json","x":"` + secretish + `"}`)
	data := mustSeal(t, k, bytes.Repeat(plain, 50))
	for _, needle := range []string{"alice-mbp", ".claude", secretish, "hostname", "bundle.json", "settings.json"} {
		for name, form := range map[string][]byte{
			"raw":    []byte(needle),
			"base64": []byte(base64.StdEncoding.EncodeToString([]byte(needle))),
			"hex":    []byte(hex.EncodeToString([]byte(needle))),
		} {
			if bytes.Contains(data, form) {
				t.Errorf("%s of %q is in the sealed bundle", name, needle)
			}
		}
	}
	h := mustHeader(t, data)
	header := string(data[:h.offsets.cipher])
	if strings.Contains(header, "alice") {
		t.Error("the header names the host")
	}
}

func TestDigestsAreComparedInConstantTime(t *testing.T) {
	src, err := os.ReadFile("seal.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "bytes.Equal") || strings.Contains(string(src), "bytes.Compare") {
		t.Error("seal.go compares bytes with a function that stops at the first difference")
	}
	if !strings.Contains(string(src), "subtle.ConstantTimeCompare") {
		t.Error("seal.go does not compare the ciphertext digest in constant time")
	}
}

func TestCoreReadsNoFilesAndOpensNothing(t *testing.T) {
	for _, f := range []string{"seal.go", "keys.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{`"os"`, `"net`, `"os/exec"`, `"path/filepath"`} {
			if strings.Contains(string(src), banned) {
				t.Errorf("%s imports %s", f, banned)
			}
		}
	}
}

func TestKeyFilesRoundTrip(t *testing.T) {
	k := newKeys(t)
	rp, err := EncodeRecipientPrivate(k.rcpt)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseRecipientPrivate(rp)
	if err != nil || back.Public().ID() != k.rcpt.Public().ID() {
		t.Fatalf("recipient private: %v", err)
	}
	pub, err := ParseRecipientPublic(EncodeRecipientPublic(k.rcpt.Public()))
	if err != nil || !pub.Equal(k.rcpt.Public()) {
		t.Fatalf("recipient public: %v", err)
	}
	sk, err := ParseKitSigning(EncodeKitSigning(k.sig))
	if err != nil || sk.Public().ID() != k.sig.Public().ID() {
		t.Fatalf("kit signing: %v", err)
	}
	sp, err := ParseSigningPublic(EncodeSigningPublic(k.sig.Public()))
	if err != nil || !sp.Equal(k.sig.Public()) {
		t.Fatalf("signing public: %v", err)
	}
	// A key that was read opens a bundle sealed to its public half.
	data, err := Seal(sample(100), Params{Tenant: "acme", Signer: sk, To: pub, At: at})
	if err != nil {
		t.Fatal(err)
	}
	tr := k.trust("acme")
	tr.Recipient = func(sign.KeyID) (*kem.PrivateKey, time.Time, error) { return back, time.Time{}, nil }
	tr.Signer = func(sign.KeyID) (*sign.PublicKey, time.Time, error) { return sp, time.Time{}, nil }
	if plain, _, err := Open(data, tr); err != nil || len(plain) != 100 {
		t.Errorf("round trip through key files: %v", err)
	}
}

func TestKeyFileRefusals(t *testing.T) {
	k := newKeys(t)
	rp, _ := EncodeRecipientPrivate(k.rcpt)
	pub := EncodeRecipientPublic(k.rcpt.Public())
	sp := EncodeSigningPublic(k.sig.Public())
	ks := EncodeKitSigning(k.sig)
	for name, c := range map[string]struct {
		text  []byte
		parse func([]byte) error
	}{
		"the wrong kind of key (a public key as private)": {pub, func(b []byte) error { _, err := ParseRecipientPrivate(b); return err }},
		"a signing key as a recipient key":                {ks, func(b []byte) error { _, err := ParseRecipientPrivate(b); return err }},
		"a recipient public key as a signing public key":  {pub, func(b []byte) error { _, err := ParseSigningPublic(b); return err }},
		"a signing public key as a recipient public key":  {sp, func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"a second block":            {append(bytes.Clone(pub), pub...), func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"text after the block":      {append(bytes.Clone(pub), "more\n"...), func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"text before the block":     {append([]byte("hello\n"), pub...), func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"a header line":             {bytes.Replace(pub, []byte("-----\n"), []byte("-----\nX: y\n\n"), 1), func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"empty":                     {nil, func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"too large":                 {bytes.Repeat([]byte("A"), MaxKeyFile+1), func(b []byte) error { _, err := ParseRecipientPrivate(b); return err }},
		"a private key that is cut": {rp[:len(rp)/2], func(b []byte) error { _, err := ParseRecipientPrivate(b); return err }},
		"CRLF line ends (not the form this build writes)":     {bytes.ReplaceAll(pub, []byte("\n"), []byte("\r\n")), func(b []byte) error { _, err := ParseRecipientPublic(b); return err }},
		"a sealed KRYPT key file where a kit key is expected": {bytes.Replace(ks, []byte("MUSTER KIT SIGNING KEY"), []byte("KRYPT SIGNING PRIVATE KEY"), -1), func(b []byte) error { _, err := ParseKitSigning(b); return err }},
	} {
		err := c.parse(c.text)
		if err == nil || !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPrivateKeysAreNotInTheirPublicFiles(t *testing.T) {
	k := newKeys(t)
	priv, _ := k.rcpt.Bytes()
	if bytes.Contains(EncodeRecipientPublic(k.rcpt.Public()), []byte(base64.StdEncoding.EncodeToString(priv))) {
		t.Error("the recipient public file holds the private key")
	}
	if bytes.Contains(EncodeSigningPublic(k.sig.Public()), k.sig.Bytes()) {
		t.Error("the signing public file holds the private key")
	}
}

func FuzzOpenSealed(f *testing.F) {
	k := newKeys(f)
	good := mustSeal(f, k, sample(2500))
	f.Add(good)
	f.Add(good[:len(good)/2])
	f.Add(append(bytes.Clone(good), 0))
	f.Add([]byte(Magic))
	f.Add([]byte{})
	rnd := make([]byte, 600)
	rand.Read(rnd)
	f.Add(append([]byte(Magic), rnd...))
	f.Fuzz(func(t *testing.T, data []byte) {
		plain, _, err := Open(data, k.trust("acme"))
		if err != nil {
			if plain != nil || !errors.Is(err, ErrRefused) {
				t.Fatalf("%v %d", err, len(plain))
			}
			return
		}
		if !bytes.Equal(plain, sample(2500)) {
			t.Fatal("something that was not sealed by this key was accepted")
		}
	})
}

func FuzzKeyFile(f *testing.F) {
	k := newKeys(f)
	rp, _ := EncodeRecipientPrivate(k.rcpt)
	f.Add(rp)
	f.Add(EncodeRecipientPublic(k.rcpt.Public()))
	f.Add(EncodeSigningPublic(k.sig.Public()))
	f.Add(EncodeKitSigning(k.sig))
	f.Add([]byte("-----BEGIN KRYPT RECIPIENT PUBLIC KEY-----\n-----END KRYPT RECIPIENT PUBLIC KEY-----\n"))
	f.Fuzz(func(t *testing.T, text []byte) {
		if p, err := ParseRecipientPublic(text); err == nil && !bytes.Equal(EncodeRecipientPublic(p), text) {
			t.Fatal("a recipient public key does not write back to its own bytes")
		}
		if p, err := ParseSigningPublic(text); err == nil && !bytes.Equal(EncodeSigningPublic(p), text) {
			t.Fatal("a signing public key does not write back to its own bytes")
		}
		if p, err := ParseRecipientPrivate(text); err == nil {
			if again, e := EncodeRecipientPrivate(p); e != nil || !bytes.Equal(again, text) {
				t.Fatal("a recipient private key does not write back to its own bytes")
			}
		}
		if p, err := ParseKitSigning(text); err == nil && !bytes.Equal(EncodeKitSigning(p), text) {
			t.Fatal("a kit signing key does not write back to its own bytes")
		}
	})
}

func TestHeaderFieldsOutOfRangeRefused(t *testing.T) {
	k := newKeys(t)
	data := mustSeal(t, k, sample(10))
	for name, c := range map[string]struct {
		change func(*Header)
		reason string
	}{
		"a tenant that is a path": {func(h *Header) { h.Tenant = "../x" }, ReasonMalformed},
		"no sealing time":         {func(h *Header) { h.SealedAt = 0 }, ReasonMalformed},
		"a sealing time far out":  {func(h *Header) { h.SealedAt = 1<<62 + 1 }, ReasonMalformed},
		"a wrapped key too long":  {func(h *Header) { h.Wrapped = make([]byte, maxWrapped+1) }, ReasonTooLarge},
		"an extension too long": {func(h *Header) {
			h.Minor, h.Extension = 1, make([]byte, maxExtension+1)
		}, ReasonTooLarge},
	} {
		_, err := ParseHeader(resign(t, k, data, c.change))
		wantRefused(t, name, nil, err, c.reason)
	}
}

func TestSealRefusesABundleOverTheLimit(t *testing.T) {
	k := newKeys(t)
	if _, err := Seal(make([]byte, MaxPlain+1), k.params("acme")); err == nil {
		t.Error("sealed a bundle that could never be opened")
	}
}

func TestSealerRefusesOlderSuitesBeforeSealing(t *testing.T) {
	k := newKeys(t)
	weakSig, _ := sign.Generate(suite.Ed25519)
	weakKEM, _ := kem.Generate(suite.X25519)
	for name, c := range map[string]struct {
		signer *sign.PrivateKey
		to     *kem.PublicKey
	}{
		"an older signature scheme": {weakSig, k.rcpt.Public()},
		"an older key wrapping":     {k.sig, weakKEM.Public()},
	} {
		s, err := NewSealer(EncodeKitSigning(c.signer), EncodeRecipientPublic(c.to))
		if s != nil || err == nil {
			t.Errorf("%s: a sealer was made", name)
			continue
		}
		wantRefused(t, name, nil, err, ReasonDowngrade)
	}
}
