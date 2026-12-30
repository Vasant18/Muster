package tenant

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/krypt/sign"
	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/seal"
)

func TestSealKeysAreMadeOnDemand(t *testing.T) {
	h, dir := home(t)
	a := create(t, h, "acme")
	for _, n := range []string{"keys/bundle-recipient.key", "keys/signers"} {
		if _, err := os.Lstat(filepath.Join(dir, "tenants", "acme", n)); err == nil {
			t.Fatalf("a new tenant already has %s", n)
		}
	}
	if _, _, err := a.SealTrust().Recipient(sign.KeyID{1}); !errors.Is(err, seal.ErrUnknownKey) {
		t.Errorf("a tenant with no keys: %v", err)
	}
	pub, err := a.EnsureRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := a.EnsureRecipientKey()
	if err != nil || !again.Equal(pub) {
		t.Errorf("a second call made another key: %v", err)
	}
	signer, err := a.NewKitSigner()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		for name, mode := range map[string]fs.FileMode{
			"keys/bundle-recipient.key": 0o600,
			"keys/signers":              0o700,
			"keys/signers/" + signer.Public().ID().String() + ".pub": 0o600,
		} {
			if m, err := a.Mode(name); err != nil || m.Perm() != mode {
				t.Errorf("%s: %v %v, want %v", name, m, err, mode)
			}
		}
	}
	tr := a.SealTrust()
	if tr.Tenant != "acme" {
		t.Errorf("trust is for %q", tr.Tenant)
	}
	got, retired, err := tr.Signer(signer.Public().ID())
	if err != nil || !got.Equal(signer.Public()) || !retired.IsZero() {
		t.Errorf("signer lookup: %v %v", err, retired)
	}
	priv, retired, err := tr.Recipient(pub.ID())
	if err != nil || priv.Public().ID() != pub.ID() || !retired.IsZero() {
		t.Errorf("recipient lookup: %v %v", err, retired)
	}
	if _, _, err := tr.Signer(sign.KeyID{9}); !errors.Is(err, seal.ErrUnknownKey) {
		t.Errorf("an id the tenant never made: %v", err)
	}
	// What was written can seal and open a bundle.
	data, err := seal.Seal([]byte("hello"), seal.Params{Tenant: "acme", Signer: signer, To: pub, At: clk.T})
	if err != nil {
		t.Fatal(err)
	}
	if plain, _, err := seal.Open(data, tr); err != nil || string(plain) != "hello" {
		t.Errorf("open: %v", err)
	}
	if _, err := h.Open("acme"); err != nil {
		t.Errorf("a tenant with these keys no longer opens: %v", err)
	}
}

func TestSealTrustIsOneTenants(t *testing.T) {
	h, _ := home(t)
	a, b := create(t, h, "acme"), create(t, h, "other")
	pa, _ := a.EnsureRecipientKey()
	sa, _ := a.NewKitSigner()
	if _, err := b.EnsureRecipientKey(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.SealTrust().Signer(sa.Public().ID()); !errors.Is(err, seal.ErrUnknownKey) {
		t.Errorf("another tenant's signer is known: %v", err)
	}
	if _, _, err := b.SealTrust().Recipient(pa.ID()); !errors.Is(err, seal.ErrUnknownKey) {
		t.Errorf("another tenant's recipient key is known: %v", err)
	}
}

func TestSealTrustRefusesBadKeyFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	h, dir := home(t)
	a := create(t, h, "acme")
	pub, _ := a.EnsureRecipientKey()
	s1, _ := a.NewKitSigner()
	s2, _ := a.NewKitSigner()
	keys := filepath.Join(dir, "tenants", "acme", "keys")
	id1, id2 := s1.Public().ID().String(), s2.Public().ID().String()
	tr := a.SealTrust()

	// A file named for one key that holds another.
	b2, _ := os.ReadFile(filepath.Join(keys, "signers", id2+".pub"))
	os.Remove(filepath.Join(keys, "signers", id1+".pub"))
	os.WriteFile(filepath.Join(keys, "signers", id1+".pub"), b2, 0o600)
	if _, _, err := tr.Signer(s1.Public().ID()); reasonOf(err) != seal.ReasonBadKey {
		t.Errorf("a file that holds another key: %v", err)
	}

	// A loose mode.
	os.Chmod(filepath.Join(keys, "signers", id2+".pub"), 0o644)
	if _, _, err := tr.Signer(s2.Public().ID()); !errors.Is(err, ErrLooseMode) {
		t.Errorf("a signer file others can read: %v", err)
	}
	os.Chmod(filepath.Join(keys, "signers", id2+".pub"), 0o600)
	os.Chmod(filepath.Join(keys, "bundle-recipient.key"), 0o640)
	if _, _, err := tr.Recipient(pub.ID()); !errors.Is(err, ErrLooseMode) {
		t.Errorf("a recipient key others can read: %v", err)
	}
	os.Chmod(filepath.Join(keys, "bundle-recipient.key"), 0o600)

	// A link in place of a signer file.
	target := filepath.Join(dir, "elsewhere.pub")
	os.WriteFile(target, b2, 0o600)
	os.Remove(filepath.Join(keys, "signers", id2+".pub"))
	os.Symlink(target, filepath.Join(keys, "signers", id2+".pub"))
	if _, _, err := tr.Signer(s2.Public().ID()); reasonOf(err) != ReasonLink {
		t.Errorf("a link: %v", err)
	}

	// Not a key at all, and a file that is far too large.
	os.Remove(filepath.Join(keys, "signers", id2+".pub"))
	os.WriteFile(filepath.Join(keys, "signers", id2+".pub"), []byte("not a key\n"), 0o600)
	if _, _, err := tr.Signer(s2.Public().ID()); reasonOf(err) != seal.ReasonBadKey {
		t.Errorf("text that is not a key: %v", err)
	}
	os.WriteFile(filepath.Join(keys, "signers", id2+".pub"), bytes.Repeat([]byte("A"), seal.MaxKeyFile+1), 0o600)
	if _, _, err := tr.Signer(s2.Public().ID()); reasonOf(err) != ReasonTooLarge {
		t.Errorf("a file over the limit: %v", err)
	}
}

func TestSealedKeysRotate(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	oldRcpt, _ := a.EnsureRecipientKey()
	oldSigner, _ := a.NewKitSigner()
	oldColl, _ := a.Key()
	newColl, err := a.RotateKey(clk)
	if err != nil {
		t.Fatal(err)
	}
	cur, err := a.EnsureRecipientKey()
	if err != nil || cur.Equal(oldRcpt) {
		t.Fatalf("the recipient key was not replaced: %v", err)
	}
	log, err := a.ReadFile("keys/rotations.log", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	stamp := "2027-01-08T09:12:44Z "
	want := stamp + KeyID(oldColl) + " " + newColl + "\n" +
		stamp + oldRcpt.ID().String() + " " + cur.ID().String() + " bundle-recipient\n" +
		stamp + oldSigner.Public().ID().String() + " - bundle-signer\n"
	if string(log) != want {
		t.Errorf("rotation log:\n%s\nwant:\n%s", log, want)
	}
	if runtime.GOOS != "windows" {
		if m, err := a.Mode("keys/bundle-recipient.key." + oldRcpt.ID().String()); err != nil || m.Perm() != 0o400 {
			t.Errorf("the old recipient key: %v %v", m, err)
		}
	}
	tr := a.SealTrust()
	priv, retired, err := tr.Recipient(oldRcpt.ID())
	if err != nil || priv.Public().ID() != oldRcpt.ID() || !retired.Equal(clk.T) {
		t.Errorf("the old recipient key: %v retired %v", err, retired)
	}
	if _, retired, err := tr.Recipient(cur.ID()); err != nil || !retired.IsZero() {
		t.Errorf("the new recipient key: %v retired %v", err, retired)
	}
	if _, retired, err := tr.Signer(oldSigner.Public().ID()); err != nil || !retired.Equal(clk.T) {
		t.Errorf("the old signer: %v retired %v", err, retired)
	}
	// A bundle sealed before the rotation still opens; one after does not.
	for name, c := range map[string]struct {
		at   time.Time
		want string
	}{"before": {clk.T.Add(-time.Hour), ""}, "after": {clk.T.Add(time.Hour), seal.ReasonRotatedKey}} {
		data, err := seal.Seal([]byte("x"), seal.Params{Tenant: "acme", Signer: oldSigner, To: oldRcpt, At: c.at})
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = seal.Open(data, tr)
		var re *seal.RefusedError
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s the rotation: %v", name, err)
		case c.want != "" && (!errors.As(err, &re) || re.Reason != c.want):
			t.Errorf("%s the rotation: %v", name, err)
		}
	}
	// A second rotation retires the new key and a signer made since, and
	// does not log the old signer again.
	s2, _ := a.NewKitSigner()
	clk2 := clk
	clk2.T = clk.T.Add(time.Hour)
	if _, err := a.RotateKey(clk2); err != nil {
		t.Fatal(err)
	}
	log, _ = a.ReadFile("keys/rotations.log", 1<<20)
	if n := strings.Count(string(log), oldSigner.Public().ID().String()); n != 1 {
		t.Errorf("the first signer is logged %d times", n)
	}
	if !strings.Contains(string(log), s2.Public().ID().String()+" - bundle-signer") {
		t.Errorf("the second signer is not logged:\n%s", log)
	}
	if _, retired, _ := a.SealTrust().Recipient(cur.ID()); !retired.Equal(clk2.T) {
		t.Errorf("the second recipient key retired at %v", retired)
	}
	if _, err := h.Open("acme"); err != nil {
		t.Errorf("reopen after rotation: %v", err)
	}
}

// A rotation that stops at a sealed-bundle key has already replaced the
// collection key, so it must still be logged.
func TestRotationStoppedAtSealedKeysIsStillLogged(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	signer, _ := a.NewKitSigner()
	oldColl, _ := a.Key()
	if err := a.WriteFile("keys/bundle-recipient.key", []byte("not a key\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RotateKey(clk); err == nil {
		t.Fatal("a rotation with a recipient key that cannot be read reported success")
	}
	log, err := a.ReadFile("keys/rotations.log", 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{KeyID(oldColl) + " ", signer.Public().ID().String() + " - bundle-signer"} {
		if !strings.Contains(string(log), want) {
			t.Errorf("the log has no %q:\n%s", want, log)
		}
	}
}

// A rotation that stopped after keeping the old recipient key can be run again.
func TestRotationRunsAgainAfterTheOldKeyWasKept(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	old, _ := a.EnsureRecipientKey()
	text, err := a.ReadFile("keys/bundle-recipient.key", 1<<16)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.WriteFile("keys/bundle-recipient.key."+old.ID().String(), text); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RotateKey(clk); err != nil {
		t.Fatal(err)
	}
	cur, err := a.EnsureRecipientKey()
	if err != nil || cur.Equal(old) {
		t.Errorf("the recipient key was not replaced: %v", err)
	}
	if _, retired, err := a.SealTrust().Recipient(old.ID()); err != nil || !retired.Equal(clk.T) {
		t.Errorf("the old recipient key: %v retired %v", err, retired)
	}
}

func TestRotationWithoutSealedKeysMakesNone(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	if _, err := a.RotateKey(clk); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Mode("keys/bundle-recipient.key"); err == nil {
		t.Error("a rotation made a recipient key for a tenant that never used sealed bundles")
	}
	if _, err := a.Mode("keys/signers"); err == nil {
		t.Error("a rotation made a signers folder")
	}
}

func TestSignerLimitIsReportedWithItsCount(t *testing.T) {
	old := maxSigners
	maxSigners = 3
	defer func() { maxSigners = old }()
	h, _ := home(t)
	a := create(t, h, "acme")
	for range 3 {
		if _, err := a.NewKitSigner(); err != nil {
			t.Fatal(err)
		}
	}
	_, err := a.NewKitSigner()
	var re *RefusedError
	if !errors.As(err, &re) || re.Reason != ReasonTooManySigners || !strings.Contains(re.Detail, "3") {
		t.Errorf("the fourth signer: %v", err)
	}
	if ids, _ := a.signerIDs(); len(ids) != 3 {
		t.Errorf("%d signers kept", len(ids))
	}
}

func TestRequiresSignedBundles(t *testing.T) {
	for name, c := range map[string]struct {
		toml           string
		require, wrong bool
		fails          bool
	}{
		"not set":                   {"name = \"x\"\n", false, false, false},
		"false":                     {"require_signed_bundles = false\n", false, false, false},
		"true":                      {"require_signed_bundles = true\n", true, false, false},
		"a string that says false":  {"require_signed_bundles = \"false\"\n", true, true, false},
		"a string that says true":   {"require_signed_bundles = \"true\"\n", true, true, false},
		"the number zero":           {"require_signed_bundles = 0\n", true, true, false},
		"an array":                  {"require_signed_bundles = [false]\n", true, true, false},
		"a table":                   {"[require_signed_bundles]\nx = 1\n", true, true, false},
		"the key set twice":         {"require_signed_bundles = false\nrequire_signed_bundles = true\n", false, false, true},
		"text that is not TOML":     {"require_signed_bundles = \n", false, false, true},
		"a key with other spelling": {"Require_Signed_Bundles = true\n", true, true, false},
		"other spelling and false":  {"Require_Signed_Bundles = false\n", false, false, false},
		"two spellings, one true":   {"require_signed_bundles = false\nRequire_signed_bundles = true\n", true, true, false},
		"set after another table":   {"[x]\ny = 1\n", false, false, false},
		"true under another table":  {"[x]\nrequire_signed_bundles = true\n", true, true, false},
		"false under a table":       {"[x]\nrequire_signed_bundles = false\n", false, false, false},
		"under a list of tables":    {"[[saas_accounts]]\nvendor = \"v\"\nrequire_signed_bundles = true\n", true, true, false},
		"deep in inline tables":     {"x = [{y = {require_signed_bundles = 1}}]\n", true, true, false},
		"an unreadable (huge) file": {strings.Repeat("# c\n", 300000), false, false, true},
	} {
		h, _ := home(t)
		a := create(t, h, "acme")
		if err := a.WriteFile("tenant.toml", []byte(c.toml)); err != nil {
			t.Fatal(err)
		}
		require, wrong, err := a.RequiresSignedBundles(toml.Unmarshal)
		if (err != nil) != c.fails || (err != nil && reasonOf(err) != ReasonSettingsUnreadable) {
			t.Errorf("%s: error %v", name, err)
			continue
		}
		if err == nil && (require != c.require || wrong != c.wrong) {
			t.Errorf("%s: require %v wrong kind %v, want %v %v", name, require, wrong, c.require, c.wrong)
		}
	}
	h, dir := home(t)
	a := create(t, h, "acme")
	os.Remove(filepath.Join(dir, "tenants", "acme", "tenant.toml"))
	if _, _, err := a.RequiresSignedBundles(toml.Unmarshal); reasonOf(err) != ReasonSettingsUnreadable {
		t.Errorf("no tenant.toml: %v", err)
	}
	if runtime.GOOS != "windows" {
		b := create(t, h, "other")
		os.Chmod(filepath.Join(dir, "tenants", "other", "tenant.toml"), 0o644)
		if _, _, err := b.RequiresSignedBundles(toml.Unmarshal); reasonOf(err) != ReasonSettingsUnreadable {
			t.Errorf("a tenant.toml others can read: %v", err)
		}
	}
}

func TestSettingsRequireSignedBundles(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	body, _ := a.ReadFile("tenant.toml", 1<<20)
	if err := a.WriteFile("tenant.toml", append(body, "require_signed_bundles = true\n"...)); err != nil {
		t.Fatal(err)
	}
	s, err := a.Settings(toml.Unmarshal)
	if err != nil || !s.RequireSignedBundles {
		t.Errorf("settings: %v %+v", err, s)
	}
	if !strings.Contains(string(body), TenantSchema) || TenantSchema != "muster.tenant/1.3" {
		t.Errorf("the schema this build writes is %s", TenantSchema)
	}
}

func TestSignedLatest(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	host := model.HostID("acme", "locator")
	if at, err := a.SignedLatest(host); err != nil || !at.IsZero() {
		t.Fatalf("nothing noted yet: %v %v", at, err)
	}
	sum := strings.Repeat("ab", 32)
	t1, t2 := clk.T, clk.T.Add(time.Hour)
	if err := a.StoreBundle(host, "acme-alice-20270108T091244Z.muster.tgz", []byte("x"), sum); err != nil {
		t.Fatal(err)
	}
	if err := a.NoteSigned(host, t2, sum); err != nil {
		t.Fatal(err)
	}
	if at, err := a.SignedLatest(host); err != nil || !at.Equal(t2) {
		t.Fatalf("latest %v %v", at, err)
	}
	// An older bundle never moves it back.
	if err := a.NoteSigned(host, t1, sum); err != nil {
		t.Fatal(err)
	}
	if at, _ := a.SignedLatest(host); !at.Equal(t2) {
		t.Errorf("the mark went back to %v", at)
	}
	if m, err := a.Mode("bundles/" + string(host) + "/signed-latest"); runtime.GOOS != "windows" && (err != nil || m.Perm() != 0o600) {
		t.Errorf("mode %v %v", m, err)
	}
	for name, body := range map[string]string{"garbage": "not a time\n", "empty": "", "a time and no digest": "2027-01-08T09:12:44Z\n",
		"a digest that is not hex": "2027-01-08T09:12:44Z " + strings.Repeat("zz", 32) + "\n",
		"a digest cut short":       "2027-01-08T09:12:44Z abab\n", "too long to read": strings.Repeat("a", 300)} {
		if err := a.WriteFile("bundles/"+string(host)+"/signed-latest", []byte(body)); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SignedLatest(host); reasonOf(err) != ReasonLedger {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := a.NoteSigned("not a host", t1, sum); reasonOf(err) != ReasonBadName {
		t.Errorf("a name that is not a host: %v", err)
	}
	if _, err := a.SignedLatest("hst_../../x"); err == nil {
		t.Error("a host name that leaves the folder was read")
	}
}

func TestSealKeysOfOtherSortsAreNotMistaken(t *testing.T) {
	h, dir := home(t)
	a := create(t, h, "acme")
	a.EnsureRecipientKey()
	keys := filepath.Join(dir, "tenants", "acme", "keys")
	for _, n := range []string{"bundle-recipient.key.zz", "bundle-recipient.key.", "collection.key.0123456789abcdef"} {
		os.WriteFile(filepath.Join(keys, n), []byte("x"), 0o400)
	}
	if _, _, err := a.SealTrust().Recipient(sign.KeyID{7}); !errors.Is(err, seal.ErrUnknownKey) {
		t.Errorf("an id that names no file: %v", err)
	}
}

func TestSealKeyFilesMustBeWhatTheirNamesSay(t *testing.T) {
	h, dir := home(t)
	a := create(t, h, "acme")
	if _, err := a.NewKitSigner(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.EnsureRecipientKey(); err != nil {
		t.Fatal(err)
	}
	keys := filepath.Join(dir, "tenants", "acme", "keys")
	if err := os.WriteFile(filepath.Join(keys, "signers", "notes.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ids, err := a.signerIDs(); err != nil || len(ids) != 1 {
		t.Errorf("a stray file counted as a signer: %v %v", ids, err)
	}
	current, err := os.ReadFile(filepath.Join(keys, "bundle-recipient.key"))
	if err != nil {
		t.Fatal(err)
	}
	other := sign.KeyID{7}
	if err := os.WriteFile(filepath.Join(keys, "bundle-recipient.key."+other.String()), current, 0o400); err != nil {
		t.Fatal(err)
	}
	if k, _, err := a.SealTrust().Recipient(other); k != nil || reasonOf(err) != seal.ReasonBadKey {
		t.Errorf("a key kept under another key's ID: %v", err)
	}
}
