package tenant

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
)

var clk = clock.Fixed{T: time.Date(2027, 1, 8, 9, 12, 44, 0, time.UTC)}

func home(t *testing.T) (*Home, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "home")
	h, err := OpenHome(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, dir
}

func create(t *testing.T, h *Home, slug string) *Tenant {
	t.Helper()
	tn, err := h.Create(slug, "Acme \"Ltd\"\n", clk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tn.Close() })
	return tn
}

func reasonOf(err error) string {
	var re *RefusedError
	if errors.As(err, &re) {
		return re.Reason
	}
	return ""
}

func TestTenantInitLayoutAndModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	h, dir := home(t)
	tn := create(t, h, "acme")
	want := map[string]fs.FileMode{
		"":                    0o700,
		"keys":                0o700,
		"bundles":             0o700,
		"repos":               0o700,
		"snapshots":           0o700,
		"reports":             0o700,
		"keys/collection.key": 0o600,
		"tenant.toml":         0o600,
	}
	for name, mode := range want {
		fi, err := os.Lstat(filepath.Join(dir, "tenants", "acme", name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%q: %v, %v; want %v", name, fi.Mode(), err, mode)
		}
	}
	if fi, _ := os.Lstat(dir); fi.Mode().Perm() != 0o700 {
		t.Errorf("home mode %v", fi.Mode())
	}
	key, err := tn.Key()
	if err != nil || len(key) != 32 {
		t.Fatalf("key: %v", err)
	}
	if id := KeyID(key); len(id) != 16 || strings.Trim(id, "0123456789abcdef") != "" {
		t.Errorf("key id %q", id)
	}
	toml, _ := tn.ReadFile("tenant.toml", 1<<20)
	if !strings.Contains(string(toml), `name = "Acme \"Ltd\"\u000A"`) || !strings.Contains(string(toml), `schema = "muster.tenant/1.2"`) {
		t.Errorf("tenant.toml:\n%s", toml)
	}
	if _, err := h.Create("acme", "again", clk); !errors.Is(err, ErrExists) {
		t.Errorf("second create: %v", err)
	}
	if got, _ := h.List(); len(got) != 1 || got[0] != "acme" {
		t.Errorf("list %v", got)
	}
	again, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

func TestLooseModesRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix modes")
	}
	h, dir := home(t)
	create(t, h, "acme")
	tdir := filepath.Join(dir, "tenants", "acme")
	for name, loose := range map[string]fs.FileMode{
		"":                    0o750,
		"keys":                0o705,
		"keys/collection.key": 0o640,
		"snapshots":           0o770,
	} {
		p := filepath.Join(tdir, name)
		fi, _ := os.Lstat(p)
		os.Chmod(p, loose)
		if _, err := h.Open("acme"); !errors.Is(err, ErrLooseMode) {
			t.Errorf("%q at %v: %v", name, loose, err)
		}
		os.Chmod(p, fi.Mode().Perm())
	}
	os.Chmod(filepath.Join(tdir, "tenant.toml"), 0o644)
	tn, err := h.Open("acme")
	if err != nil {
		t.Fatal(err)
	}
	defer tn.Close()
	if _, err := tn.ReadFile("tenant.toml", 1<<20); !errors.Is(err, ErrLooseMode) {
		t.Errorf("loose tenant.toml: %v", err)
	}
	os.Chmod(dir, 0o770)
	if _, err := OpenHome(dir); !errors.Is(err, ErrLooseMode) {
		t.Errorf("group-writable home: %v", err)
	}
	os.Chmod(dir, 0o700)
}

func TestTenantPathEscapeRefused(t *testing.T) {
	h, dir := home(t)
	a := create(t, h, "acme")
	create(t, h, "other")
	other := filepath.Join(dir, "tenants", "other")

	for _, name := range []string{"../other/tenant.toml", "/etc/passwd", "keys/../../other/tenant.toml", "a//b", "./tenant.toml", ""} {
		if _, err := a.ReadFile(name, 1<<20); !errors.Is(err, ErrRefused) {
			t.Errorf("ReadFile(%q) = %v", name, err)
		}
		if err := a.WriteFile(name, []byte("x")); !errors.Is(err, ErrRefused) {
			t.Errorf("WriteFile(%q) = %v", name, err)
		}
	}
	adir := filepath.Join(dir, "tenants", "acme")
	os.Symlink(filepath.Join(other, "tenant.toml"), filepath.Join(adir, "owners.csv"))
	os.Symlink("tenant.toml", filepath.Join(adir, "inside.toml"))
	os.Symlink(filepath.Join(other, "keys"), filepath.Join(adir, "otherkeys"))
	os.Symlink("keys", filepath.Join(adir, "keylink"))
	for _, name := range []string{"owners.csv", "inside.toml", "otherkeys/collection.key", "keylink/collection.key"} {
		if _, err := a.ReadFile(name, 1<<20); !errors.Is(err, ErrRefused) {
			t.Errorf("ReadFile through link %q = %v", name, err)
		}
	}
	if err := a.WriteFile("owners.csv", []byte("x")); reasonOf(err) != ReasonLink {
		t.Errorf("WriteFile over a link = %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, "tenant.toml")); string(b) == "x" {
		t.Error("write went through a link into another tenant")
	}
	if _, err := h.Open("../acme"); reasonOf(err) != ReasonBadSlug {
		t.Errorf("bad slug: %v", err)
	}
	// A tenant directory replaced by a link to another tenant.
	os.Rename(adir, adir+"-moved")
	os.Symlink(other, adir)
	if _, err := h.Open("acme"); reasonOf(err) != ReasonLink {
		t.Errorf("tenant dir is a link: %v", err)
	}
}

func TestWrongTenantBundleRefused(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	b := create(t, h, "other")
	keyA, _ := a.Key()
	keyB, _ := b.Key()

	if _, err := a.AcceptBundle("other", KeyID(keyB), clk.T); reasonOf(err) != ReasonWrongTenant {
		t.Errorf("bundle of another tenant: %v", err)
	}
	if _, err := a.AcceptBundle("acme", KeyID(keyB), clk.T); reasonOf(err) != ReasonUnknownKey {
		t.Errorf("another tenant's key: %v", err)
	}
	acc, err := a.AcceptBundle("acme", KeyID(keyA), clk.T)
	if err != nil || string(acc.Key) != string(keyA) || acc.Note != nil {
		t.Errorf("own key: %v", err)
	}
	acc, err = a.AcceptBundle("acme", "none", clk.T)
	if err != nil || acc.Key != nil || acc.Note == nil || acc.Note.Reason != ReasonUnkeyedNotes {
		t.Errorf("unkeyed: %+v, %v", acc, err)
	}
	host := model.HostID("acme", "loc")
	name := "acme-alice-20270108T091244Z.muster.tgz"
	sum := strings.Repeat("ab", 32)
	if err := a.StoreBundle(host, "other-alice-20270108T091244Z.muster.tgz", []byte("x"), sum); reasonOf(err) != ReasonBadName {
		t.Errorf("storing another tenant's bundle name: %v", err)
	}
	for _, bad := range []string{"../x.muster.tgz", "acme-a-20270108T091244Z.muster.tgz/x"} {
		if err := a.StoreBundle(host, bad, []byte("x"), sum); reasonOf(err) != ReasonBadName {
			t.Errorf("bad name %q: %v", bad, err)
		}
	}
	if err := a.StoreBundle("hst_../../x", name, []byte("x"), sum); reasonOf(err) != ReasonBadName {
		t.Errorf("bad host: %v", err)
	}
	if err := a.StoreBundle(host, name, []byte("x"), sum); err != nil {
		t.Fatal(err)
	}
	if err := a.StoreBundle(host, name, []byte("y"), sum); !errors.Is(err, ErrExists) {
		t.Errorf("second store: %v", err)
	}
	if m, _ := a.Mode("bundles/" + string(host) + "/" + name); runtime.GOOS != "windows" && m.Perm() != 0o400 {
		t.Errorf("stored bundle mode %v", m)
	}
}

func TestFingerprintsDifferAcrossTenants(t *testing.T) {
	h, _ := home(t)
	keyA, _ := create(t, h, "acme").Key()
	keyB, _ := create(t, h, "other").Key()
	if KeyID(keyA) == KeyID(keyB) || model.HostLocator(keyA, "m-1", false) == model.HostLocator(keyB, "m-1", false) {
		t.Error("two tenants share a key or a fingerprint")
	}
}

func TestRotateKey(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	old, _ := a.Key()
	newID, err := a.RotateKey(clk)
	if err != nil {
		t.Fatal(err)
	}
	cur, _ := a.Key()
	if KeyID(cur) != newID || newID == KeyID(old) {
		t.Errorf("rotation ids")
	}
	if ids, _ := a.OldKeyIDs(); len(ids) != 1 || ids[0] != KeyID(old) {
		t.Errorf("old ids %v", ids)
	}
	acc, err := a.AcceptBundle("acme", KeyID(old), clk.T.Add(-time.Hour))
	if err != nil || string(acc.Key) != string(old) {
		t.Errorf("bundle made with the old key before the rotation: %v", err)
	}
	if _, err := a.AcceptBundle("acme", KeyID(old), clk.T.Add(time.Hour)); reasonOf(err) != ReasonRotatedKey {
		t.Errorf("old key after the rotation: %v", err)
	}
	log, err := a.ReadFile("keys/rotations.log", 1<<20)
	if err != nil || string(log) != "2027-01-08T09:12:44Z "+KeyID(old)+" "+newID+"\n" {
		t.Errorf("rotation log %q, %v", log, err)
	}
	if m, _ := a.Mode("keys/collection.key." + KeyID(old)); runtime.GOOS != "windows" && m.Perm() != 0o400 {
		t.Errorf("old key mode %v", m)
	}
	if _, err := h.Open("acme"); err != nil {
		t.Errorf("reopen after rotation: %v", err)
	}
}

func TestSettings(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	decode := func(_ []byte, v any) error {
		*v.(*Settings) = Settings{Schema: "muster.tenant/1.0", Name: "Acme", Slug: "acme", Created: "2027-01-08T09:12:44Z"}
		return nil
	}
	s, err := a.Settings(decode)
	if err != nil || s.HostStaleDays != 30 || s.AcceptMaxDays != 365 {
		t.Errorf("settings %+v, %v", s, err)
	}
	wrong := func(_ []byte, v any) error {
		*v.(*Settings) = Settings{Schema: "muster.tenant/1.0", Slug: "other"}
		return nil
	}
	if _, err := a.Settings(wrong); reasonOf(err) != ReasonWrongTenant {
		t.Errorf("tenant.toml of another tenant: %v", err)
	}
	newer := func(_ []byte, v any) error {
		*v.(*Settings) = Settings{Schema: "muster.tenant/2.0", Slug: "acme"}
		return nil
	}
	if _, err := a.Settings(newer); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer schema: %v", err)
	}
}

func TestSettingsSaaSAccounts(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	with := func(accounts ...string) func([]byte, any) error {
		return func(_ []byte, v any) error {
			*v.(*Settings) = Settings{Schema: "muster.tenant/1.1", Slug: "acme", SaaSAccounts: accounts}
			return nil
		}
	}
	s, err := a.Settings(with("microsoft:8d1f2c3a-0000-4000-8000-000000000000", "google:acme.example", "github:acme"))
	if err != nil || !s.OwnsSaaSAccount("google", "acme.example") || !s.OwnsSaaSAccount("github", "acme") {
		t.Fatalf("listed accounts: %+v, %v", s.SaaSAccounts, err)
	}
	if s.OwnsSaaSAccount("google", "other.example") || s.OwnsSaaSAccount("slack", "acme.example") {
		t.Error("an account that is not listed, or listed for another vendor, is owned")
	}
	for name, list := range map[string][]string{
		"unknown vendor":  {"salesforce:acme"},
		"no separator":    {"acme.example"},
		"empty account":   {"google:"},
		"control byte":    {"google:acme\n.example"},
		"duplicate":       {"slack:T012AB3C4", "slack:T012AB3C4"},
		"too long":        {"okta:" + strings.Repeat("a", 254)},
		"too many":        manyAccounts(101),
		"whitespace only": {"github:   "},
	} {
		if _, err := a.Settings(with(list...)); reasonOf(err) != ReasonBadName {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSettingsLowCodeAccounts(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	with := func(accounts ...string) func([]byte, any) error {
		return func(_ []byte, v any) error {
			*v.(*Settings) = Settings{Schema: "muster.tenant/1.1", Slug: "acme", LowCodeAccounts: accounts}
			return nil
		}
	}
	var tooMany []string
	for i := range 101 {
		tooMany = append(tooMany, "n8n:host"+strconv.Itoa(i))
	}
	s, err := a.Settings(with("n8n:n8n.acme.example", "zapier:acme", "agentforce:00D000000000000EAA"))
	if err != nil || !s.OwnsLowCodeAccount("n8n", "n8n.acme.example") || !s.OwnsLowCodeAccount("agentforce", "00D000000000000EAA") {
		t.Fatalf("listed accounts: %+v, %v", s.LowCodeAccounts, err)
	}
	if s.OwnsLowCodeAccount("n8n", "other.example") || s.OwnsLowCodeAccount("zapier", "n8n.acme.example") || s.OwnsLowCodeAccount("agentforce", "00d000000000000eaa") {
		t.Error("an account that is not listed, listed for another platform or written in another case is owned")
	}
	for name, list := range map[string][]string{
		"unknown platform": {"make:acme"},
		"no separator":     {"acme"},
		"empty account":    {"zapier:"},
		"control byte":     {"n8n:acme\n.example"},
		"duplicate":        {"zapier:acme", "zapier:acme"},
		"too long":         {"n8n:" + strings.Repeat("a", 254)},
		"too many":         tooMany,
		"whitespace only":  {"zapier:   "},
	} {
		if _, err := a.Settings(with(list...)); reasonOf(err) != ReasonBadName {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSettingsMSPBranding(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	with := func(name, logo string) func([]byte, any) error {
		return func(_ []byte, v any) error {
			*v.(*Settings) = Settings{Schema: "muster.tenant/1.2", Slug: "acme", MSPName: name, MSPLogo: logo}
			return nil
		}
	}
	s, err := a.Settings(with("Northwind IT", "branding/logo.png"))
	if err != nil || s.MSPName != "Northwind IT" || s.MSPLogo != "branding/logo.png" {
		t.Fatalf("settings %+v, %v", s, err)
	}
	if s, err := a.Settings(with("", "")); err != nil || s.MSPName != "" || s.MSPLogo != "" {
		t.Errorf("no branding: %+v, %v", s, err)
	}
	// A path that leaves the tenant is not a settings error: the report says
	// it did not use the logo. What may be read is decided when it is read.
	if _, err := a.Settings(with("Northwind IT", "../other/logo.png")); err != nil {
		t.Errorf("a logo path outside the tenant must not stop every command: %v", err)
	}
	for name, c := range map[string][2]string{
		"name too long":      {strings.Repeat("a", 101), ""},
		"name control":       {"North\x1b[2Jwind", ""},
		"name line break":    {"North\nwind", ""},
		"name only spaces":   {"   ", ""},
		"name bidi override": {"North\u202ewind", ""},
		"logo too long":      {"", strings.Repeat("a", 201)},
		"logo control":       {"", "logo\x00.png"},
		"logo only spaces":   {"", "  "},
	} {
		if _, err := a.Settings(with(c[0], c[1])); reasonOf(err) != ReasonBadName {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestStoreLowCodeNeverReplaces(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	name := "20270108T091244Z-n8n-0123456789ab.json.gz"
	if err := a.StoreLowCode(name, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := a.StoreLowCode(name, []byte("two")); err == nil {
		t.Error("a stored import was replaced")
	}
	if m, err := a.Mode("lowcode/" + name); err != nil || m.Perm() != 0o400 {
		t.Errorf("mode %v, %v", m, err)
	}
	for _, bad := range []string{"../x.json.gz", "20270108T091244Z-make-0123456789ab.json.gz", "x.json.gz", "20270108T091244Z-n8n-0123456789ab.json"} {
		if a.StoreLowCode(bad, nil) == nil || ValidLowCodeName(bad) {
			t.Errorf("%q was accepted as a stored import name", bad)
		}
	}
}

func TestSettingsNetwork(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	with := func(f func(*Settings)) func([]byte, any) error {
		return func(_ []byte, v any) error {
			s := Settings{Schema: "muster.tenant/1.2", Slug: "acme"}
			f(&s)
			*v.(*Settings) = s
			return nil
		}
	}
	s, err := a.Settings(with(func(s *Settings) {
		s.NetworkSources = []string{"zeek:hq-sensor", "proxy:zscaler", "veil:ci-runners"}
		s.NetworkScope = []string{"10.20.0.0/16", "2001:db8:20::/48", ".corp.acme.example"}
		s.NetworkShared = []string{"10.20.0.53", "203.0.113.7"}
	}))
	if err != nil || !s.ListsNetworkSource("zeek:hq-sensor") || s.ListsNetworkSource("zeek:other") {
		t.Fatalf("listed sources: %+v, %v", s.NetworkSources, err)
	}
	if s.NetworkWindowDays != 30 || s.NetworkAddressDays != 1 {
		t.Errorf("defaults %d, %d", s.NetworkWindowDays, s.NetworkAddressDays)
	}
	bad := map[string]func(*Settings){
		"source without a prefix":  func(s *Settings) { s.NetworkSources = []string{"hq-sensor"} },
		"source with a bad prefix": func(s *Settings) { s.NetworkSources = []string{"squid:a"} },
		"source with a newline":    func(s *Settings) { s.NetworkSources = []string{"zeek:a\nb"} },
		"source repeated":          func(s *Settings) { s.NetworkSources = []string{"zeek:a", "zeek:a"} },
		"source too long":          func(s *Settings) { s.NetworkSources = []string{"zeek:" + strings.Repeat("a", 65)} },
		"scope not a network":      func(s *Settings) { s.NetworkScope = []string{"10.20.0.1"} },
		"scope zero bits":          func(s *Settings) { s.NetworkScope = []string{"0.0.0.0/0"} },
		"scope suffix no dot":      func(s *Settings) { s.NetworkScope = []string{"corp.acme.example"} },
		"scope suffix bad":         func(s *Settings) { s.NetworkScope = []string{".corp acme"} },
		"shared not an address":    func(s *Settings) { s.NetworkShared = []string{"10.20.0.0/24"} },
		"shared zone":              func(s *Settings) { s.NetworkShared = []string{"fe80::1%eth0"} },
		"window over 90":           func(s *Settings) { s.NetworkWindowDays = 91 },
		"window negative":          func(s *Settings) { s.NetworkWindowDays = -1 },
		"address days over 7":      func(s *Settings) { s.NetworkAddressDays = 8 },
		"too many sources": func(s *Settings) {
			for i := range 101 {
				s.NetworkSources = append(s.NetworkSources, "zeek:s"+strconv.Itoa(i))
			}
		},
	}
	for name, f := range bad {
		if _, err := a.Settings(with(f)); reasonOf(err) != ReasonBadName {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := a.Settings(with(func(s *Settings) { s.NetworkWindowDays, s.NetworkAddressDays = 90, 7 })); err != nil {
		t.Errorf("the largest windows: %v", err)
	}
}

func TestStoreNetwork(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	name := "20270108T100000Z-3f9a0c1d2e4b.json.gz"
	if err := a.StoreNetwork(name, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := a.StoreNetwork(name, []byte("y")); err == nil {
		t.Error("a stored import was replaced")
	}
	if mode, err := a.Mode("network/" + name); err != nil || runtime.GOOS != "windows" && mode.Perm() != 0o400 {
		t.Errorf("mode %v, %v", mode, err)
	}
	for _, bad := range []string{"../x.json.gz", "20270108T100000Z-3F9A0C1D2E4B.json.gz", "x.json.gz", name + "x"} {
		if err := a.StoreNetwork(bad, []byte("x")); reasonOf(err) != ReasonBadName {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func manyAccounts(n int) []string {
	var out []string
	for i := range n {
		out = append(out, "github:org"+strconv.Itoa(i))
	}
	return out
}

func TestHomeLinkRefused(t *testing.T) {
	_, dir := home(t)
	link := filepath.Join(t.TempDir(), "home-link")
	os.Symlink(dir, link)
	if _, err := OpenHome(link); reasonOf(err) != ReasonLink {
		t.Errorf("home through a link: %v", err)
	}
}

func TestSettingsCloudAccounts(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	with := func(accounts ...string) func([]byte, any) error {
		return func(_ []byte, v any) error {
			*v.(*Settings) = Settings{Schema: "muster.tenant/1.1", Slug: "acme", CloudAccounts: accounts}
			return nil
		}
	}
	s, err := a.Settings(with("aws:123456789012", "gcp:acme-agents", "kubernetes:00000000-0000-4000-8000-000000000001"))
	if err != nil || !s.OwnsCloudAccount("aws", "123456789012") || !s.OwnsCloudAccount("gcp", "acme-agents") {
		t.Fatalf("listed accounts: %+v, %v", s.CloudAccounts, err)
	}
	if s.OwnsCloudAccount("azure", "123456789012") || s.OwnsCloudAccount("aws", "999999999999") {
		t.Error("an account that is not listed, or listed for another provider, is owned")
	}
	for name, list := range map[string][]string{
		"unknown provider": {"oracle:acme"},
		"no separator":     {"123456789012"},
		"empty account":    {"aws:"},
		"control byte":     {"gcp:acme\n-agents"},
		"duplicate":        {"aws:123456789012", "aws:123456789012"},
		"too long":         {"gcp:" + strings.Repeat("a", 254)},
		"whitespace only":  {"azure:   "},
	} {
		if _, err := a.Settings(with(list...)); reasonOf(err) != ReasonBadName {
			t.Errorf("%s: %v", name, err)
		}
	}
	var many []string
	for i := range 101 {
		many = append(many, "aws:"+strconv.Itoa(100000000000+i))
	}
	if _, err := a.Settings(with(many...)); reasonOf(err) != ReasonBadName {
		t.Errorf("too many: %v", err)
	}
}

func TestStoreCloudNames(t *testing.T) {
	h, _ := home(t)
	a := create(t, h, "acme")
	name := "20270102T030405Z-aws-0123456789ab.json.gz"
	if err := a.StoreCloud(name, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := a.StoreCloud(name, []byte("y")); err == nil {
		t.Error("a stored import was replaced")
	}
	for _, bad := range []string{"../x.json.gz", "20270102T030405Z-oracle-0123456789ab.json.gz", "20270102T030405Z-aws-0123.json.gz"} {
		if a.StoreCloud(bad, nil) == nil {
			t.Errorf("%q was stored", bad)
		}
	}
	if m, err := a.Mode("cloud/" + name); err != nil || m.Perm() != 0o400 {
		t.Errorf("mode %v, %v", m, err)
	}
}
