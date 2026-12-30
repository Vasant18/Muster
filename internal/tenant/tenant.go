// Package tenant keeps each tenant's files under its own directory in
// MUSTER_HOME. Every access goes through an os.Root opened on the tenant
// directory, refuses links at any path component, and refuses files and
// directories that group or others can use.
package tenant

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/network"
)

const (
	keyLen      = 32
	keyFile     = "keys/collection.key"
	rotationLog = "keys/rotations.log"
	settingsMax = 1 << 20
)

// Reasons a path or bundle is refused.
const (
	ReasonOutside      = "outside-tenant"
	ReasonLink         = "link"
	ReasonNotRegular   = "not-regular"
	ReasonTooLarge     = "too-large"
	ReasonChanged      = "changed"
	ReasonBadSlug      = "bad-slug"
	ReasonWrongTenant  = "wrong-tenant"
	ReasonUnknownKey   = "unknown-key"
	ReasonBadKey       = "bad-key"
	ReasonBadName      = "bad-name"
	ReasonUnkeyedNotes = "unkeyed-fingerprints"
	ReasonRotatedKey   = "rotated-key"
	ReasonHardLink     = "hard-link"
)

var (
	// ErrRefused is wrapped by every refusal; the command maps it to exit 3.
	ErrRefused = errors.New("tenant: refused")
	// ErrLooseMode is returned for a file or directory group or others can
	// use; it is also a refusal.
	ErrLooseMode = &RefusedError{Reason: "loose-mode"}
	ErrExists    = errors.New("tenant: already exists")
)

// RefusedError names why a path or bundle was refused. It never carries the
// path.
type RefusedError struct {
	Reason string
	// Detail holds counts only, for a limit.
	Detail string
}

func (e *RefusedError) Error() string {
	if e.Detail != "" {
		return "tenant: refused: " + e.Reason + " (" + e.Detail + ")"
	}
	return "tenant: refused: " + e.Reason
}
func (e *RefusedError) Unwrap() error { return ErrRefused }

func refused(reason string) error { return &RefusedError{Reason: reason} }

func countDetail(n, limit int) string {
	return fmt.Sprintf("%d kept, limit %d", n, limit)
}

// Home is MUSTER_HOME.
type Home struct{ root *os.Root }

// OpenHome opens MUSTER_HOME at dir, creating it with mode 0700 when absent.
// A home that is a link, or that group or others can use, is refused.
func OpenHome(dir string) (*Home, error) {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, refused(ReasonLink)
	}
	if !fi.IsDir() {
		return nil, refused(ReasonNotRegular)
	}
	if err := private(fi); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	if rfi, err := r.Stat("."); err != nil || !os.SameFile(fi, rfi) {
		r.Close()
		return nil, refused(ReasonChanged)
	}
	if err := mkdirPrivate(r, "tenants"); err != nil {
		r.Close()
		return nil, err
	}
	return &Home{root: r}, nil
}

// Close releases the home.
func (h *Home) Close() error { return h.root.Close() }

// List returns the tenant slugs in name order.
func (h *Home) List() ([]string, error) {
	f, err := h.root.OpenFile("tenants", openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range names {
		if model.ValidSlug(n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

// Tenant is one open tenant directory.
type Tenant struct {
	Slug string
	root *os.Root
}

// Close releases the tenant.
func (t *Tenant) Close() error { return t.root.Close() }

func (h *Home) openTenant(slug string) (*Tenant, error) {
	if !model.ValidSlug(slug) {
		return nil, refused(ReasonBadSlug)
	}
	dir := "tenants/" + slug
	fi, err := lstatChain(h.root, dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, refused(ReasonNotRegular)
	}
	if err := private(fi); err != nil {
		return nil, err
	}
	r, err := h.root.OpenRoot(filepath.FromSlash(dir))
	if err != nil {
		return nil, err
	}
	if rfi, err := r.Stat("."); err != nil || !os.SameFile(fi, rfi) {
		r.Close()
		return nil, refused(ReasonChanged)
	}
	return &Tenant{Slug: slug, root: r}, nil
}

// Open opens an existing tenant and checks the modes of its key directory
// and key.
func (h *Home) Open(slug string) (*Tenant, error) {
	t, err := h.openTenant(slug)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"keys", "bundles", "snapshots"} {
		fi, err := lstatChain(t.root, d)
		if err == nil && !fi.IsDir() {
			err = refused(ReasonNotRegular)
		}
		if err == nil {
			err = private(fi)
		}
		if err != nil {
			t.Close()
			return nil, err
		}
	}
	if _, err := t.Key(); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// Create makes a tenant with its directories, a new collection key and
// tenant.toml. It refuses a slug that already exists.
func (h *Home) Create(slug, name string, clk clock.Clock) (*Tenant, error) {
	if !model.ValidSlug(slug) {
		return nil, refused(ReasonBadSlug)
	}
	if name == "" || len(name) > 200 || !utf8.ValidString(name) {
		return nil, refused(ReasonBadName)
	}
	if err := h.root.Mkdir(filepath.FromSlash("tenants/"+slug), 0o700); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil, ErrExists
		}
		return nil, err
	}
	t, err := h.openTenant(slug)
	if err != nil {
		return nil, err
	}
	for _, d := range []string{"keys", "bundles", "repos", "saas", "lowcode", "cloud", "snapshots", "reports"} {
		if err := mkdirPrivate(t.root, d); err != nil {
			t.Close()
			return nil, err
		}
	}
	key := make([]byte, keyLen)
	rand.Read(key)
	if err := createOnce(t.root, keyFile, key, 0o600); err != nil {
		t.Close()
		return nil, err
	}
	created := clk.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	if err := createOnce(t.root, "tenant.toml", tenantTOML(name, slug, created), 0o600); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

// TenantSchema is the tenant.toml schema this build writes.
var TenantSchema = model.Schema{Kind: "tenant", Major: 1, Minor: 3}.String()

func tenantTOML(name, slug, created string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "schema = %s\n", tomlString(TenantSchema))
	fmt.Fprintf(&b, "name = %s\n", tomlString(name))
	fmt.Fprintf(&b, "slug = %s\n", tomlString(slug))
	fmt.Fprintf(&b, "created = %s\n", tomlString(created))
	b.WriteString("host_stale_days = 30\nregistry_stale_days = 30\naccept_max_days = 365\n")
	return []byte(b.String())
}

// tomlString writes s as a TOML basic string, escaping quotes, backslashes
// and every control character.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// Settings is tenant.toml.
type Settings struct {
	Schema             string `json:"schema" toml:"schema"`
	Name               string `json:"name" toml:"name"`
	Slug               string `json:"slug" toml:"slug"`
	Created            string `json:"created" toml:"created"`
	HostStaleDays      int    `json:"host_stale_days,omitempty" toml:"host_stale_days,omitempty"`
	RegistryStaleDays  int    `json:"registry_stale_days,omitempty" toml:"registry_stale_days,omitempty"`
	AcceptMaxDays      int    `json:"accept_max_days,omitempty" toml:"accept_max_days,omitempty"`
	ExpectedHosts      int    `json:"expected_hosts,omitempty" toml:"expected_hosts,omitempty"`
	ShowHostnamesInMSP bool   `json:"show_hostnames_in_msp_view,omitempty" toml:"show_hostnames_in_msp_view,omitempty"`
	MSPShareNames      bool   `json:"msp_share_names,omitempty" toml:"msp_share_names,omitempty"`
	// RequireSignedBundles makes import take sealed bundles only, signed by a
	// key of this tenant's kits.
	RequireSignedBundles bool     `json:"require_signed_bundles,omitempty" toml:"require_signed_bundles,omitempty"`
	SkillSourcesAllowed  []string `json:"skill_sources_allowed,omitempty" toml:"skill_sources_allowed,omitempty"`
	// SaaSAccounts are the vendor accounts this tenant owns, as "vendor:ID".
	SaaSAccounts []string `json:"saas_accounts,omitempty" toml:"saas_accounts,omitempty"`
	// LowCodeAccounts are the low-code accounts this tenant owns, as "platform:ID".
	LowCodeAccounts []string `json:"lowcode_accounts,omitempty" toml:"lowcode_accounts,omitempty"`
	// Network evidence: the sensors and proxies whose logs the tenant may
	// import, the addresses and names that are its own, shared addresses
	// (resolvers, NAT gateways), and how long usage and an address count.
	NetworkSources     []string `json:"network_sources,omitempty" toml:"network_sources,omitempty"`
	NetworkScope       []string `json:"network_scope,omitempty" toml:"network_scope,omitempty"`
	NetworkShared      []string `json:"network_shared,omitempty" toml:"network_shared,omitempty"`
	NetworkWindowDays  int      `json:"network_window_days,omitempty" toml:"network_window_days,omitempty"`
	NetworkAddressDays int      `json:"network_address_days,omitempty" toml:"network_address_days,omitempty"`
	// MSPName and MSPLogo brand the client report; MSPLogo is a path under the tenant.
	MSPName string `json:"msp_name,omitempty" toml:"msp_name,omitempty"`
	MSPLogo string `json:"msp_logo,omitempty" toml:"msp_logo,omitempty"`
	// CloudAccounts are the cloud accounts and clusters this tenant owns, as "provider:ID".
	CloudAccounts []string `json:"cloud_accounts,omitempty" toml:"cloud_accounts,omitempty"`
}

// LowCodePlatforms are the platforms a low-code export can come from.
var LowCodePlatforms = []string{"n8n", "zapier", "agentforce"}

// OwnsLowCodeAccount reports whether the tenant lists the account for the platform.
func (s Settings) OwnsLowCodeAccount(platform, account string) bool {
	return slices.Contains(s.LowCodeAccounts, platform+":"+account)
}

func checkLowCodeAccounts(list []string) error {
	if len(list) > maxSaaSAccounts {
		return refused(ReasonBadName)
	}
	seen := map[string]bool{}
	for _, e := range list {
		platform, account, ok := strings.Cut(e, ":")
		if !ok || !slices.Contains(LowCodePlatforms, platform) || len(account) == 0 || len(account) > 253 ||
			strings.TrimSpace(account) == "" || seen[e] {
			return refused(ReasonBadName)
		}
		for _, r := range account {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
				return refused(ReasonBadName)
			}
		}
		seen[e] = true
	}
	return nil
}

// CloudProviders are the providers a cloud inventory can come from.
var CloudProviders = []string{"aws", "azure", "gcp", "kubernetes"}

// OwnsCloudAccount reports whether the tenant lists the account for the provider.
func (s Settings) OwnsCloudAccount(provider, account string) bool {
	return slices.Contains(s.CloudAccounts, provider+":"+account)
}

func checkCloudAccounts(list []string) error {
	if len(list) > maxSaaSAccounts {
		return refused(ReasonBadName)
	}
	seen := map[string]bool{}
	for _, e := range list {
		provider, account, ok := strings.Cut(e, ":")
		if !ok || !slices.Contains(CloudProviders, provider) || len(account) == 0 || len(account) > 253 ||
			strings.TrimSpace(account) == "" || seen[e] || hasControl(account) {
			return refused(ReasonBadName)
		}
		seen[e] = true
	}
	return nil
}

const maxNetworkSources = 100

// ListsNetworkSource reports whether the tenant lists the source.
func (s Settings) ListsNetworkSource(source string) bool {
	return slices.Contains(s.NetworkSources, source)
}

func checkNetwork(s Settings) error {
	if len(s.NetworkSources) > maxNetworkSources {
		return refused(ReasonBadName)
	}
	for i, src := range s.NetworkSources {
		if !network.ValidSource(src) || slices.Contains(s.NetworkSources[:i], src) {
			return refused(ReasonBadName)
		}
	}
	if _, err := network.NewScope(s.NetworkScope, s.NetworkShared); err != nil {
		return refused(ReasonBadName)
	}
	return nil
}

const (
	maxMSPName = 100
	maxMSPLogo = 200
)

// checkBrandText refuses a value that is not one short visible line.
func checkBrandText(s string, max int) error {
	if s == "" {
		return nil
	}
	if utf8.RuneCountInString(s) > max || strings.TrimSpace(s) == "" || !utf8.ValidString(s) {
		return refused(ReasonBadName)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return refused(ReasonBadName)
		}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// SaaSVendors are the vendors a SaaS export can come from.
var SaaSVendors = []string{"microsoft", "google", "slack", "github", "okta"}

const maxSaaSAccounts = 100

// OwnsSaaSAccount reports whether the tenant lists the account for the vendor.
func (s Settings) OwnsSaaSAccount(vendor, account string) bool {
	return slices.Contains(s.SaaSAccounts, vendor+":"+account)
}

func checkSaaSAccounts(list []string) error {
	if len(list) > maxSaaSAccounts {
		return refused(ReasonBadName)
	}
	seen := map[string]bool{}
	for _, e := range list {
		vendor, account, ok := strings.Cut(e, ":")
		if !ok || !slices.Contains(SaaSVendors, vendor) || len(account) == 0 || len(account) > 253 ||
			strings.TrimSpace(account) == "" || seen[e] {
			return refused(ReasonBadName)
		}
		for _, r := range account {
			if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
				return refused(ReasonBadName)
			}
		}
		seen[e] = true
	}
	return nil
}

// Settings reads tenant.toml with decode, which the caller supplies (the
// TOML parser), and checks it belongs to this tenant.
func (t *Tenant) Settings(decode func([]byte, any) error) (Settings, error) {
	var s Settings
	data, err := t.ReadFile("tenant.toml", settingsMax)
	if err != nil {
		return s, err
	}
	if err := decode(data, &s); err != nil {
		return s, err
	}
	if _, err := model.CheckSchema(s.Schema, "tenant", 1); err != nil {
		return s, err
	}
	if s.Slug != t.Slug {
		return s, refused(ReasonWrongTenant)
	}
	setDefault := func(v *int, d, lo, hi int) error {
		if *v == 0 {
			*v = d
		}
		if *v < lo || *v > hi {
			return refused(ReasonBadName)
		}
		return nil
	}
	if err := errors.Join(
		setDefault(&s.HostStaleDays, 30, 1, 365),
		setDefault(&s.RegistryStaleDays, 30, 1, 365),
		setDefault(&s.AcceptMaxDays, 365, 1, 730),
		setDefault(&s.NetworkWindowDays, 30, 1, 90),
		setDefault(&s.NetworkAddressDays, 1, 1, 7),
		checkSaaSAccounts(s.SaaSAccounts),
		checkLowCodeAccounts(s.LowCodeAccounts),
		checkNetwork(s),
		checkBrandText(s.MSPName, maxMSPName),
		checkBrandText(s.MSPLogo, maxMSPLogo),
		checkCloudAccounts(s.CloudAccounts),
	); err != nil {
		return s, err
	}
	return s, nil
}

// ReadFile reads a private regular file of at most max bytes under the
// tenant. A path out of the tenant, a link at any component, or a file
// group or others can use is refused.
func (t *Tenant) ReadFile(name string, max int64) ([]byte, error) {
	return readConfined(t.root, name, max)
}

// WriteFile replaces a file under the tenant with mode 0600.
func (t *Tenant) WriteFile(name string, data []byte) error {
	return replace(t.root, name, data, 0o600)
}

// Sub opens a private directory of the tenant, such as "snapshots", as its
// own root.
func (t *Tenant) Sub(dir string) (*os.Root, error) {
	if err := mkdirPrivate(t.root, dir); err != nil {
		return nil, err
	}
	fi, err := lstatChain(t.root, dir)
	if err != nil {
		return nil, err
	}
	r, err := t.root.OpenRoot(filepath.FromSlash(dir))
	if err != nil {
		return nil, err
	}
	if rfi, err := r.Stat("."); err != nil || !os.SameFile(fi, rfi) {
		r.Close()
		return nil, refused(ReasonChanged)
	}
	return r, nil
}

// KeyID is the id of a collection key: the first 16 hex characters of
// SHA-256 over a fixed label and the key.
func KeyID(key []byte) string {
	h := sha256.New()
	h.Write([]byte("muster key id\x00"))
	h.Write(key)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func readKey(r *os.Root, name string) ([]byte, error) {
	k, err := readConfined(r, name, keyLen)
	if err != nil {
		return nil, err
	}
	if len(k) != keyLen {
		return nil, refused(ReasonBadKey)
	}
	return k, nil
}

// Key returns the current collection key.
func (t *Tenant) Key() ([]byte, error) { return readKey(t.root, keyFile) }

// OldKeyIDs returns the ids of rotated-out keys still kept for old bundles.
func (t *Tenant) OldKeyIDs() ([]string, error) {
	f, err := t.root.OpenFile("keys", openFlags, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, n := range names {
		id, ok := strings.CutPrefix(n, "collection.key.")
		if ok && len(id) == 16 {
			if _, err := hex.DecodeString(id); err == nil {
				ids = append(ids, id)
			}
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// RotateKey keeps the current key as collection.key.<id> with mode 0400,
// writes a new key, records the rotation in keys/rotations.log and returns
// the new key id.
func (t *Tenant) RotateKey(clk clock.Clock) (string, error) {
	old, err := t.Key()
	if err != nil {
		return "", err
	}
	oldID := KeyID(old)
	if err := createOnce(t.root, "keys/collection.key."+oldID, old, 0o400); err != nil {
		return "", err
	}
	key := make([]byte, keyLen)
	rand.Read(key)
	if err := replace(t.root, keyFile, key, 0o600); err != nil {
		return "", err
	}
	newID := KeyID(key)
	logged, err := t.ReadFile(rotationLog, settingsMax)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	line := clk.Now().UTC().Truncate(time.Second).Format(time.RFC3339) + " " + oldID + " " + newID + "\n"
	// The collection key has changed by now: it is logged whatever happens
	// to the sealed-bundle keys.
	more, sealErr := t.rotateSealKeys(clk)
	logged = append(logged, line...)
	for _, l := range more {
		logged = append(logged, l...)
	}
	if err := t.WriteFile(rotationLog, logged); err != nil {
		return "", err
	}
	if sealErr != nil {
		return "", sealErr
	}
	return newID, nil
}

// rotatedAt returns when keyID was rotated out, from keys/rotations.log, or
// the zero time when the log does not name it.
func (t *Tenant) rotatedAt(keyID string) (time.Time, error) {
	logged, err := t.ReadFile(rotationLog, settingsMax)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	for _, line := range strings.Split(string(logged), "\n") {
		f := strings.Fields(line)
		// Four fields name a kind of key a build before sealed bundles does not know.
		if (len(f) == 3 || len(f) == 4) && f[1] == keyID {
			at, err := time.Parse(time.RFC3339, f[0])
			if err != nil {
				return time.Time{}, refused(ReasonBadKey)
			}
			return at, nil
		}
	}
	return time.Time{}, nil
}

// Accepted is the outcome of checking a bundle's tenant and key id.
type Accepted struct {
	Key   []byte      // the key the bundle's fingerprints were made with; nil when unkeyed
	KeyID string      // its id, or "none"
	Note  *model.Note // set when the bundle is accepted with a remark
}

// AcceptBundle checks a bundle's manifest tenant, collection key id and
// collection time. A bundle naming another tenant, a key this tenant never
// had, or a rotated-out key after its rotation, is refused. A bundle with no
// key id is accepted with a note: its fingerprints cannot be compared with
// other hosts.
func (t *Tenant) AcceptBundle(manifestTenant, keyID string, collectedAt time.Time) (Accepted, error) {
	if manifestTenant != t.Slug {
		return Accepted{}, refused(ReasonWrongTenant)
	}
	if keyID == "" || keyID == "none" {
		return Accepted{KeyID: "none", Note: &model.Note{Rule: "MS-902", Reason: ReasonUnkeyedNotes,
			Message: model.T("bundle has no collection key; its fingerprints are kept apart")}}, nil
	}
	key, err := t.Key()
	if err != nil {
		return Accepted{}, err
	}
	if KeyID(key) == keyID {
		return Accepted{Key: key, KeyID: keyID}, nil
	}
	old, err := t.OldKeyIDs()
	if err != nil {
		return Accepted{}, err
	}
	if !slices.Contains(old, keyID) {
		return Accepted{}, refused(ReasonUnknownKey)
	}
	rotated, err := t.rotatedAt(keyID)
	if err != nil {
		return Accepted{}, err
	}
	if !rotated.IsZero() && collectedAt.After(rotated) {
		return Accepted{}, refused(ReasonRotatedKey)
	}
	key, err = readKey(t.root, "keys/collection.key."+keyID)
	if err != nil {
		return Accepted{}, err
	}
	if KeyID(key) != keyID {
		return Accepted{}, refused(ReasonBadKey)
	}
	return Accepted{Key: key, KeyID: keyID}, nil
}

// StoreBundle copies an accepted bundle and its .sha256 into
// bundles/<host id>/ with mode 0400. It never replaces a stored bundle.
func (t *Tenant) StoreBundle(host model.ID, name string, tgz []byte, sum string) error {
	if !host.Valid() || host.Kind() != model.KindHost || !bundle.ValidName(name) ||
		!strings.HasPrefix(name, t.Slug+"-") || len(sum) != 64 {
		return refused(ReasonBadName)
	}
	if _, err := hex.DecodeString(sum); err != nil {
		return refused(ReasonBadName)
	}
	dir := "bundles/" + string(host)
	if err := mkdirPrivate(t.root, dir); err != nil {
		return err
	}
	if err := createOnce(t.root, dir+"/"+name, tgz, 0o400); err != nil {
		return err
	}
	return createOnce(t.root, dir+"/"+name+".sha256", bundle.Sidecar(sum, name), 0o400)
}

// HoldsBundle reports whether a bundle of that name is stored for the host.
func (t *Tenant) HoldsBundle(host model.ID, name string) bool {
	if !host.Valid() || host.Kind() != model.KindHost || !bundle.ValidName(name) {
		return false
	}
	fi, err := t.root.Lstat("bundles/" + string(host) + "/" + name)
	return err == nil && fi.Mode().IsRegular()
}

// saasFile is the name of a stored SaaS import: UTC time, vendor, 12 hex of its digest.
var saasFile = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-([a-z]+)-[0-9a-f]{12}\.json\.gz$`)

// ValidSaaSName reports whether name has the form of a stored SaaS import.
func ValidSaaSName(name string) bool {
	m := saasFile.FindStringSubmatch(name)
	return m != nil && slices.Contains(SaaSVendors, m[1])
}

// StoreSaaS keeps one SaaS import in saas/ with mode 0400. It never replaces a
// stored import.
func (t *Tenant) StoreSaaS(name string, gz []byte) error {
	if !ValidSaaSName(name) {
		return refused(ReasonBadName)
	}
	if err := mkdirPrivate(t.root, "saas"); err != nil {
		return err
	}
	return createOnce(t.root, "saas/"+name, gz, 0o400)
}

// lowcodeFile is the name of a stored low-code import: UTC time, platform, 12 hex of its digest.
var lowcodeFile = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-([a-z0-9]+)-[0-9a-f]{12}\.json\.gz$`)

// ValidLowCodeName reports whether name has the form of a stored low-code import.
func ValidLowCodeName(name string) bool {
	m := lowcodeFile.FindStringSubmatch(name)
	return m != nil && slices.Contains(LowCodePlatforms, m[1])
}

// StoreLowCode keeps one low-code import in lowcode/ with mode 0400. It never
// replaces a stored import.
func (t *Tenant) StoreLowCode(name string, gz []byte) error {
	if !ValidLowCodeName(name) {
		return refused(ReasonBadName)
	}
	if err := mkdirPrivate(t.root, "lowcode"); err != nil {
		return err
	}
	return createOnce(t.root, "lowcode/"+name, gz, 0o400)
}

// networkFile is the name of a stored network import: UTC time, 12 hex of its digest.
var networkFile = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}\.json\.gz$`)

// ValidNetworkName reports whether name has the form of a stored network import.
func ValidNetworkName(name string) bool { return networkFile.MatchString(name) }

// StoreNetwork keeps one network import in network/ with mode 0400. It never
// replaces a stored import.
func (t *Tenant) StoreNetwork(name string, gz []byte) error {
	if !ValidNetworkName(name) {
		return refused(ReasonBadName)
	}
	if err := mkdirPrivate(t.root, "network"); err != nil {
		return err
	}
	return createOnce(t.root, "network/"+name, gz, 0o400)
}

// cloudFile is the name of a stored cloud import: UTC time, provider, 12 hex of its digest.
var cloudFile = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z-([a-z]+)-[0-9a-f]{12}\.json\.gz$`)

// ValidCloudName reports whether name has the form of a stored cloud import.
func ValidCloudName(name string) bool {
	m := cloudFile.FindStringSubmatch(name)
	return m != nil && slices.Contains(CloudProviders, m[1])
}

// StoreCloud keeps one cloud import in cloud/ with mode 0400. It never
// replaces a stored import.
func (t *Tenant) StoreCloud(name string, gz []byte) error {
	if !ValidCloudName(name) {
		return refused(ReasonBadName)
	}
	if err := mkdirPrivate(t.root, "cloud"); err != nil {
		return err
	}
	return createOnce(t.root, "cloud/"+name, gz, 0o400)
}

// Mode reports the permission bits of a file or directory under the tenant,
// without following links; tests and doctor use it.
func (t *Tenant) Mode(name string) (fs.FileMode, error) {
	fi, err := lstatChain(t.root, name)
	if err != nil {
		return 0, err
	}
	return fi.Mode(), nil
}
