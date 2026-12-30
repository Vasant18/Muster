package tenant

import (
	"bytes"
	"errors"
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/seal"
)

// Reasons added for sealed bundles.
const (
	ReasonTooManySigners     = "too-many-signers"
	ReasonSettingsUnreadable = "settings-unreadable"
	ReasonLedger             = "ledger-unreadable"
)

const (
	recipientFile = "keys/bundle-recipient.key"
	signersDir    = "keys/signers"
	ledgerName    = "signed-latest"
)

// maxSigners is how many kit signing keys a tenant keeps.
var maxSigners = 1000

var signerFile = regexp.MustCompile(`^[0-9a-f]{32}\.pub$`)

func (t *Tenant) recipientKey(name string) (*kem.PrivateKey, error) {
	text, err := readConfined(t.root, name, seal.MaxKeyFile)
	if err != nil {
		return nil, err
	}
	defer clear(text)
	k, err := seal.ParseRecipientPrivate(text)
	if err != nil {
		return nil, refusedKey()
	}
	return k, nil
}

func refusedKey() error { return refused(seal.ReasonBadKey) }

// EnsureRecipientKey returns the public half of the tenant's recipient key
// for sealed bundles, making the key first when the tenant has none.
func (t *Tenant) EnsureRecipientKey() (*kem.PublicKey, error) {
	k, err := t.recipientKey(recipientFile)
	if errors.Is(err, fs.ErrNotExist) {
		if k, err = kem.Generate(suite.XWing); err != nil {
			return nil, err
		}
		text, err := seal.EncodeRecipientPrivate(k)
		if err != nil {
			return nil, err
		}
		defer clear(text)
		switch err := createOnce(t.root, recipientFile, text, 0o600); {
		case errors.Is(err, ErrExists):
			if k, err = t.recipientKey(recipientFile); err != nil {
				return nil, err
			}
		case err != nil:
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	return k.Public(), nil
}

func (t *Tenant) signerIDs() ([]string, error) {
	f, err := t.root.OpenFile(signersDir, openFlags, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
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
		if signerFile.MatchString(n) {
			ids = append(ids, strings.TrimSuffix(n, ".pub"))
		}
	}
	slices.Sort(ids)
	return ids, nil
}

// NewKitSigner makes a signing key for one kit and keeps its public half as
// a signer this tenant trusts. The private half is returned and not kept.
func (t *Tenant) NewKitSigner() (*sign.PrivateKey, error) {
	if err := mkdirPrivate(t.root, signersDir); err != nil {
		return nil, err
	}
	ids, err := t.signerIDs()
	if err != nil {
		return nil, err
	}
	if len(ids) >= maxSigners {
		return nil, &RefusedError{Reason: ReasonTooManySigners, Detail: countDetail(len(ids), maxSigners)}
	}
	k, err := sign.Generate(suite.MLDSA65Ed25519)
	if err != nil {
		return nil, err
	}
	if err := createOnce(t.root, signersDir+"/"+k.Public().ID().String()+".pub", seal.EncodeSigningPublic(k.Public()), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// SealTrust is what seal.Open needs from this tenant: its slug, and its
// signers and recipient keys by ID. An ID names a file under keys/ of this
// tenant only; it is 32 hexadecimal characters, so it cannot name a path.
func (t *Tenant) SealTrust() seal.Trust {
	return seal.Trust{Tenant: t.Slug, Signer: t.signer, Recipient: t.recipient}
}

func (t *Tenant) signer(id sign.KeyID) (*sign.PublicKey, time.Time, error) {
	text, err := readConfined(t.root, signersDir+"/"+id.String()+".pub", seal.MaxKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, seal.ErrUnknownKey
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	p, err := seal.ParseSigningPublic(text)
	if err != nil || p.ID() != id {
		return nil, time.Time{}, refusedKey()
	}
	at, err := t.rotatedAt(id.String())
	return p, at, err
}

func (t *Tenant) recipient(id sign.KeyID) (*kem.PrivateKey, time.Time, error) {
	k, err := t.recipientKey(recipientFile)
	if err == nil && k.Public().ID() == id {
		return k, time.Time{}, nil
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, err
	}
	k, err = t.recipientKey(recipientFile + "." + id.String())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, time.Time{}, seal.ErrUnknownKey
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	if k.Public().ID() != id {
		return nil, time.Time{}, refusedKey()
	}
	at, err := t.rotatedAt(id.String())
	return k, at, err
}

// rotateSealKeys retires every signer that is not retired, then keeps the
// recipient key as bundle-recipient.key.<id> and makes a new one. It returns
// the lines for rotations.log, also with an error: they hold what was done. A
// tenant with no sealed-bundle keys has none to rotate.
func (t *Tenant) rotateSealKeys(clk clock.Clock) ([]string, error) {
	stamp := clk.Now().UTC().Truncate(time.Second).Format(time.RFC3339)
	var lines []string
	ids, err := t.signerIDs()
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		at, err := t.rotatedAt(id)
		if err != nil {
			return lines, err
		}
		if at.IsZero() {
			lines = append(lines, stamp+" "+id+" - bundle-signer\n")
		}
	}
	old, err := t.recipientKey(recipientFile)
	if errors.Is(err, fs.ErrNotExist) {
		return lines, nil
	}
	if err != nil {
		return lines, err
	}
	oldID := old.Public().ID().String()
	text, err := seal.EncodeRecipientPrivate(old)
	if err != nil {
		return lines, err
	}
	defer clear(text)
	// The copy is there already when an earlier rotation stopped after it.
	if err := createOnce(t.root, recipientFile+"."+oldID, text, 0o400); err != nil && !errors.Is(err, ErrExists) {
		return lines, err
	}
	k, err := kem.Generate(suite.XWing)
	if err != nil {
		return lines, err
	}
	fresh, err := seal.EncodeRecipientPrivate(k)
	if err != nil {
		return lines, err
	}
	defer clear(fresh)
	if err := replace(t.root, recipientFile, fresh, 0o600); err != nil {
		return lines, err
	}
	recipient := stamp + " " + oldID + " " + k.Public().ID().String() + " bundle-recipient\n"
	return append([]string{recipient}, lines...), nil
}

// RequiresSignedBundles reads only require_signed_bundles from tenant.toml,
// with the decoder the caller supplies. It takes the stricter reading of
// anything unclear, and odd says so: a value that is not true or false, a key
// written in other capitals, or one that landed under a table turns the
// requirement on. A file that cannot be read or decoded is an error, never
// "not required".
func (t *Tenant) RequiresSignedBundles(decode func([]byte, any) error) (require, odd bool, err error) {
	data, err := t.ReadFile("tenant.toml", settingsMax)
	if err != nil {
		return false, false, refused(ReasonSettingsUnreadable)
	}
	var m map[string]any
	if err := decode(data, &m); err != nil {
		return false, false, refused(ReasonSettingsUnreadable)
	}
	require, odd = signingSetting(m, true)
	return require, odd, nil
}

func signingSetting(v any, top bool) (require, odd bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			var r, o bool
			if !strings.EqualFold(k, "require_signed_bundles") {
				r, o = signingSetting(x, false)
			} else if b, isBool := x.(bool); !isBool {
				r, o = true, true
			} else {
				r, o = b, b && (!top || k != "require_signed_bundles")
			}
			require, odd = require || r, odd || o
		}
	case []any:
		for _, x := range v {
			r, o := signingSetting(x, false)
			require, odd = require || r, odd || o
		}
	}
	return require, odd
}

// SignedLatest is the collection time of the newest signed bundle imported for
// a host, or the zero time when there is none. A ledger that cannot be read is
// an error, so a damaged file never lets an older bundle through.
func (t *Tenant) SignedLatest(host model.ID) (time.Time, error) {
	if !host.Valid() || host.Kind() != model.KindHost {
		return time.Time{}, refused(ReasonBadName)
	}
	data, err := t.ReadFile("bundles/"+string(host)+"/"+ledgerName, 256)
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, refused(ReasonLedger)
	}
	at, _, ok := parseLedger(data)
	if !ok {
		return time.Time{}, refused(ReasonLedger)
	}
	return at, nil
}

func parseLedger(data []byte) (time.Time, string, bool) {
	line, ok := bytes.CutSuffix(data, []byte("\n"))
	f := strings.Fields(string(line))
	if !ok || len(f) != 2 || len(f[1]) != 64 || strings.Trim(f[1], "0123456789abcdef") != "" {
		return time.Time{}, "", false
	}
	at, err := time.Parse(time.RFC3339, f[0])
	return at, f[1], err == nil
}

// NoteSigned records the collection time and digest of a signed bundle for a
// host, when it is newer than the one recorded. Call it before StoreBundle: a
// bundle that is stored always has its mark, and a mark with no bundle only
// refuses older ones.
func (t *Tenant) NoteSigned(host model.ID, at time.Time, sum string) error {
	last, err := t.SignedLatest(host)
	if err != nil {
		return err
	}
	if !last.IsZero() && !at.After(last) {
		return nil
	}
	if _, _, ok := parseLedger([]byte(at.UTC().Format(time.RFC3339) + " " + sum + "\n")); !ok {
		return refused(ReasonBadName)
	}
	if err := mkdirPrivate(t.root, "bundles/"+string(host)); err != nil {
		return err
	}
	return t.WriteFile("bundles/"+string(host)+"/"+ledgerName, []byte(at.UTC().Format(time.RFC3339)+" "+sum+"\n"))
}
