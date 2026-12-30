package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/seal"
)

const (
	recipientPubName = "bundle-recipient.pub"
	signingKeyName   = "bundle-signing.key"
)

// sealerFor finds the two key files that seal a bundle: the flag, then the
// variable, then the file next to the binary, for each. With neither it
// returns nil and the bundle stays plain. With one, or with a file that
// cannot be used, it stops: a bundle that was meant to be signed is never
// written without the signature. Paths are not echoed, in case a private
// key was put in the wrong place.
func (a *app) sealerFor(sealTo, signKey string) (*seal.Sealer, int) {
	pub, pubFrom := a.keyFileSource(sealTo, "--seal-to", "MUSTER_SEAL_TO", recipientPubName)
	key, keyFrom := a.keyFileSource(signKey, "--sign-key", "MUSTER_SIGN_KEY", signingKeyName)
	if pub == "" && key == "" {
		return nil, exitOK
	}
	if pub == "" || key == "" {
		a.say("sealing needs both the recipient public key (--seal-to, MUSTER_SEAL_TO or %s next to muster) and the signing key (--sign-key, MUSTER_SIGN_KEY or %s next to muster)", recipientPubName, signingKeyName)
		return nil, exitUsage
	}
	pubText, err := readSealFile(pub, a.goos, false)
	if err != nil {
		a.say("the key file named by %s cannot be used: %s", pubFrom, term(reasonOf(err)))
		return nil, exitRefused
	}
	keyText, err := readSealFile(key, a.goos, true)
	if err != nil {
		a.say("the key file named by %s cannot be used: %s", keyFrom, term(reasonOf(err)))
		return nil, exitRefused
	}
	defer clear(keyText)
	s, err := seal.NewSealer(keyText, pubText)
	if err != nil {
		a.say("the key files named by %s and %s cannot be used: %s", pubFrom, keyFrom, term(reasonOf(err)))
		return nil, exitRefused
	}
	a.say("sealing to recipient key %s, signing with key %s", s.RecipientID(), s.SignerID())
	return s, exitOK
}

func (a *app) keyFileSource(flagPath, flagName, env, file string) (path, from string) {
	if flagPath != "" {
		return flagPath, flagName
	}
	if p := a.getenv(env); p != "" {
		return p, env
	}
	if exe, err := a.exe(); err == nil {
		cand := filepath.Join(filepath.Dir(exe), file)
		if _, err := os.Lstat(cand); err == nil {
			return cand, file + " next to muster"
		}
	}
	return "", ""
}

// readSealFile reads a key file of at most seal.MaxKeyFile bytes. It refuses a
// link, anything but a regular file, a private key group or others can read,
// and a file swapped between the lstat and the open.
func readSealFile(p, goos string, private bool) ([]byte, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, refuse("key-unreadable")
	}
	if !lfi.Mode().IsRegular() {
		return nil, refuse("key-not-regular")
	}
	if private && goos != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		return nil, refuse("key-readable-by-others")
	}
	if lfi.Size() > seal.MaxKeyFile {
		return nil, refuse("key-length")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, refuse("key-unreadable")
	}
	defer f.Close()
	ofi, err := f.Stat()
	if err != nil || !os.SameFile(lfi, ofi) {
		return nil, refuse("key-changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, seal.MaxKeyFile+1))
	if err != nil || len(b) > seal.MaxKeyFile {
		return nil, refuse("key-length")
	}
	return b, nil
}

// sealCollected replaces a collected bundle by its sealed form. The bundle
// was redacted before this, so only redacted text is ever encrypted; the
// digest and the name are those of the sealed file.
func sealCollected(s *seal.Sealer, b collected, tenant string, now time.Time) (collected, error) {
	data, err := s.Seal(b.data, tenant, now)
	if err != nil {
		return b, err
	}
	d := sha256.Sum256(data)
	b.name, b.data, b.sum = bundle.SealedName(b.name), data, hex.EncodeToString(d[:])
	return b, nil
}
