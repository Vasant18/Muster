// Package redact removes secrets from text before it leaves a customer's
// machine. The textual pass works line by line on any text and has two
// twins, in POSIX sh and in PowerShell, that must produce the same bytes. The
// structural pass works on the strings a parser found and catches what the
// textual pass cannot see. Neither keeps a secret: a redacted value becomes a
// placeholder carrying a length class and a keyed fingerprint.
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// fpLabel separates secret fingerprints from other uses of the same key.
const fpLabel = "muster-fp-v1\x00"

// PlaceholderPrefix starts every placeholder.
const PlaceholderPrefix = "MUSTER-REDACTED-"

// Key keys fingerprints: the tenant's collection key, or a salt drawn for one
// bundle and thrown away.
type Key struct {
	k      []byte
	salted bool
}

// NewKey wraps a collection key. HMAC keys longer than a SHA-256 block are
// hashed first, which the shell twin does not do, so they are refused.
func NewKey(b []byte) (Key, error) {
	if len(b) == 0 || len(b) > sha256.BlockSize {
		return Key{}, fmt.Errorf("a collection key is 1 to %d bytes, got %d", sha256.BlockSize, len(b))
	}
	return Key{k: append([]byte(nil), b...)}, nil
}

// NewBundleSalt draws a 32-byte salt from r. Fingerprints made with it link
// places inside one bundle only, and are marked with a leading b.
func NewBundleSalt(r io.Reader) (Key, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(r, b); err != nil {
		return Key{}, errors.New("no random bytes for a bundle salt")
	}
	return Key{k: b, salted: true}, nil
}

// Salted reports whether the key is a throwaway bundle salt.
func (k Key) Salted() bool { return k.salted }

// Fingerprint is 12 lowercase hex of HMAC-SHA256(key, label ‖ secret), or b
// and 11 hex for a bundle salt.
func (k Key) Fingerprint(secret []byte) string {
	m := hmac.New(sha256.New, k.k)
	m.Write([]byte(fpLabel))
	m.Write(secret)
	h := hex.EncodeToString(m.Sum(nil))
	if k.salted {
		return "b" + h[:11]
	}
	return h[:12]
}

// LenClass is the length class of a secret of n bytes.
func LenClass(n int) string {
	switch {
	case n <= 8:
		return "l8"
	case n <= 16:
		return "l16"
	case n <= 32:
		return "l32"
	case n <= 64:
		return "l64"
	case n <= 128:
		return "l128"
	}
	return "lx"
}

// Placeholder is what a secret becomes: MUSTER-REDACTED-<len>-<fp>.
func (k Key) Placeholder(secret []byte) []byte {
	return []byte(PlaceholderPrefix + LenClass(len(secret)) + "-" + k.Fingerprint(secret))
}
