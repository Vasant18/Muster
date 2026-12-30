// Package seal signs and encrypts a bundle with KRYPT's formats and opens it
// again. It holds no file, no key store and no clock: the caller gives it
// keys and bytes. Opening checks the signed header before it decrypts
// anything, and every limit is checked before a buffer is sized from a field.
package seal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/stream"
	"github.com/Vasant18/krypt/suite"

	"github.com/Vasant18/muster/internal/model"
)

// Schema is the version of the sealed bundle format this build writes.
const Schema = "muster.sealed/1.0"

const (
	// Magic starts every sealed bundle.
	Magic = "MUSTSEAL"
	// Major and Minor are the version this build writes.
	Major, Minor = 1, 0
	// Purpose is the signature purpose KRYPT binds into every signature.
	Purpose = "muster sealed bundle"
	// MaxPlain is the largest bundle that is sealed or opened, the same as
	// the bundle reader's limit for a whole bundle.
	MaxPlain int64 = 512 << 20
	// HeaderAllowance is what a file may hold beyond the stream.
	HeaderAllowance = 64 << 10

	maxTenant    = 40
	maxWrapped   = 2048
	maxExtension = 4096
	dataKeyLen   = 32
)

// FileLimit is the largest file that can hold a bundle of at most maxPlain
// bytes.
func FileLimit(maxPlain int64) int64 {
	return stream.EncryptedSize(maxPlain) + HeaderAllowance
}

// Reasons a sealed bundle is refused.
const (
	ReasonMalformed        = "sealed-malformed"
	ReasonTooLarge         = "sealed-too-large"
	ReasonNewerSchema      = "newer-schema"
	ReasonDowngrade        = "downgrade"
	ReasonUnsupportedSuite = "unsupported-suite"
	ReasonWrongTenant      = "wrong-tenant"
	ReasonUnknownSigner    = "unknown-signer"
	ReasonBadSignature     = "bad-signature"
	ReasonRotatedKey       = "rotated-key"
	ReasonTampered         = "tampered"
	ReasonUnknownRecipient = "unknown-recipient"
	ReasonCannotOpen       = "cannot-open"
	ReasonBadKey           = "bad-key"
)

// ErrRefused is wrapped by every refusal; the command maps it to exit code 3.
var ErrRefused = errors.New("seal: refused")

// ErrUnknownKey is what a key lookup returns for an ID it does not hold.
var ErrUnknownKey = errors.New("seal: no such key")

// RefusedError names why a sealed bundle was refused. Detail holds counts
// only: never a byte of the bundle, never a name.
type RefusedError struct{ Reason, Detail string }

func (e *RefusedError) Error() string {
	if e.Detail != "" {
		return "seal: refused: " + e.Reason + " (" + e.Detail + ")"
	}
	return "seal: refused: " + e.Reason
}

func (e *RefusedError) Unwrap() error { return ErrRefused }

func refused(reason, format string, args ...any) error {
	return &RefusedError{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// Header is the signed part of a sealed bundle.
type Header struct {
	Major, Minor uint8
	Sig          suite.Sig
	KEM          suite.KEM
	AEAD         suite.AEAD
	Tenant       string
	Signer       sign.KeyID
	Recipient    sign.KeyID
	SealedAt     int64
	PlainSize    uint64
	Wrapped      []byte
	CipherSize   uint64
	CipherSHA256 [32]byte
	Extension    []byte
	// UnreadExtension is the number of extension bytes of a newer minor
	// version that this build did not read.
	UnreadExtension int

	offsets   offsets
	signature []byte
}

// offsets locate each field in the bytes the header was read from.
type offsets struct {
	signer, recipient, sealedAt, plainSize, wrappedLen, wrapped int
	cipherSize, digest, extLen, ext, sig, cipher                int
}

func (h *Header) context() []byte {
	b := make([]byte, 0, 96)
	b = append(b, Magic...)
	b = append(b, h.Major, h.Minor)
	b = binary.BigEndian.AppendUint16(b, uint16(h.Sig))
	b = binary.BigEndian.AppendUint16(b, uint16(h.KEM))
	b = binary.BigEndian.AppendUint16(b, uint16(h.AEAD))
	b = append(b, byte(len(h.Tenant)))
	b = append(b, h.Tenant...)
	b = append(b, h.Signer[:]...)
	b = append(b, h.Recipient[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(h.SealedAt))
	return binary.BigEndian.AppendUint64(b, h.PlainSize)
}

// encode is every byte the signature covers.
func (h *Header) encode() []byte {
	b := h.context()
	b = binary.BigEndian.AppendUint16(b, uint16(len(h.Wrapped)))
	b = append(b, h.Wrapped...)
	b = binary.BigEndian.AppendUint64(b, h.CipherSize)
	b = append(b, h.CipherSHA256[:]...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(h.Extension)))
	return append(b, h.Extension...)
}

// bind ties the data key and the stream to the context of one header.
func (h *Header) bind() [32]byte {
	d := sha256.New()
	d.Write([]byte("muster sealed context v1\x00"))
	d.Write(h.context())
	var out [32]byte
	d.Sum(out[:0])
	return out
}

func wrapInfo(bind [32]byte) []byte { return append([]byte("muster sealed key v1\x00"), bind[:]...) }

// Params are what Seal needs.
type Params struct {
	Tenant string
	Signer *sign.PrivateKey
	To     *kem.PublicKey
	At     time.Time
	// Policy is what the keys must satisfy; the zero value is KRYPT's default.
	Policy suite.Policy
	// Minor and Extension are for a later version of the format; the
	// extension must be empty under minor 0.
	Minor     uint8
	Extension []byte
}

func policyOrDefault(p suite.Policy) suite.Policy {
	if p.Sigs == nil && p.KEMs == nil && p.AEADs == nil {
		return suite.Default()
	}
	return p
}

// Seal encrypts plain to the recipient and signs the header. The result is
// different every time.
func Seal(plain []byte, p Params) ([]byte, error) {
	pol := policyOrDefault(p.Policy)
	switch {
	case !model.ValidSlug(p.Tenant):
		return nil, errors.New("seal: the tenant is not a slug")
	case p.Signer == nil || p.To == nil:
		return nil, errors.New("seal: a signing key and a recipient key are needed")
	case p.At.Unix() <= 0:
		return nil, errors.New("seal: a time is needed")
	case int64(len(plain)) > MaxPlain:
		return nil, errors.New("seal: the bundle is over the size limit")
	case p.Minor == 0 && len(p.Extension) > 0, len(p.Extension) > maxExtension:
		return nil, errors.New("seal: the extension is not allowed")
	}
	if err := errors.Join(pol.Sig(p.Signer.Scheme), pol.KEM(p.To.Scheme), pol.AEAD(suite.AES256GCMStream)); err != nil {
		return nil, err
	}
	h := &Header{
		Major: Major, Minor: p.Minor, Sig: p.Signer.Scheme, KEM: p.To.Scheme, AEAD: suite.AES256GCMStream,
		Tenant: p.Tenant, Signer: p.Signer.Public().ID(), Recipient: p.To.ID(),
		SealedAt: p.At.Unix(), PlainSize: uint64(len(plain)), Extension: p.Extension,
	}
	dataKey := make([]byte, dataKeyLen)
	if _, err := io.ReadFull(rand.Reader, dataKey); err != nil {
		return nil, err
	}
	defer clear(dataKey)
	bind := h.bind()
	var err error
	if h.Wrapped, err = kem.Wrap(p.To, wrapInfo(bind), dataKey); err != nil {
		return nil, err
	}
	var ct bytes.Buffer
	ct.Grow(int(stream.EncryptedSize(int64(len(plain)))))
	if err := stream.Seal(&ct, bytes.NewReader(plain), dataKey, bind[:]); err != nil {
		return nil, err
	}
	h.CipherSize = uint64(ct.Len())
	h.CipherSHA256 = sha256.Sum256(ct.Bytes())
	head := h.encode()
	sig, err := p.Signer.Sign(Purpose, head)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(head)+len(sig)+ct.Len())
	out = append(out, head...)
	out = append(out, sig...)
	return append(out, ct.Bytes()...), nil
}

// IsSealed reports whether data starts with the sealed magic: it claims to be
// signed, and from here every failure is a refusal.
func IsSealed(data []byte) bool {
	return len(data) >= len(Magic) && string(data[:len(Magic)]) == Magic
}

type reader struct {
	b   []byte
	off int
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || n > len(r.b)-r.off {
		r.bad = true
		return nil
	}
	v := r.b[r.off : r.off+n]
	r.off += n
	return v
}

func (r *reader) u8() uint8 {
	if v := r.take(1); v != nil {
		return v[0]
	}
	return 0
}

func (r *reader) u16() uint16 {
	if v := r.take(2); v != nil {
		return binary.BigEndian.Uint16(v)
	}
	return 0
}

func (r *reader) u64() uint64 {
	if v := r.take(8); v != nil {
		return binary.BigEndian.Uint64(v)
	}
	return 0
}

func knownSig(s suite.Sig) bool {
	return s == suite.Ed25519 || s == suite.MLDSA65Ed25519 || s == suite.MLDSA87Ed25519
}
func knownKEM(k suite.KEM) bool   { return k == suite.X25519 || k == suite.XWing }
func knownAEAD(a suite.AEAD) bool { return a == suite.AES256GCMStream }
func short(r *reader, what string) error {
	return refused(ReasonMalformed, "the file ends inside %s after %d bytes", what, r.off)
}

// ParseHeader reads the header of a sealed bundle and checks its structure
// against the limits. It checks no signature and decrypts nothing. When the
// signature scheme is not one KRYPT knows, the signature and the ciphertext
// are not located and Open refuses the suite.
func ParseHeader(data []byte) (*Header, error) {
	r := &reader{b: data}
	if m := r.take(len(Magic)); m == nil || string(m) != Magic {
		return nil, refused(ReasonMalformed, "no sealed bundle magic in %d bytes", len(data))
	}
	h := &Header{}
	h.Major, h.Minor = r.u8(), r.u8()
	h.Sig, h.KEM, h.AEAD = suite.Sig(r.u16()), suite.KEM(r.u16()), suite.AEAD(r.u16())
	tl := int(r.u8())
	if r.bad {
		return nil, short(r, "the version and suites")
	}
	switch {
	case h.Major > Major:
		return nil, &RefusedError{Reason: ReasonNewerSchema, Detail: fmt.Sprintf("major %d, this build reads %d", h.Major, Major)}
	case h.Major == 0:
		return nil, refused(ReasonMalformed, "major version 0")
	case tl < 1 || tl > maxTenant:
		return nil, refused(ReasonMalformed, "tenant length %d, limit %d", tl, maxTenant)
	}
	tenant := r.take(tl)
	if r.bad {
		return nil, short(r, "the tenant")
	}
	h.Tenant = string(tenant)
	if !model.ValidSlug(h.Tenant) {
		return nil, refused(ReasonMalformed, "the tenant is not a slug")
	}
	h.offsets.signer = r.off
	copy(h.Signer[:], r.take(len(h.Signer)))
	h.offsets.recipient = r.off
	copy(h.Recipient[:], r.take(len(h.Recipient)))
	h.offsets.sealedAt = r.off
	sealedAt := r.u64()
	h.offsets.plainSize = r.off
	h.PlainSize = r.u64()
	h.offsets.wrappedLen = r.off
	wl := int(r.u16())
	if r.bad {
		return nil, short(r, "the fixed fields")
	}
	switch {
	case sealedAt == 0 || sealedAt > 1<<62:
		return nil, refused(ReasonMalformed, "the sealing time is out of range")
	case h.PlainSize > uint64(MaxPlain):
		return nil, refused(ReasonTooLarge, "plain size %d, limit %d", h.PlainSize, MaxPlain)
	case wl < 1 || wl > maxWrapped:
		return nil, refused(ReasonTooLarge, "wrapped key %d bytes, limit %d", wl, maxWrapped)
	}
	h.SealedAt = int64(sealedAt)
	h.offsets.wrapped = r.off
	h.Wrapped = r.take(wl)
	h.offsets.cipherSize = r.off
	h.CipherSize = r.u64()
	h.offsets.digest = r.off
	copy(h.CipherSHA256[:], r.take(len(h.CipherSHA256)))
	h.offsets.extLen = r.off
	el := int(r.u16())
	if r.bad {
		return nil, short(r, "the wrapped key and the digest")
	}
	if el > maxExtension {
		return nil, refused(ReasonTooLarge, "extension %d bytes, limit %d", el, maxExtension)
	}
	h.offsets.ext = r.off
	h.Extension = r.take(el)
	if r.bad {
		return nil, short(r, "the extension")
	}
	if h.Minor == 0 && el > 0 {
		return nil, refused(ReasonMalformed, "%d bytes of extension under minor 0", el)
	}
	if h.Minor > Minor {
		h.UnreadExtension = el
	}
	if want := uint64(stream.EncryptedSize(int64(h.PlainSize))); h.CipherSize != want {
		return nil, refused(ReasonMalformed, "cipher size %d, plain size %d needs %d", h.CipherSize, h.PlainSize, want)
	}
	h.offsets.sig = r.off
	n := sign.SignatureSize(h.Sig)
	if n == 0 {
		return h, nil
	}
	h.signature = r.take(n)
	if r.bad {
		return nil, short(r, "the signature")
	}
	h.offsets.cipher = r.off
	return h, nil
}

// Trust is what the caller knows about keys and the tenant.
type Trust struct {
	Tenant string
	// Policy narrows KRYPT's default; it cannot widen it. The zero value is
	// the default.
	Policy suite.Policy
	// Signer returns the public key with an ID, and the time it was retired
	// (the zero time when it was not), or ErrUnknownKey.
	Signer func(sign.KeyID) (*sign.PublicKey, time.Time, error)
	// Recipient does the same for private recipient keys.
	Recipient func(sign.KeyID) (*kem.PrivateKey, time.Time, error)
	// MaxPlain is the largest bundle accepted; the zero value is MaxPlain.
	MaxPlain int64
}

// Open verifies a sealed bundle and returns the bundle it holds. A failure
// is a *RefusedError, or the error a lookup returned for a cause other than
// an unknown key. Nothing is decrypted before the signature and the digest
// of the ciphertext have passed.
func Open(data []byte, t Trust) ([]byte, *Header, error) {
	h, err := ParseHeader(data)
	if err != nil {
		return nil, nil, err
	}
	limit := t.MaxPlain
	if limit <= 0 || limit > MaxPlain {
		limit = MaxPlain
	}
	if h.PlainSize > uint64(limit) {
		return nil, nil, refused(ReasonTooLarge, "plain size %d, limit %d", h.PlainSize, limit)
	}
	pol := policyOrDefault(t.Policy).Intersect(suite.Default())
	if err := checkSuites(h, pol); err != nil {
		return nil, nil, err
	}
	if h.Tenant != t.Tenant {
		return nil, nil, refused(ReasonWrongTenant, "")
	}
	pub, signerRetired, err := t.Signer(h.Signer)
	if errors.Is(err, ErrUnknownKey) {
		return nil, nil, refused(ReasonUnknownSigner, "")
	}
	if err != nil {
		return nil, nil, err
	}
	if pub == nil || pub.Scheme != h.Sig {
		return nil, nil, refused(ReasonBadSignature, "")
	}
	if pub.Verify(Purpose, data[:h.offsets.sig], h.signature) != nil {
		return nil, nil, refused(ReasonBadSignature, "")
	}
	if retiredBefore(signerRetired, h.SealedAt) {
		return nil, nil, refused(ReasonRotatedKey, "")
	}
	if err := h.CheckCiphertext(data); err != nil {
		return nil, nil, err
	}
	cipher := data[h.offsets.cipher:]
	priv, recipientRetired, err := t.Recipient(h.Recipient)
	if errors.Is(err, ErrUnknownKey) {
		return nil, nil, refused(ReasonUnknownRecipient, "")
	}
	if err != nil {
		return nil, nil, err
	}
	if priv == nil {
		return nil, nil, refused(ReasonUnknownRecipient, "")
	}
	if retiredBefore(recipientRetired, h.SealedAt) {
		return nil, nil, refused(ReasonRotatedKey, "")
	}
	bind := h.bind()
	dataKey, err := kem.Unwrap(priv, wrapInfo(bind), h.Wrapped)
	if err != nil || len(dataKey) != dataKeyLen {
		clear(dataKey)
		return nil, nil, refused(ReasonCannotOpen, "")
	}
	defer clear(dataKey)
	sr, err := stream.NewReader(bytes.NewReader(cipher), dataKey, bind[:])
	if err != nil {
		return nil, nil, refused(ReasonTampered, "the stream header does not open")
	}
	plain := make([]byte, h.PlainSize)
	if _, err := io.ReadFull(sr, plain); err != nil {
		return nil, nil, refused(ReasonTampered, "the stream does not open to %d bytes", h.PlainSize)
	}
	if n, err := sr.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		return nil, nil, refused(ReasonTampered, "the stream holds more than %d bytes", h.PlainSize)
	}
	return plain, h, nil
}

// SigOffset and CipherOffset are where the signature and the ciphertext start
// in the bytes the header was read from. Both are zero when the signature
// scheme is not one KRYPT knows.
func (h *Header) SigOffset() int    { return h.offsets.sig }
func (h *Header) CipherOffset() int { return h.offsets.cipher }

// CheckCiphertext checks that the bytes after the signature are the ciphertext
// the header names: the length, and the SHA-256 in constant time. It checks no
// signature, so on its own it shows integrity and not origin.
func (h *Header) CheckCiphertext(data []byte) error {
	if h.offsets.cipher == 0 || h.offsets.cipher > len(data) {
		return refused(ReasonMalformed, "no ciphertext in %d bytes", len(data))
	}
	cipher := data[h.offsets.cipher:]
	if uint64(len(cipher)) != h.CipherSize {
		return refused(ReasonTampered, "ciphertext %d bytes, the header says %d", len(cipher), h.CipherSize)
	}
	sum := sha256.Sum256(cipher)
	if subtle.ConstantTimeCompare(sum[:], h.CipherSHA256[:]) != 1 {
		return refused(ReasonTampered, "the ciphertext is not the signed one")
	}
	return nil
}

func checkSuites(h *Header, pol suite.Policy) error {
	if !knownSig(h.Sig) || !knownKEM(h.KEM) || !knownAEAD(h.AEAD) {
		return refused(ReasonUnsupportedSuite, "signature 0x%04x, key wrapping 0x%04x, cipher 0x%04x", uint16(h.Sig), uint16(h.KEM), uint16(h.AEAD))
	}
	if err := errors.Join(pol.Sig(h.Sig), pol.KEM(h.KEM), pol.AEAD(h.AEAD)); err != nil {
		return refused(ReasonDowngrade, "signature %s, key wrapping %s, cipher %s", h.Sig, h.KEM, h.AEAD)
	}
	return nil
}

// retiredBefore reports whether a key retired at the given time was already
// retired when the bundle was sealed.
func retiredBefore(retired time.Time, sealedAt int64) bool {
	return !retired.IsZero() && sealedAt > retired.Unix()
}
