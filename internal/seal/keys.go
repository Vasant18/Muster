package seal

import (
	"bytes"
	"encoding/pem"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
)

// PEM types of the key files. The two public types are KRYPT's own, so a
// public key file is the same file in both products.
const (
	PEMRecipientPrivate = "MUSTER BUNDLE RECIPIENT KEY"
	PEMKitSigning       = "MUSTER KIT SIGNING KEY"
	PEMRecipientPublic  = "KRYPT RECIPIENT PUBLIC KEY"
	PEMSigningPublic    = "KRYPT SIGNING PUBLIC KEY"

	// MaxKeyFile is the largest key file read.
	MaxKeyFile = 8 << 10
)

func encode(kind string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})
}

// decode reads exactly the one block of the form encode writes. A second
// block, text around it, a header line or another line ending is refused, so
// a file that decodes is the file this build would have written.
func decode(kind string, text []byte) ([]byte, error) {
	if len(text) == 0 || len(text) > MaxKeyFile {
		return nil, refused(ReasonBadKey, "key file of %d bytes, limit %d", len(text), MaxKeyFile)
	}
	block, rest := pem.Decode(text)
	if block == nil || len(rest) != 0 || block.Type != kind || len(block.Headers) != 0 ||
		!bytes.Equal(encode(kind, block.Bytes), text) {
		return nil, refused(ReasonBadKey, "not one canonical %s block", "key")
	}
	return block.Bytes, nil
}

// EncodeRecipientPrivate writes the tenant's recipient private key.
func EncodeRecipientPrivate(k *kem.PrivateKey) ([]byte, error) {
	b, err := k.Bytes()
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return encode(PEMRecipientPrivate, b), nil
}

// ParseRecipientPrivate reads it.
func ParseRecipientPrivate(text []byte) (*kem.PrivateKey, error) {
	b, err := decode(PEMRecipientPrivate, text)
	if err != nil {
		return nil, err
	}
	k, err := kem.ParsePrivateKey(b)
	if err != nil {
		return nil, refused(ReasonBadKey, "the recipient key does not parse")
	}
	return k, nil
}

// EncodeRecipientPublic writes a recipient public key as KRYPT does.
func EncodeRecipientPublic(p *kem.PublicKey) []byte { return encode(PEMRecipientPublic, p.Bytes()) }

// ParseRecipientPublic reads it.
func ParseRecipientPublic(text []byte) (*kem.PublicKey, error) {
	b, err := decode(PEMRecipientPublic, text)
	if err != nil {
		return nil, err
	}
	p, err := kem.ParsePublicKey(b)
	if err != nil {
		return nil, refused(ReasonBadKey, "the recipient public key does not parse")
	}
	return p, nil
}

// EncodeKitSigning writes the signing private key of one kit.
func EncodeKitSigning(k *sign.PrivateKey) []byte {
	b := k.Bytes()
	defer clear(b)
	return encode(PEMKitSigning, b)
}

// ParseKitSigning reads it.
func ParseKitSigning(text []byte) (*sign.PrivateKey, error) {
	b, err := decode(PEMKitSigning, text)
	if err != nil {
		return nil, err
	}
	k, err := sign.ParsePrivateKey(b)
	if err != nil {
		return nil, refused(ReasonBadKey, "the signing key does not parse")
	}
	return k, nil
}

// EncodeSigningPublic writes a signing public key as KRYPT does.
func EncodeSigningPublic(p *sign.PublicKey) []byte { return encode(PEMSigningPublic, p.Bytes()) }

// ParseSigningPublic reads it.
func ParseSigningPublic(text []byte) (*sign.PublicKey, error) {
	b, err := decode(PEMSigningPublic, text)
	if err != nil {
		return nil, err
	}
	p, err := sign.ParsePublicKey(b)
	if err != nil {
		return nil, refused(ReasonBadKey, "the signing public key does not parse")
	}
	return p, nil
}
