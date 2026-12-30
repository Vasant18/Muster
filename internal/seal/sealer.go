package seal

import (
	"time"

	"github.com/Vasant18/krypt/kem"
	"github.com/Vasant18/krypt/sign"
	"github.com/Vasant18/krypt/suite"
)

// Sealer seals bundles with one kit's signing key to the tenant's recipient
// key. The collector holds one, so the command needs no KRYPT type.
type Sealer struct {
	signer *sign.PrivateKey
	to     *kem.PublicKey
}

// NewSealer reads the kit signing key and the recipient public key from their
// files' text. A key of a suite KRYPT's default policy refuses is a downgrade,
// whatever its file says.
func NewSealer(signingKey, recipientPub []byte) (*Sealer, error) {
	signer, err := ParseKitSigning(signingKey)
	if err != nil {
		return nil, err
	}
	to, err := ParseRecipientPublic(recipientPub)
	if err != nil {
		return nil, err
	}
	pol := suite.Default()
	if pol.Sig(signer.Scheme) != nil || pol.KEM(to.Scheme) != nil {
		return nil, refused(ReasonDowngrade, "signature %s, key wrapping %s", signer.Scheme, to.Scheme)
	}
	return &Sealer{signer: signer, to: to}, nil
}

// Seal seals plain, a bundle of the tenant collected at the time given.
func (s *Sealer) Seal(plain []byte, tenant string, at time.Time) ([]byte, error) {
	return Seal(plain, Params{Tenant: tenant, Signer: s.signer, To: s.to, At: at})
}

// SignerID and RecipientID are the key IDs a sealed bundle names.
func (s *Sealer) SignerID() string    { return s.signer.Public().ID().String() }
func (s *Sealer) RecipientID() string { return s.to.ID().String() }
