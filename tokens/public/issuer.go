package public

import (
	"crypto/rsa"
	"crypto/sha256"
	"fmt"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/cloudflare/pat-go/util"
)

type PublicIssuer struct {
	tokenType uint16
	tokenKey  *rsa.PrivateKey
}

func NewBasicPublicIssuer(key *rsa.PrivateKey) *PublicIssuer {
	return &PublicIssuer{
		tokenType: BasicPublicTokenType,
		tokenKey:  key,
	}
}

func NewBlindRSA4096PublicIssuer(key *rsa.PrivateKey) *PublicIssuer {
	return &PublicIssuer{
		tokenType: BlindRSA4096PublicTokenType,
		tokenKey:  key,
	}
}

func (i *PublicIssuer) TokenKey() *rsa.PublicKey {
	return &i.tokenKey.PublicKey
}

func (i *PublicIssuer) TokenKeyID() []byte {
	publicKeyEnc, err := util.MarshalTokenKeyPSSOID(&i.tokenKey.PublicKey)
	if err != nil {
		panic(err)
	}
	keyID := sha256.Sum256(publicKeyEnc)
	return keyID[:]
}

func (i PublicIssuer) Evaluate(req *PublicTokenRequest) ([]byte, error) {
	nk, err := tokenNk(i.tokenType)
	if err != nil {
		return nil, err
	}
	if req == nil || req.Type() != i.tokenType {
		return nil, fmt.Errorf("invalid token request type")
	}
	if i.tokenKey == nil || i.tokenKey.N == nil || i.tokenKey.N.BitLen() != nk*8 {
		return nil, fmt.Errorf("invalid RSA key size for token type 0x%04x", i.tokenType)
	}

	signer := blindrsa.NewSigner(i.tokenKey)
	blindSignature, err := signer.BlindSign(req.BlindedReq)
	if err != nil {
		return nil, err
	}

	return blindSignature, nil
}

func (i PublicIssuer) Type() uint16 {
	return i.tokenType
}
