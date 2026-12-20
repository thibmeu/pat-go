package public

import (
	"fmt"

	"github.com/cloudflare/pat-go/tokens"
	"golang.org/x/crypto/cryptobyte"
)

const BasicNk int = 256        // defined in RFC 9578 Section 8.2.2 https://datatracker.ietf.org/doc/html/rfc9578#name-token-type-blind-rsa-2048-b
const BlindRSA4096Nk int = 512 // defined in draft-meunier-privacypass-blindrsa-4096 Section 2

func tokenNk(tokenType uint16) (int, error) {
	switch tokenType {
	case BasicPublicTokenType:
		return BasicNk, nil
	case BlindRSA4096PublicTokenType:
		return BlindRSA4096Nk, nil
	default:
		return 0, fmt.Errorf("invalid Token type: 0x%04x", tokenType)
	}
}

func UnmarshalPublicToken(data []byte) (tokens.Token, error) {
	s := cryptobyte.String(data)

	token := tokens.Token{}
	if !s.ReadUint16(&token.TokenType) {
		return tokens.Token{}, fmt.Errorf("invalid Token encoding")
	}
	nk, err := tokenNk(token.TokenType)
	if err != nil {
		return tokens.Token{}, err
	}
	if !s.ReadBytes(&token.Nonce, 32) ||
		!s.ReadBytes(&token.Context, 32) ||
		!s.ReadBytes(&token.KeyID, 32) ||
		!s.ReadBytes(&token.Authenticator, nk) ||
		!s.Empty() {
		return tokens.Token{}, fmt.Errorf("invalid Token encoding")
	}

	return token, nil
}
