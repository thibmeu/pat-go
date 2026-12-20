package public

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"

	"github.com/cloudflare/circl/blindsign/blindrsa"
	"github.com/cloudflare/pat-go/tokens"
)

type PublicClient struct {
	tokenType uint16
}

func NewBasicPublicClient() PublicClient {
	return PublicClient{tokenType: BasicPublicTokenType}
}

func NewBlindRSA4096PublicClient() PublicClient {
	return PublicClient{tokenType: BlindRSA4096PublicTokenType}
}

type PublicTokenRequestState struct {
	tokenInput      []byte
	request         *PublicTokenRequest
	verificationKey *rsa.PublicKey
	state           blindrsa.State
}

func (s PublicTokenRequestState) Request() *PublicTokenRequest {
	return s.request
}

func (s PublicTokenRequestState) ForTestsOnlyVerifier() blindrsa.State {
	return s.state
}

func (s PublicTokenRequestState) FinalizeToken(blindSignature []byte) (tokens.Token, error) {
	verifier, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, s.verificationKey)
	if err != nil {
		return tokens.Token{}, err
	}
	signature, err := verifier.Finalize(s.state, blindSignature)
	if err != nil {
		return tokens.Token{}, err
	}

	tokenData := append(append([]byte(nil), s.tokenInput...), signature...)
	token, err := UnmarshalPublicToken(tokenData)
	if err != nil {
		return tokens.Token{}, err
	}

	// Sanity check: verify the token signature
	hash := sha512.New384()
	_, err = hash.Write(token.AuthenticatorInput())
	if err != nil {
		return tokens.Token{}, err
	}
	digest := hash.Sum(nil)

	err = rsa.VerifyPSS(s.verificationKey, crypto.SHA384, digest, token.Authenticator, &rsa.PSSOptions{
		Hash:       crypto.SHA384,
		SaltLength: crypto.SHA384.Size(),
	})
	if err != nil {
		return tokens.Token{}, err
	}

	return token, nil
}

func (c PublicClient) createTokenRequest(challenge, nonce, tokenKeyID []byte, tokenKey *rsa.PublicKey, blindRand io.Reader) (PublicTokenRequestState, error) {
	nk, err := tokenNk(c.tokenType)
	if err != nil {
		return PublicTokenRequestState{}, err
	}
	if tokenKey == nil || tokenKey.N == nil || tokenKey.N.BitLen() != nk*8 {
		return PublicTokenRequestState{}, fmt.Errorf("invalid RSA key size for token type 0x%04x", c.tokenType)
	}
	if len(tokenKeyID) == 0 {
		return PublicTokenRequestState{}, fmt.Errorf("empty token key ID")
	}

	client, err := blindrsa.NewClient(blindrsa.SHA384PSSDeterministic, tokenKey)
	if err != nil {
		return PublicTokenRequestState{}, err
	}

	context := sha256.Sum256(challenge)
	token := tokens.Token{
		TokenType:     c.tokenType,
		Nonce:         nonce,
		Context:       context[:],
		KeyID:         tokenKeyID,
		Authenticator: nil, // No signature computed yet
	}
	tokenInput := token.AuthenticatorInput()
	preparedMsg, err := client.Prepare(rand.Reader, tokenInput)
	if err != nil {
		return PublicTokenRequestState{}, err
	}
	blindedMessage, verifierState, err := client.Blind(blindRand, preparedMsg)
	if err != nil {
		return PublicTokenRequestState{}, err
	}

	request := &PublicTokenRequest{
		tokenType:  c.tokenType,
		TokenKeyID: tokenKeyID[len(tokenKeyID)-1],
		BlindedReq: blindedMessage,
	}

	return PublicTokenRequestState{
		tokenInput:      tokenInput,
		request:         request,
		state:           verifierState,
		verificationKey: tokenKey,
	}, nil
}

// https://www.rfc-editor.org/rfc/rfc9578#name-issuance-protocol-for-publi
func (c PublicClient) CreateTokenRequest(challenge, nonce []byte, tokenKeyID []byte, tokenKey *rsa.PublicKey) (PublicTokenRequestState, error) {
	return c.createTokenRequest(challenge, nonce, tokenKeyID, tokenKey, rand.Reader)
}

func (c PublicClient) CreateTokenRequestWithBlind(challenge, nonce []byte, tokenKeyID []byte, tokenKey *rsa.PublicKey, blind, salt []byte) (PublicTokenRequestState, error) {
	return c.createTokenRequest(challenge, nonce, tokenKeyID, tokenKey, io.MultiReader(bytes.NewReader(salt), bytes.NewReader(blind)))
}
