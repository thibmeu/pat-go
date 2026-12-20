package batched

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/cloudflare/circl/oprf"
	"github.com/cloudflare/pat-go/tokens"
	"github.com/cloudflare/pat-go/tokens/private"
	"github.com/cloudflare/pat-go/tokens/public"
	"github.com/cloudflare/pat-go/util"
	"golang.org/x/crypto/hkdf"
)

// 2048-bit RSA private key
const testTokenPrivateKey = `
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAyxrta2qV9bHOATpM/KsluUsuZKIwNOQlCn6rQ8DfOowSmTrx
KxEZCNS0cb7DHUtsmtnN2pBhKi7pA1I+beWiJNawLwnlw3TQz+Adj1KcUAp4ovZ5
CPpoK1orQwyB6vGvcte155T8mKMTknaHl1fORTtSbvm/bOuZl5uEI7kPRGGiKvN6
qwz1cz91l6vkTTHHMttooYHGy75gfYwOUuBlX9mZbcWE7KC+h6+814ozfRex26no
KLvYHikTFxROf/ifVWGXCbCWy7nqR0zq0mTCBz/kl0DAHwDhCRBgZpg9IeX4Pwhu
LoI8h5zUPO9wDSo1Kpur1hLQPK0C2xNLfiJaXwIDAQABAoIBAC8wm3c4tYz3efDJ
Ffgi38n0kNvq3x5636xXj/1XA8a7otqdWklyWIm3uhEvjG/zBVHZRz4AC8NcUOFn
q3+nOgwrIZZcS1klfBrAbL3PKOhj9nGOqMKQQ8HG2oRilJD9BJG/UtFyyVnBkhuW
lJxyV0e4p8eHGZX6C56xEHuoVMbDKm9HR8XRwwTHRn1VsICqIzo6Uv/fJhFMu1Qf
+mtpa3oJb43P9pygirWO+w+3U6pRhccwAWlrvOjAmeP0Ndy7/gXn26rSPbKmWcI6
3VIUB/FQsa8tkFTEFkIp1oQLejKk+EgUk66JWc8K6o3vDDyfdbmjTHVxi3ByyNur
F87+ykkCgYEA73MLD1FLwPWdmV/V+ZiMTEwTXRBc1W1D7iigNclp9VDAzXFI6ofs
3v+5N8hcZIdEBd9W6utHi/dBiEogDuSjljPRCqPsQENm2itTHzmNRvvI8wV1KQbP
eJOd0vPMl5iup8nYL+9ASfGYeX5FKlttKEm4ZIY0XUsx9pERoq4PlEsCgYEA2STJ
68thMWv9xKuz26LMQDzImJ5OSQD0hsts9Ge01G/rh0Dv/sTzO5wtLsiyDA/ZWkzB
8J+rO/y2xqBD9VkYKaGB/wdeJP0Z+n7sETetiKPbXPfgAi7VAe77Rmst/oEcGLUg
tm+XnfJSInoLU5HmtIdLg0kcQLVbN5+ZMmtkPb0CgYBSbhczmbfrYGJ1p0FBIFvD
9DiCRBzBOFE3TnMAsSqx0a/dyY7hdhN8HSqE4ouz68DmCKGiU4aYz3CW23W3ysvp
7EKdWBr/cHSazGlcCXLyKcFer9VKX1bS2nZtZZJb6arOhjTPI5zNF8d2o5pp33lv
chlxOaYTK8yyZfRdPXCNiwKBgQDV77oFV66dm7E9aJHerkmgbIKSYz3sDUXd3GSv
c9Gkj9Q0wNTzZKXkMB4P/un0mlTh88gMQ7PYeUa28UWjX7E/qwFB+8dUmA1VUGFT
IVEW06GXuhv46p0wt3zXx1dcbWX6LdJaDB4MHqevkiDAqHntmXLbmVd9pXCGn/a2
xznO3QKBgHkPJPEiCzRugzgN9UxOT5tNQCSGMOwJUd7qP0TWgvsWHT1N07JLgC8c
Yg0f1rCxEAQo5BVppiQFp0FA7W52DUnMEfBtiehZ6xArW7crO91gFRqKBWZ3Jjyz
/JcS8m5UgQxC8mmb/2wLD5TDvWw+XCfjUgWmvqIi5dcJgmuTAn5X
-----END RSA PRIVATE KEY-----`

// 4096-bit RSA private key from draft-meunier-privacypass-blindrsa-4096 Appendix A
const testTokenPrivateKey4096 = `
-----BEGIN PRIVATE KEY-----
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
6v4L7FN74ZVg7KmbTTMqb2ki+s/rd7k=
-----END PRIVATE KEY-----`

func loadPrivateKey(t testing.TB) *rsa.PrivateKey {
	block, _ := pem.Decode([]byte(testTokenPrivateKey))
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		t.Fatal("PEM private key decoding failed")
	}

	privateKey, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	return privateKey
}

func loadPrivateKey4096(t testing.TB) *rsa.PrivateKey {
	block, _ := pem.Decode([]byte(testTokenPrivateKey4096))
	if block == nil || block.Type != "PRIVATE KEY" {
		t.Fatal("PEM private key decoding failed")
	}

	privateKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}

	return privateKey.(*rsa.PrivateKey)
}

const (
	outputBatchedIssuanceTestVectorEnvironmentKey = "BATCHED_ISSUANCE_TEST_VECTORS_OUT"
	inputBatchedIssuanceTestVectorEnvironmentKey  = "BATCHED_ISSUANCE_TEST_VECTORS_IN"
)

func createTokenChallenge(tokenType uint16, redemptionContext []byte, issuerName string, originInfo []string) tokens.TokenChallenge {
	challenge := tokens.TokenChallenge{
		TokenType:       tokenType,
		RedemptionNonce: make([]byte, len(redemptionContext)),
		IssuerName:      issuerName,
		OriginInfo:      originInfo,
	}
	copy(challenge.RedemptionNonce, redemptionContext)
	return challenge
}

type basicIssuer[T private.PrivateIssuer | public.PublicIssuer] struct {
	inner T
}

func newBasicIssuer[T private.PrivateIssuer | public.PublicIssuer](inner T) basicIssuer[T] {
	return basicIssuer[T]{
		inner,
	}
}

func (i basicIssuer[T]) Evaluate(req tokens.TokenRequest) ([]byte, error) {
	switch inner := any(i.inner).(type) {
	case private.PrivateIssuer:
		req, ok := req.(*private.PrivateTokenRequest)
		if !ok {
			return nil, errors.New("TokenRequest does not match issuer type")
		}
		return inner.Evaluate(req)
	case public.PublicIssuer:
		req, ok := req.(*public.PublicTokenRequest)
		if !ok {
			return nil, errors.New("TokenRequest does not match issuer type")
		}
		return inner.Evaluate(req)
	default:
		panic("unreachable")
	}
}

func (i basicIssuer[T]) TokenKeyID() []byte {
	switch inner := any(i.inner).(type) {
	case private.PrivateIssuer:
		return inner.TokenKeyID()
	case public.PublicIssuer:
		return inner.TokenKeyID()
	default:
		panic("unreachable")
	}
}

func (i basicIssuer[T]) Type() uint16 {
	switch inner := any(i.inner).(type) {
	case private.PrivateIssuer:
		return inner.Type()
	case public.PublicIssuer:
		return inner.Type()
	default:
		panic("unreachable")
	}
}

func UnmarshalArbitratyToken(tokenType uint16, data []byte) (tokens.Token, error) {
	switch tokenType {
	case private.BasicPrivateTokenType, private.RistrettoPrivateTokenType:
		return private.UnmarshalPrivateToken(data)
	case public.BasicPublicTokenType, public.BlindRSA4096PublicTokenType:
		return public.UnmarshalPublicToken(data)
	default:
		return tokens.Token{}, errors.New("invalid Token encoding")
	}
}

// /////
// Basic issuance test vector
type rawIssuanceTestVector struct {
	TokenType  string   `json:"type"`
	PrivateKey string   `json:"skS"`
	PublicKey  string   `json:"pkS"`
	Challenge  string   `json:"token_challenge"`
	Nonce      *string  `json:"nonce,omitempty"`
	Nonces     []string `json:"nonces,omitempty"`
	Blind      *string  `json:"blind,omitempty"`
	Blinds     []string `json:"blinds,omitempty"`
	Salt       *string  `json:"salt,omitempty"`
	Token      *string  `json:"token,omitempty"`
	Tokens     []string `json:"tokens,omitempty"`
}

type rawBatchIssuanceTestVector struct {
	Issuance      []rawIssuanceTestVector `json:"issuance"`
	TokenRequest  string                  `json:"token_request"`
	TokenResponse string                  `json:"token_response"`
}

type IssuanceTestVector struct {
	tokenType uint16
	skS       []byte
	pkS       []byte
	challenge []byte
	nonce     []byte
	nonces    [][]byte
	blind     []byte
	blinds    [][]byte
	salt      []byte
	token     *tokens.Token
	tokens    []tokens.Token
}

type BatchedIssuanceTestVector struct {
	t             *testing.T
	issuance      []IssuanceTestVector
	tokenRequest  []byte
	tokenResponse []byte
}

type BasicPrivateIssuanceTestVectorArray struct {
	t       *testing.T
	vectors []BatchedIssuanceTestVector
}

func (tva BasicPrivateIssuanceTestVectorArray) MarshalJSON() ([]byte, error) {
	return json.Marshal(tva.vectors)
}

func (tva *BasicPrivateIssuanceTestVectorArray) UnmarshalJSON(data []byte) error {
	err := json.Unmarshal(data, &tva.vectors)
	if err != nil {
		return err
	}

	for i := range tva.vectors {
		tva.vectors[i].t = tva.t
	}
	return nil
}

func (etv BatchedIssuanceTestVector) MarshalJSON() ([]byte, error) {
	issuance := make([]rawIssuanceTestVector, len(etv.issuance))
	for i, v := range etv.issuance {
		tokenTypeEnc := make([]byte, 2)
		binary.BigEndian.PutUint16(tokenTypeEnc, v.tokenType)
		issuance[i] = rawIssuanceTestVector{
			TokenType:  util.MustHex(tokenTypeEnc),
			PrivateKey: util.MustHex(v.skS),
			PublicKey:  util.MustHex(v.pkS),
			Challenge:  util.MustHex(v.challenge),
		}
		if v.blind != nil {
			blind := util.MustHex(v.blind)
			issuance[i].Blind = &blind
		}
		if v.blinds != nil {
			issuance[i].Blinds = util.MustHexList(v.blinds)
		}
		if v.nonce != nil {
			nonce := util.MustHex(v.nonce)
			issuance[i].Nonce = &nonce
		}
		if v.nonces != nil {
			issuance[i].Nonces = util.MustHexList(v.nonces)
		}
		if v.salt != nil {
			salt := util.MustHex(v.salt)
			issuance[i].Salt = &salt
		}
		if v.token != nil {
			token := util.MustHex(v.token.Marshal())
			issuance[i].Token = &token
		}
		if v.tokens != nil {
			tokens := make([][]byte, len(v.tokens))
			for i, token := range v.tokens {
				tokens[i] = token.Marshal()
			}
			issuance[i].Tokens = util.MustHexList(tokens)
		}
	}
	return json.Marshal(rawBatchIssuanceTestVector{
		Issuance:      issuance,
		TokenRequest:  util.MustHex(etv.tokenRequest),
		TokenResponse: util.MustHex(etv.tokenResponse),
	})
}

func (etv *BatchedIssuanceTestVector) UnmarshalJSON(data []byte) error {
	var raw rawBatchIssuanceTestVector
	err := json.Unmarshal(data, &raw)
	if err != nil {
		return err
	}

	issuance := make([]IssuanceTestVector, len(raw.Issuance))
	for i, v := range raw.Issuance {
		res := IssuanceTestVector{
			tokenType: binary.BigEndian.Uint16(util.MustUnhex(etv.t, v.TokenType)),
			skS:       util.MustUnhex(nil, v.PrivateKey),
			pkS:       util.MustUnhex(nil, v.PublicKey),
			challenge: util.MustUnhex(nil, v.Challenge),
		}
		if v.Blind != nil {
			res.blind = util.MustUnhex(etv.t, *v.Blind)
		}
		if v.Blinds != nil {
			res.blinds = util.MustUnhexList(etv.t, v.Blinds)
		}
		if v.Nonce != nil {
			res.nonce = util.MustUnhex(etv.t, *v.Nonce)
		}
		if v.Nonces != nil {
			res.nonces = util.MustUnhexList(etv.t, v.Nonces)
		}
		if v.Salt != nil {
			res.salt = util.MustUnhex(etv.t, *v.Salt)
		}
		if v.Token != nil {
			token, err := UnmarshalArbitratyToken(res.tokenType, util.MustUnhex(etv.t, *v.Token))
			if err != nil {
				return err
			}
			res.token = &token
		}
		if v.Tokens != nil {
			tokens := make([]tokens.Token, len(v.Tokens))
			for i, token := range v.Tokens {
				token, err := UnmarshalArbitratyToken(res.tokenType, util.MustUnhex(etv.t, token))
				if err != nil {
					return err
				}
				tokens[i] = token
			}
			res.tokens = tokens
		}
		issuance[i] = res
	}
	etv.issuance = issuance
	etv.tokenRequest = util.MustUnhex(nil, raw.TokenRequest)
	etv.tokenResponse = util.MustUnhex(nil, raw.TokenResponse)

	return nil
}

type innerGeneratePrivate struct {
	challenge tokens.TokenChallenge
	sk        *oprf.PrivateKey
	issuer    *private.PrivateIssuer
	client    *private.PrivateClient
}

type innerGeneratePublic struct {
	challenge tokens.TokenChallenge
	sk        *rsa.PrivateKey
	issuer    *public.PublicIssuer
	client    *public.PublicClient
}

type innerGenerate struct {
	inner1 *innerGeneratePrivate
	inner2 *innerGeneratePublic
}

func newInnerGeneratePrivate(i *innerGeneratePrivate) innerGenerate {
	return innerGenerate{
		inner1: i,
		inner2: nil,
	}
}

func newInnerGeneratePublic(i *innerGeneratePublic) innerGenerate {
	return innerGenerate{
		inner1: nil,
		inner2: i,
	}
}

func (i innerGenerate) Challenge() (*tokens.TokenChallenge, error) {
	if i.inner1 != nil {
		return &i.inner1.challenge, nil
	}
	if i.inner2 != nil {
		return &i.inner2.challenge, nil
	}
	return nil, errors.New("unreachable")
}

func (i innerGenerate) PrivateKey() ([]byte, error) {
	if i.inner1 != nil {
		return util.MustMarshalPrivateOPRFKey(i.inner1.sk), nil
	}
	if i.inner2 != nil {
		return util.MustMarshalPrivateKey(i.inner2.sk), nil
	}
	return nil, errors.New("unreachable")
}

func (i innerGenerate) PublicKey() ([]byte, error) {
	if i.inner1 != nil {
		return util.MustMarshalPublicOPRFKey(i.inner1.issuer.TokenKey()), nil
	}
	if i.inner2 != nil {
		return util.MustMarshalPublicKey(i.inner2.issuer.TokenKey()), nil
	}
	return nil, errors.New("unreachable")
}

func (i innerGenerate) CreateTokenRequest(challenge []byte, nonce nonceOption) (*tokenRequestState, error) {
	if i.inner1 != nil {
		issuer := i.inner1.issuer
		client := i.inner1.client
		tokenKeyID := issuer.TokenKeyID()
		tokenPublicKey := issuer.TokenKey()

		requestState, err := client.CreateTokenRequest(challenge, nonce.nonce, tokenKeyID, tokenPublicKey)
		if err != nil {
			return nil, err
		}
		state := newTokenRequestStatePrivate(&requestState)
		return &state, nil
	}
	if i.inner2 != nil {
		issuer := i.inner2.issuer
		client := i.inner2.client
		tokenKeyID := issuer.TokenKeyID()
		tokenPublicKey := issuer.TokenKey()

		salt := make([]byte, 48)
		_, err := rand.Read(salt)
		if err != nil {
			return nil, err
		}
		blindInt, err := rand.Int(rand.Reader, tokenPublicKey.N)
		if err != nil {
			return nil, err
		}
		blind := blindInt.FillBytes(make([]byte, (tokenPublicKey.N.BitLen()+7)/8))
		requestState, err := client.CreateTokenRequestWithBlind(challenge, nonce.nonce, tokenKeyID, tokenPublicKey, blind, salt)
		if err != nil {
			return nil, err
		}
		state := newTokenRequestStatePublic(&publicTokenRequestState{&requestState, blind, salt})
		return &state, nil
	}
	return nil, errors.New("unreachable")
}

type publicTokenRequestState struct {
	reqState    *public.PublicTokenRequestState
	blind, salt []byte
}

type tokenRequestState struct {
	state1 *private.PrivateTokenRequestState
	state2 *publicTokenRequestState
}

func newTokenRequestStatePrivate(req *private.PrivateTokenRequestState) tokenRequestState {
	return tokenRequestState{
		state1: req,
		state2: nil,
	}
}

func newTokenRequestStatePublic(req *publicTokenRequestState) tokenRequestState {
	return tokenRequestState{
		state1: nil,
		state2: req,
	}
}

func (req tokenRequestState) Request() (tokens.TokenRequestWithDetails, error) {
	if req.state1 != nil {
		req := req.state1.Request()
		var withPrefix tokens.TokenRequestWithDetails = req
		return withPrefix, nil
	}
	if req.state2 != nil {
		req := req.state2.reqState.Request()
		var withPrefix tokens.TokenRequestWithDetails = req
		return withPrefix, nil
	}
	return nil, errors.New("unreachable")
}

func (req tokenRequestState) BlindOption() (*blindOption, error) {
	if req.state1 != nil {
		verifier := req.state1.ForTestsOnlyVerifier()
		blinds := verifier.CopyBlinds()
		blindEnc, err := blinds[0].MarshalBinary()
		if err != nil {
			return nil, err
		}
		option := blindOption{
			blind:  blindEnc,
			blinds: nil,
			salt:   nil,
		}
		return &option, nil
	}
	if req.state2 != nil {
		option := blindOption{
			blind:  req.state2.blind,
			blinds: nil,
			salt:   req.state2.salt,
		}
		return &option, nil
	}
	return nil, errors.New("unreachable")
}

func (req tokenRequestState) FinalizeToken(data []byte) (*tokenOption, error) {
	if req.state1 != nil {
		token, err := req.state1.FinalizeToken(data)
		if err != nil {
			return nil, err
		}
		option := newSingleTokenOption(&token)
		return &option, nil
	}
	if req.state2 != nil {
		token, err := req.state2.reqState.FinalizeToken(data)
		if err != nil {
			return nil, err
		}
		option := newSingleTokenOption(&token)
		return &option, nil
	}
	return nil, errors.New("unreachable")
}

type blindOption struct {
	blind  []byte
	blinds [][]byte
	salt   []byte
}

type nonceOption struct {
	nonce  []byte
	nonces [][]byte
}

func generateNonceOption(tokenType uint16) (*nonceOption, error) {
	nonces := make([][]byte, 3)
	for i := 0; i < len(nonces); i++ {
		nonces[i] = make([]byte, 32)
		_, err := rand.Reader.Read(nonces[i])
		if err != nil {
			return nil, err
		}
	}

	switch tokenType {
	case private.BasicPrivateTokenType, private.RistrettoPrivateTokenType, public.BasicPublicTokenType, public.BlindRSA4096PublicTokenType:
		option := newSingleNonceOption(nonces[0])
		return &option, nil
	default:
		return nil, fmt.Errorf("unsupported token type %d", tokenType)
	}
}

func newSingleNonceOption(nonce []byte) nonceOption {
	return nonceOption{
		nonce:  nonce,
		nonces: nil,
	}
}

func newArrayNonceOption(nonces [][]byte) nonceOption {
	return nonceOption{
		nonce:  nil,
		nonces: nonces,
	}
}

type tokenOption struct {
	token  *tokens.Token
	tokens []tokens.Token
}

func newSingleTokenOption(token *tokens.Token) tokenOption {
	return tokenOption{
		token:  token,
		tokens: nil,
	}
}

func newArrayTokenOption(tokens []tokens.Token) tokenOption {
	return tokenOption{
		token:  nil,
		tokens: tokens,
	}
}

func generateBatchIssuanceBlindingTestVector(t *testing.T, client *BatchedClient, issuer *BasicBatchedIssuer, tokenGenerate []innerGenerate) BatchedIssuanceTestVector {
	issuanceTestVectors := make([]IssuanceTestVector, len(tokenGenerate))
	requestStates := make([]tokenRequestState, len(tokenGenerate))
	requests := make([]tokens.TokenRequestWithDetails, len(tokenGenerate))
	nonces := make([]nonceOption, len(tokenGenerate))
	for i := 0; i < len(tokenGenerate); i++ {
		args := tokenGenerate[i]
		challenge, err := args.Challenge()
		if err != nil {
			t.Error(err)
		}
		option, err := generateNonceOption(challenge.TokenType)
		if err != nil {
			t.Error(err)
		}
		nonces[i] = *option
		challengeEnc := challenge.Marshal()
		requestState, err := args.CreateTokenRequest(challengeEnc, nonces[i])
		if err != nil {
			t.Error(err)
		}
		requestStates[i] = *requestState
		requests[i], err = requestState.Request()
		if err != nil {
			t.Error(err)
		}
	}

	tokenRequest, err := client.CreateTokenRequest(requests)
	if err != nil {
		t.Error(err)
	}
	batchedResps, err := issuer.EvaluateBatch(tokenRequest)
	if err != nil {
		t.Error(err)
	}

	resps, err := UnmarshalBatchedTokenResponses(batchedResps)
	if err != nil {
		t.Error(err)
	}

	for i := 0; i < len(resps); i++ {
		args := tokenGenerate[i]
		challenge, err := args.Challenge()
		if err != nil {
			t.Error(err)
		}
		resp := resps[i]
		requestState := requestStates[i]
		tokenOption, err := requestState.FinalizeToken(resp)
		if err != nil {
			t.Error(err)
		}

		blindOption, err := requestState.BlindOption()
		if err != nil {
			t.Error(err)
		}

		privateKey, err := args.PrivateKey()
		if err != nil {
			t.Error(err)
		}

		publicKey, err := args.PublicKey()
		if err != nil {
			t.Error(err)
		}
		issuanceTestVectors[i] = IssuanceTestVector{
			tokenType: challenge.TokenType,
			skS:       privateKey,
			pkS:       publicKey,
			challenge: challenge.Marshal(),
			nonce:     nonces[i].nonce,
			nonces:    nonces[i].nonces,
			blind:     blindOption.blind,
			blinds:    blindOption.blinds,
			salt:      blindOption.salt,
			token:     tokenOption.token,
			tokens:    tokenOption.tokens,
		}
	}

	return BatchedIssuanceTestVector{
		t:             t,
		issuance:      issuanceTestVectors,
		tokenRequest:  tokenRequest.Marshal(),
		tokenResponse: batchedResps,
	}
}

func verifyBasicPrivateIssuanceTestVector(t *testing.T, vector BatchedIssuanceTestVector) {
	tokenGenerate := make([]innerGenerate, len(vector.issuance))
	requestStates := make([]tokenRequestState, len(vector.issuance))
	requests := make([]tokens.TokenRequestWithDetails, len(vector.issuance))
	issuers := make([]Issuer, len(vector.issuance))
	for i, issuance := range vector.issuance {
		switch issuance.tokenType {
		case private.BasicPrivateTokenType:
			challengeEnc := issuance.challenge
			challenge, err := tokens.UnmarshalTokenChallenge(challengeEnc)
			if err != nil {
				t.Error(err)
			}
			sk := util.MustUnmarshalPrivateOPRFKey(issuance.skS)
			if err != nil {
				t.Fatal(err)
			}
			issuer := private.NewBasicPrivateIssuer(sk)
			issuers[i] = newBasicIssuer(*issuer)
			client := private.NewBasicPrivateClient()
			requestState, err := client.CreateTokenRequestWithBlind(challengeEnc, issuance.nonce, issuer.TokenKeyID(), issuer.TokenKey(), issuance.blind)
			if err != nil {
				t.Error(err)
			}
			requestStates[i] = newTokenRequestStatePrivate(&requestState)
			requests[i] = requestState.Request()
			tokenGenerate[i] = newInnerGeneratePrivate(&innerGeneratePrivate{
				challenge,
				sk,
				issuer,
				&client,
			})
		case private.RistrettoPrivateTokenType:
			challengeEnc := issuance.challenge
			challenge, err := tokens.UnmarshalTokenChallenge(challengeEnc)
			if err != nil {
				t.Error(err)
			}
			sk := util.MustUnmarshalBatchedPrivateOPRFKey(issuance.skS)
			if err != nil {
				t.Fatal(err)
			}
			issuer := private.NewRistrettoPrivateIssuer(sk)
			issuers[i] = newBasicIssuer(*issuer)
			client := private.NewRistrettoPrivateClient()
			requestState, err := client.CreateTokenRequestWithBlind(challengeEnc, issuance.nonce, issuer.TokenKeyID(), issuer.TokenKey(), issuance.blind)
			if err != nil {
				t.Error(err)
			}
			requestStates[i] = newTokenRequestStatePrivate(&requestState)
			requests[i] = requestState.Request()
			tokenGenerate[i] = newInnerGeneratePrivate(&innerGeneratePrivate{
				challenge,
				sk,
				issuer,
				&client,
			})
		case public.BasicPublicTokenType, public.BlindRSA4096PublicTokenType:
			challengeEnc := issuance.challenge
			challenge, err := tokens.UnmarshalTokenChallenge(challengeEnc)
			if err != nil {
				t.Error(err)
			}
			sk := util.MustUnmarshalPrivateKey(issuance.skS)
			var issuer *public.PublicIssuer
			var client public.PublicClient
			if issuance.tokenType == public.BasicPublicTokenType {
				issuer = public.NewBasicPublicIssuer(sk)
				client = public.NewBasicPublicClient()
			} else {
				issuer = public.NewBlindRSA4096PublicIssuer(sk)
				client = public.NewBlindRSA4096PublicClient()
			}
			issuers[i] = newBasicIssuer(*issuer)
			requestState, err := client.CreateTokenRequestWithBlind(challengeEnc, issuance.nonce, issuer.TokenKeyID(), issuer.TokenKey(), issuance.blind, issuance.salt)
			if err != nil {
				t.Error(err)
			}
			requestStates[i] = newTokenRequestStatePublic(&publicTokenRequestState{&requestState, issuance.blind, issuance.salt})
			requests[i] = requestState.Request()
			tokenGenerate[i] = newInnerGeneratePublic(&innerGeneratePublic{
				challenge,
				sk,
				issuer,
				&client,
			})
		}
	}

	issuer := NewBasicBatchedIssuer(issuers...)
	client := NewBasicClient()

	tokenRequest, err := client.CreateTokenRequest(requests)
	if err != nil {
		t.Error(err)
	}
	if !bytes.Equal(tokenRequest.Marshal(), vector.tokenRequest) {
		t.Fatal("TokenRequest mismatch")
	}

	batchedResps, err := issuer.EvaluateBatch(tokenRequest)
	if err != nil {
		t.Error(err)
	}
	// some issuer response are non deterministic, so we cannot check them

	resps, err := UnmarshalBatchedTokenResponses(batchedResps)
	if err != nil {
		t.Error(err)
	}

	for i, resp := range resps {
		option, err := requestStates[i].FinalizeToken(resp)
		if err != nil {
			t.Error(err)
		}
		issuance := vector.issuance[i]

		switch issuance.tokenType {
		case private.BasicPrivateTokenType, private.RistrettoPrivateTokenType, public.BasicPublicTokenType, public.BlindRSA4096PublicTokenType:
			if !bytes.Equal(option.token.Marshal(), issuance.token.Marshal()) {
				t.Fatal("Token mismatch")
			}
		}
	}
}

func verifyBatchedIssuanceTestVectors(t *testing.T, encoded []byte) {
	vectors := BasicPrivateIssuanceTestVectorArray{t: t}
	err := json.Unmarshal(encoded, &vectors)
	if err != nil {
		t.Fatalf("Error decoding test vector string: %v", err)
	}

	for _, vector := range vectors.vectors {
		verifyBasicPrivateIssuanceTestVector(t, vector)
	}
}

func TestVectorGenerateBatchedIssuance(t *testing.T) {
	hash := sha256.New
	secret := []byte("test vector secret")
	hkdf := hkdf.New(hash, secret, nil, []byte{0x00, byte(private.BasicPrivateTokenType & 0xFF)})

	redemptionContext := make([]byte, 32)
	util.MustRead(t, hkdf, redemptionContext)

	challenges := [][]tokens.TokenChallenge{
		{
			createTokenChallenge(private.BasicPrivateTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(public.BasicPublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(public.BlindRSA4096PublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(private.BasicPrivateTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
			createTokenChallenge(private.BasicPrivateTokenType, nil, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(public.BasicPublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
			createTokenChallenge(public.BasicPublicTokenType, nil, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(private.BasicPrivateTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
			createTokenChallenge(public.BasicPublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		},
		{
			createTokenChallenge(public.BasicPublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
			createTokenChallenge(public.BlindRSA4096PublicTokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		},
	}

	vectors := make([]BatchedIssuanceTestVector, len(challenges))
	for i := 0; i < len(challenges); i++ {
		issuers := make([]Issuer, 0)
		generateArgs := make([]innerGenerate, len(challenges[i]))
		for j := 0; j < len(challenges[i]); j++ {
			challenge := challenges[i][j]
			challengeEnc := challenge.Marshal()

			switch challenge.TokenType {
			case private.BasicPrivateTokenType:
				var seed [32]byte
				sk, err := oprf.DeriveKey(oprf.SuiteP384, oprf.VerifiableMode, seed[:], challengeEnc)
				if err != nil {
					t.Fatal(err)
				}
				issuer := private.NewBasicPrivateIssuer(sk)
				if issuer == nil {
					t.Fatal("Error creating type1 issuer")
				}
				issuers = append(issuers, newBasicIssuer(*issuer))
				client := private.NewBasicPrivateClient()
				generateArgs[j] = newInnerGeneratePrivate(&innerGeneratePrivate{
					challenge,
					sk,
					issuer,
					&client,
				})
			case private.RistrettoPrivateTokenType:
				var seed [32]byte
				sk, err := oprf.DeriveKey(oprf.SuiteRistretto255, oprf.VerifiableMode, seed[:], challengeEnc)
				if err != nil {
					t.Fatal(err)
				}
				issuer := private.NewRistrettoPrivateIssuer(sk)
				if issuer == nil {
					t.Fatal("Error creating type1 issuer")
				}
				issuers = append(issuers, newBasicIssuer(*issuer))
				client := private.NewRistrettoPrivateClient()
				generateArgs[j] = newInnerGeneratePrivate(&innerGeneratePrivate{
					challenge,
					sk,
					issuer,
					&client,
				})
			case public.BasicPublicTokenType:
				sk := loadPrivateKey(t)
				issuer := public.NewBasicPublicIssuer(sk)
				if issuer == nil {
					t.Fatal("Error creating type2 issuer")
				}
				issuers = append(issuers, newBasicIssuer(*issuer))
				client := public.NewBasicPublicClient()
				generateArgs[j] = newInnerGeneratePublic(&innerGeneratePublic{
					challenge,
					sk,
					issuer,
					&client,
				})
			case public.BlindRSA4096PublicTokenType:
				sk := loadPrivateKey4096(t)
				issuer := public.NewBlindRSA4096PublicIssuer(sk)
				if issuer == nil {
					t.Fatal("Error creating type6 issuer")
				}
				issuers = append(issuers, newBasicIssuer(*issuer))
				client := public.NewBlindRSA4096PublicClient()
				generateArgs[j] = newInnerGeneratePublic(&innerGeneratePublic{
					challenge,
					sk,
					issuer,
					&client,
				})
			default:
				t.Fatal("unsupported challenge token type for testing")
			}
		}

		issuer := NewBasicBatchedIssuer(issuers...)
		client := &BatchedClient{}

		vectors[i] = generateBatchIssuanceBlindingTestVector(t, client, issuer, generateArgs)
	}

	// Encode the test vectors
	encoded, err := json.Marshal(vectors)
	if err != nil {
		t.Fatalf("Error producing test vectors: %v", err)
	}

	// Verify that we process them correctly
	verifyBatchedIssuanceTestVectors(t, encoded)

	var outputFile string
	if outputFile = os.Getenv(outputBatchedIssuanceTestVectorEnvironmentKey); len(outputFile) > 0 {
		err := os.WriteFile(outputFile, encoded, 0644)
		if err != nil {
			t.Fatalf("Error writing test vectors: %v", err)
		}
	}
}

func TestVectorVerifyBatchedIssuance(t *testing.T) {
	var inputFile string
	if inputFile = os.Getenv(inputBatchedIssuanceTestVectorEnvironmentKey); len(inputFile) == 0 {
		t.Skip("Test vectors were not provided")
	}

	encoded, err := os.ReadFile(inputFile)
	if err != nil {
		t.Fatalf("Failed reading test vectors: %v", err)
	}

	verifyBatchedIssuanceTestVectors(t, encoded)
}

func TestBatchedPublicTokenRequestUnmarshal(t *testing.T) {
	issuer2 := public.NewBasicPublicIssuer(loadPrivateKey(t))
	issuer6 := public.NewBlindRSA4096PublicIssuer(loadPrivateKey4096(t))
	client2 := public.NewBasicPublicClient()
	client6 := public.NewBlindRSA4096PublicClient()

	nonce := make([]byte, 32)
	util.MustRead(t, rand.Reader, nonce)

	ch2 := createTokenChallenge(public.BasicPublicTokenType, nil, "issuer.example", []string{"origin.example"}).Marshal()
	ch6 := createTokenChallenge(public.BlindRSA4096PublicTokenType, nil, "issuer.example", []string{"origin.example"}).Marshal()

	state2, err := client2.CreateTokenRequest(ch2, nonce, issuer2.TokenKeyID(), issuer2.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	state6, err := client6.CreateTokenRequest(ch6, nonce, issuer6.TokenKeyID(), issuer6.TokenKey())
	if err != nil {
		t.Fatal(err)
	}

	batchedClient := NewBasicClient()
	batchedReq, err := batchedClient.CreateTokenRequest([]tokens.TokenRequestWithDetails{state2.Request(), state6.Request()})
	if err != nil {
		t.Fatal(err)
	}

	var decoded BatchedTokenRequest
	if !decoded.Unmarshal(batchedReq.Marshal()) {
		t.Fatal("failed to unmarshal batched request containing type2 and type6")
	}

	batchedIssuer := NewBasicBatchedIssuer(newBasicIssuer(*issuer2), newBasicIssuer(*issuer6))
	batchedResp, err := batchedIssuer.EvaluateBatch(&decoded)
	if err != nil {
		t.Fatal(err)
	}

	resps, err := UnmarshalBatchedTokenResponses(batchedResp)
	if err != nil {
		t.Fatal(err)
	}
	if len(resps) != 2 {
		t.Fatalf("expected 2 responses, got %d", len(resps))
	}
	if _, err := state2.FinalizeToken(resps[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := state6.FinalizeToken(resps[1]); err != nil {
		t.Fatal(err)
	}
}
