package public

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"testing"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"

	"github.com/cloudflare/pat-go/tokens"
	"github.com/cloudflare/pat-go/util"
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
	outputBasicIssuanceTestVectorEnvironmentKey        = "TYPE2_ISSUANCE_TEST_VECTORS_OUT"
	inputBasicIssuanceTestVectorEnvironmentKey         = "TYPE2_ISSUANCE_TEST_VECTORS_IN"
	outputBlindRSA4096IssuanceTestVectorEnvironmentKey = "TYPE6_ISSUANCE_TEST_VECTORS_OUT"
	inputBlindRSA4096IssuanceTestVectorEnvironmentKey  = "TYPE6_ISSUANCE_TEST_VECTORS_IN"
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

func TestPublicIssuanceRoundTrip(t *testing.T) {
	cases := []struct {
		name      string
		tokenType uint16
		nk        int
		key       *rsa.PrivateKey
		issuer    *PublicIssuer
		client    PublicClient
	}{
		{
			name:      "type2-2048",
			tokenType: BasicPublicTokenType,
			nk:        BasicNk,
			key:       loadPrivateKey(t),
			issuer:    NewBasicPublicIssuer(loadPrivateKey(t)),
			client:    NewBasicPublicClient(),
		},
		{
			name:      "type6-4096",
			tokenType: BlindRSA4096PublicTokenType,
			nk:        BlindRSA4096Nk,
			key:       loadPrivateKey4096(t),
			issuer:    NewBlindRSA4096PublicIssuer(loadPrivateKey4096(t)),
			client:    NewBlindRSA4096PublicClient(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tokenChallenge := createTokenChallenge(tc.tokenType, nil, "issuer.example", []string{"origin.example"})
			challenge := tokenChallenge.Marshal()

			nonce := make([]byte, 32)
			util.MustRead(t, rand.Reader, nonce)

			tokenKeyID := tc.issuer.TokenKeyID()
			tokenPublicKey := tc.issuer.TokenKey()

			requestState, err := tc.client.CreateTokenRequest(challenge, nonce, tokenKeyID, tokenPublicKey)
			if err != nil {
				t.Fatal(err)
			}

			reqBytes := requestState.Request().Marshal()
			if len(reqBytes) != 3+tc.nk {
				t.Fatalf("unexpected token request length: got %d, want %d", len(reqBytes), 3+tc.nk)
			}
			var decodedReq PublicTokenRequest
			if !decodedReq.Unmarshal(reqBytes) {
				t.Fatal("failed to unmarshal token request")
			}
			if !requestState.Request().Equal(decodedReq) {
				t.Fatal("unmarshaled token request mismatch")
			}

			blindedSignature, err := tc.issuer.Evaluate(&decodedReq)
			if err != nil {
				t.Fatal(err)
			}
			if len(blindedSignature) != tc.nk {
				t.Fatalf("unexpected token response length: got %d, want %d", len(blindedSignature), tc.nk)
			}

			token, err := requestState.FinalizeToken(blindedSignature)
			if err != nil {
				t.Fatal(err)
			}
			if token.TokenType != tc.tokenType || len(token.Authenticator) != tc.nk {
				t.Fatalf("unexpected token type/authenticator len: 0x%04x / %d", token.TokenType, len(token.Authenticator))
			}

			b := cryptobyte.NewBuilder(nil)
			b.AddUint16(tc.tokenType)
			b.AddBytes(nonce)
			context := sha256.Sum256(challenge)
			b.AddBytes(context[:])
			b.AddBytes(tokenKeyID)
			tokenInput := b.BytesOrPanic()

			hash := sha512.New384()
			hash.Write(tokenInput)
			digest := hash.Sum(nil)
			err = rsa.VerifyPSS(tokenPublicKey, crypto.SHA384, digest, token.Authenticator, &rsa.PSSOptions{
				Hash:       crypto.SHA384,
				SaltLength: crypto.SHA384.Size(),
			})
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestPublicValidation(t *testing.T) {
	key2048 := loadPrivateKey(t)
	key4096 := loadPrivateKey4096(t)
	issuer2048 := NewBasicPublicIssuer(key2048)
	issuer4096 := NewBlindRSA4096PublicIssuer(key4096)
	client2048 := NewBasicPublicClient()
	client4096 := NewBlindRSA4096PublicClient()

	challenge := createTokenChallenge(BlindRSA4096PublicTokenType, nil, "issuer.example", []string{"origin.example"}).Marshal()
	nonce := make([]byte, 32)

	// Key size mismatch on client
	if _, err := client4096.CreateTokenRequest(challenge, nonce, issuer2048.TokenKeyID(), issuer2048.TokenKey()); err == nil {
		t.Fatal("expected error when passing 2048-bit key to type 0x0006 client")
	}
	if _, err := client2048.CreateTokenRequest(challenge, nonce, issuer4096.TokenKeyID(), issuer4096.TokenKey()); err == nil {
		t.Fatal("expected error when passing 4096-bit key to type 0x0002 client")
	}
	// Uninitialized client
	if _, err := (PublicClient{}).CreateTokenRequest(challenge, nonce, issuer4096.TokenKeyID(), issuer4096.TokenKey()); err == nil {
		t.Fatal("expected error for zero-value PublicClient")
	}

	// Cross-type and mismatched key size on issuer
	reqState2048, err := client2048.CreateTokenRequest(challenge, nonce, issuer2048.TokenKeyID(), issuer2048.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	reqState4096, err := client4096.CreateTokenRequest(challenge, nonce, issuer4096.TokenKeyID(), issuer4096.TokenKey())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := issuer4096.Evaluate(reqState2048.Request()); err == nil {
		t.Fatal("expected error when type 0x0006 issuer evaluates type 0x0002 request")
	}
	if _, err := issuer2048.Evaluate(reqState4096.Request()); err == nil {
		t.Fatal("expected error when type 0x0002 issuer evaluates type 0x0006 request")
	}
	if _, err := NewBlindRSA4096PublicIssuer(key2048).Evaluate(reqState4096.Request()); err == nil {
		t.Fatal("expected error when type 0x0006 issuer has 2048-bit key")
	}
	if _, err := NewBasicPublicIssuer(key4096).Evaluate(reqState2048.Request()); err == nil {
		t.Fatal("expected error when type 0x0002 issuer has 4096-bit key")
	}

	// TokenRequest unmarshal rejections
	var req PublicTokenRequest
	if req.Unmarshal(reqState4096.Request().Marshal()[:514]) {
		t.Fatal("expected Unmarshal to reject truncated 0x0006 token request")
	}
	badTypeReq := append([]byte(nil), reqState4096.Request().Marshal()...)
	binary.BigEndian.PutUint16(badTypeReq[:2], 0x0009)
	if req.Unmarshal(badTypeReq) {
		t.Fatal("expected Unmarshal to reject unknown token type")
	}

	// Token unmarshal rejections
	resp4096, err := issuer4096.Evaluate(reqState4096.Request())
	if err != nil {
		t.Fatal(err)
	}
	tok4096, err := reqState4096.FinalizeToken(resp4096)
	if err != nil {
		t.Fatal(err)
	}
	tokBytes := tok4096.Marshal()
	if _, err := UnmarshalPublicToken(tokBytes[:len(tokBytes)-1]); err == nil {
		t.Fatal("expected UnmarshalPublicToken to reject truncated token")
	}
	if _, err := UnmarshalPublicToken(append(append([]byte(nil), tokBytes...), 0x00)); err == nil {
		t.Fatal("expected UnmarshalPublicToken to reject token with trailing bytes")
	}
}

// /////
// Public issuance test vector
type rawPublicIssuanceTestVector struct {
	PrivateKey    string `json:"skS"`
	PublicKey     string `json:"pkS"`
	Challenge     string `json:"token_challenge"`
	Nonce         string `json:"nonce"`
	Blind         string `json:"blind"`
	Salt          string `json:"salt"`
	TokenRequest  string `json:"token_request"`
	TokenResponse string `json:"token_response"`
	Token         string `json:"token"`
}

type publicIssuanceTestVector struct {
	t             *testing.T
	skS           *rsa.PrivateKey
	challenge     []byte
	nonce         []byte
	blind         []byte
	salt          []byte
	tokenRequest  []byte
	tokenResponse []byte
	token         []byte
}

type publicIssuanceTestVectorArray struct {
	t       *testing.T
	vectors []publicIssuanceTestVector
}

func (tva publicIssuanceTestVectorArray) MarshalJSON() ([]byte, error) {
	return json.Marshal(tva.vectors)
}

func (tva *publicIssuanceTestVectorArray) UnmarshalJSON(data []byte) error {
	err := json.Unmarshal(data, &tva.vectors)
	if err != nil {
		return err
	}

	for i := range tva.vectors {
		tva.vectors[i].t = tva.t
	}
	return nil
}

func (etv publicIssuanceTestVector) MarshalJSON() ([]byte, error) {
	return json.Marshal(rawPublicIssuanceTestVector{
		PrivateKey:    util.MustHex(util.MustMarshalPrivateKey(etv.skS)),
		PublicKey:     util.MustHex(util.MustMarshalPublicKey(&etv.skS.PublicKey)),
		Challenge:     util.MustHex(etv.challenge),
		Nonce:         util.MustHex(etv.nonce),
		Blind:         util.MustHex(etv.blind),
		Salt:          util.MustHex(etv.salt),
		TokenRequest:  util.MustHex(etv.tokenRequest),
		TokenResponse: util.MustHex(etv.tokenResponse),
		Token:         util.MustHex(etv.token),
	})
}

func (etv *publicIssuanceTestVector) UnmarshalJSON(data []byte) error {
	raw := rawPublicIssuanceTestVector{}
	err := json.Unmarshal(data, &raw)
	if err != nil {
		return err
	}

	etv.skS = util.MustUnmarshalPrivateKey(util.MustUnhex(nil, raw.PrivateKey))
	pkS := util.MustUnmarshalPublicKey(util.MustUnhex(nil, raw.PublicKey))
	if !pkS.Equal(&etv.skS.PublicKey) {
		return fmt.Errorf("Mismatched public keys")
	}

	etv.challenge = util.MustUnhex(nil, raw.Challenge)
	etv.nonce = util.MustUnhex(nil, raw.Nonce)
	etv.blind = util.MustUnhex(nil, raw.Blind)
	etv.salt = util.MustUnhex(nil, raw.Salt)
	etv.tokenRequest = util.MustUnhex(nil, raw.TokenRequest)
	etv.tokenResponse = util.MustUnhex(nil, raw.TokenResponse)
	etv.token = util.MustUnhex(nil, raw.Token)

	return nil
}

func (etv *publicIssuanceTestVector) TokenType() uint16 {
	return binary.BigEndian.Uint16(etv.tokenRequest[:2])
}

func generatePublicIssuanceTestVector(t *testing.T, client *PublicClient, issuer *PublicIssuer, tokenChallenge tokens.TokenChallenge) publicIssuanceTestVector {
	challenge := tokenChallenge.Marshal()

	nonce := make([]byte, 32)
	util.MustRead(t, rand.Reader, nonce)

	tokenKeyID := issuer.TokenKeyID()
	tokenPublicKey := issuer.TokenKey()

	salt := make([]byte, 48)
	util.MustRead(t, rand.Reader, salt)
	blindInt, err := rand.Int(rand.Reader, tokenPublicKey.N)
	if err != nil {
		t.Error(err)
	}
	blind := blindInt.FillBytes(make([]byte, (tokenPublicKey.N.BitLen()+7)/8))

	requestState, err := client.CreateTokenRequestWithBlind(challenge, nonce, tokenKeyID, tokenPublicKey, blind, salt)
	if err != nil {
		t.Error(err)
	}

	blindedSignature, err := issuer.Evaluate(requestState.Request())
	if err != nil {
		t.Error(err)
	}

	token, err := requestState.FinalizeToken(blindedSignature)
	if err != nil {
		t.Error(err)
	}

	return publicIssuanceTestVector{
		t:             t,
		skS:           issuer.tokenKey,
		challenge:     challenge,
		nonce:         nonce,
		blind:         blind,
		salt:          salt,
		tokenRequest:  requestState.Request().Marshal(),
		tokenResponse: blindedSignature,
		token:         token.Marshal(),
	}
}

func verifyPublicIssuanceTestVector(t *testing.T, vector publicIssuanceTestVector) {
	var issuer *PublicIssuer
	var client PublicClient
	switch vector.TokenType() {
	case BasicPublicTokenType:
		issuer = NewBasicPublicIssuer(vector.skS)
		client = NewBasicPublicClient()
	case BlindRSA4096PublicTokenType:
		issuer = NewBlindRSA4096PublicIssuer(vector.skS)
		client = NewBlindRSA4096PublicClient()
	default:
		t.Fatalf("invalid token type: 0x%04x", vector.TokenType())
	}

	tokenKeyID := issuer.TokenKeyID()
	tokenPublicKey := issuer.TokenKey()

	requestState, err := client.CreateTokenRequestWithBlind(vector.challenge, vector.nonce, tokenKeyID, tokenPublicKey, vector.blind, vector.salt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(requestState.Request().Marshal(), vector.tokenRequest) {
		t.Fatal("TokenRequest mismatch")
	}

	blindedSignature, err := issuer.Evaluate(requestState.Request())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(blindedSignature, vector.tokenResponse) {
		t.Fatal("TokenResponse mismatch")
	}

	token, err := requestState.FinalizeToken(blindedSignature)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(token.Marshal(), vector.token) {
		t.Fatal("Token mismatch")
	}
}

func verifyPublicIssuanceTestVectors(t *testing.T, encoded []byte) {
	vectors := publicIssuanceTestVectorArray{t: t}
	err := json.Unmarshal(encoded, &vectors)
	if err != nil {
		t.Fatalf("Error decoding test vector string: %v", err)
	}

	for _, vector := range vectors.vectors {
		verifyPublicIssuanceTestVector(t, vector)
	}
}

func generatePublicTestVectorsForType(t *testing.T, tokenType uint16, outputEnvKey string) {
	hash := sha256.New
	secret := []byte("test vector secret")
	hkdf := hkdf.New(hash, secret, nil, []byte{0x00, byte(tokenType & 0xFF)})

	redemptionContext := make([]byte, 32)
	util.MustRead(t, hkdf, redemptionContext)

	challenges := []tokens.TokenChallenge{
		createTokenChallenge(tokenType, redemptionContext, "issuer.example", []string{"origin.example"}),
		createTokenChallenge(tokenType, nil, "issuer.example", []string{"origin.example"}),
		createTokenChallenge(tokenType, nil, "issuer.example", []string{"foo.example,bar.example"}),
		createTokenChallenge(tokenType, nil, "issuer.example", []string{}),
		createTokenChallenge(tokenType, redemptionContext, "issuer.example", []string{}),
	}

	vectors := make([]publicIssuanceTestVector, len(challenges))
	for i := 0; i < len(challenges); i++ {
		var issuer *PublicIssuer
		var client PublicClient
		switch tokenType {
		case BasicPublicTokenType:
			issuer = NewBasicPublicIssuer(loadPrivateKey(t))
			client = NewBasicPublicClient()
		case BlindRSA4096PublicTokenType:
			issuer = NewBlindRSA4096PublicIssuer(loadPrivateKey4096(t))
			client = NewBlindRSA4096PublicClient()
		default:
			t.Fatalf("unsupported token type: 0x%04x", tokenType)
		}

		vectors[i] = generatePublicIssuanceTestVector(t, &client, issuer, challenges[i])
	}

	// Encode the test vectors
	encoded, err := json.Marshal(vectors)
	if err != nil {
		t.Fatalf("Error producing test vectors: %v", err)
	}

	// Verify that we process them correctly
	verifyPublicIssuanceTestVectors(t, encoded)

	if outputFile := os.Getenv(outputEnvKey); len(outputFile) > 0 {
		err := os.WriteFile(outputFile, encoded, 0644)
		if err != nil {
			t.Fatalf("Error writing test vectors: %v", err)
		}
	}
}

func TestVectorGenerateBasicIssuance(t *testing.T) {
	generatePublicTestVectorsForType(t, BasicPublicTokenType, outputBasicIssuanceTestVectorEnvironmentKey)
}

func TestVectorGenerateBlindRSA4096Issuance(t *testing.T) {
	generatePublicTestVectorsForType(t, BlindRSA4096PublicTokenType, outputBlindRSA4096IssuanceTestVectorEnvironmentKey)
}

func TestVectorVerifyBasicIssuance(t *testing.T) {
	inputFile := os.Getenv(inputBasicIssuanceTestVectorEnvironmentKey)
	if len(inputFile) == 0 {
		t.Skip("Test vectors were not provided")
	}

	encoded, err := os.ReadFile(inputFile)
	if err != nil {
		t.Fatalf("Failed reading test vectors: %v", err)
	}

	verifyPublicIssuanceTestVectors(t, encoded)
}

func TestVectorVerifyBlindRSA4096Issuance(t *testing.T) {
	inputFile := os.Getenv(inputBlindRSA4096IssuanceTestVectorEnvironmentKey)
	if len(inputFile) == 0 {
		t.Skip("Test vectors were not provided")
	}

	encoded, err := os.ReadFile(inputFile)
	if err != nil {
		t.Fatalf("Failed reading test vectors: %v", err)
	}

	verifyPublicIssuanceTestVectors(t, encoded)
}

func benchmarkPublicTokenRoundTrip(b *testing.B, issuer *PublicIssuer, client PublicClient) {
	tokenKeyID := issuer.TokenKeyID()
	tokenPublicKey := issuer.TokenKey()

	challenge := make([]byte, 32)
	util.MustRead(b, rand.Reader, challenge)

	var err error
	var requestState PublicTokenRequestState
	b.Run("ClientRequest", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			nonce := make([]byte, 32)
			util.MustRead(b, rand.Reader, nonce)

			requestState, err = client.CreateTokenRequest(challenge, nonce, tokenKeyID, tokenPublicKey)
			if err != nil {
				b.Error(err)
			}
		}
	})

	var blindedSignature []byte
	b.Run("IssuerEvaluate", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			blindedSignature, err = issuer.Evaluate(requestState.Request())
			if err != nil {
				b.Error(err)
			}
		}
	})

	b.Run("ClientFinalize", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			_, err := requestState.FinalizeToken(blindedSignature)
			if err != nil {
				b.Error(err)
			}
		}
	})
}

func BenchmarkPublicTokenRoundTrip(b *testing.B) {
	benchmarkPublicTokenRoundTrip(b, NewBasicPublicIssuer(loadPrivateKey(b)), NewBasicPublicClient())
}

func BenchmarkBlindRSA4096TokenRoundTrip(b *testing.B) {
	benchmarkPublicTokenRoundTrip(b, NewBlindRSA4096PublicIssuer(loadPrivateKey4096(b)), NewBlindRSA4096PublicClient())
}
