package batched

import (
	"fmt"

	"github.com/cloudflare/pat-go/tokens"
	"github.com/cloudflare/pat-go/tokens/private"
	"github.com/cloudflare/pat-go/tokens/public"
)

type BatchedClient struct {
}

func NewBasicClient() BatchedClient {
	return BatchedClient{}
}

// https://datatracker.ietf.org/doc/html/draft-ietf-privacypass-batched-tokens-03
func (c BatchedClient) CreateTokenRequest(tokenRequests []tokens.TokenRequestWithDetails) (*BatchedTokenRequest, error) {
	if len(tokenRequests) == 0 {
		return nil, fmt.Errorf("no token requests")
	}

	for _, tokenRequest := range tokenRequests {
		switch tokenRequest.Type() {
		case private.BasicPrivateTokenType:
			casted, ok := tokenRequest.(*private.PrivateTokenRequest)
			if !ok || casted.Type() != private.BasicPrivateTokenType {
				return nil, fmt.Errorf("invalid token request type")
			}
		case private.RistrettoPrivateTokenType:
			casted, ok := tokenRequest.(*private.PrivateTokenRequest)
			if !ok || casted.Type() != private.RistrettoPrivateTokenType {
				return nil, fmt.Errorf("invalid token request type")
			}
		case public.BasicPublicTokenType, public.BlindRSA4096PublicTokenType:
			casted, ok := tokenRequest.(*public.PublicTokenRequest)
			if !ok || casted.Type() != tokenRequest.Type() {
				return nil, fmt.Errorf("invalid token request type")
			}
		default:
			return nil, fmt.Errorf("unknown token type %d", tokenRequest.Type())
		}
	}

	request := BatchedTokenRequest{
		token_requests: tokenRequests,
	}

	return &request, nil
}
