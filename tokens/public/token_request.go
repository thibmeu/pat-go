package public

import (
	"bytes"

	"golang.org/x/crypto/cryptobyte"
)

const BasicPublicTokenType = uint16(0x0002)
const BlindRSA4096PublicTokenType = uint16(0x0006)

type PublicTokenRequest struct {
	raw        []byte
	tokenType  uint16
	TokenKeyID uint8
	BlindedReq []byte // Nk bytes (256 for 0x0002, 512 for 0x0006)
}

func (r *PublicTokenRequest) TruncatedTokenKeyID() uint8 {
	return r.TokenKeyID
}

func (r *PublicTokenRequest) Type() uint16 {
	return r.tokenType
}

func (r PublicTokenRequest) Equal(r2 PublicTokenRequest) bool {
	return r.tokenType == r2.tokenType &&
		r.TokenKeyID == r2.TokenKeyID &&
		bytes.Equal(r.BlindedReq, r2.BlindedReq)
}

func (r *PublicTokenRequest) Marshal() []byte {
	if r.raw != nil {
		return r.raw
	}

	b := cryptobyte.NewBuilder(nil)
	b.AddUint16(r.tokenType)
	b.AddUint8(r.TokenKeyID)
	b.AddBytes(r.BlindedReq)

	r.raw = b.BytesOrPanic()
	return r.raw
}

func (r *PublicTokenRequest) Unmarshal(data []byte) bool {
	s := cryptobyte.String(data)

	var tokenType uint16
	if !s.ReadUint16(&tokenType) {
		return false
	}
	nk, err := tokenNk(tokenType)
	if err != nil {
		return false
	}
	if !s.ReadUint8(&r.TokenKeyID) ||
		!s.ReadBytes(&r.BlindedReq, nk) {
		return false
	}

	r.tokenType = tokenType
	r.raw = nil
	return true
}
