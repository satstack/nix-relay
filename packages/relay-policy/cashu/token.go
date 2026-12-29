// Package cashu receives Cashu ecash: it reads a token, and swaps it at the
// mint for proofs nobody else holds, which is what makes a payment final
// (NUT-03). It can't mint, pay or melt: what it collects is spent with an
// ordinary wallet.
//
// Only cashuB tokens (NUT-00 "V4") and secp256k1 keysets (ids starting 00 or
// 01) are supported. Specs: github.com/cashubtc/nuts, mostly its legacy/.
package cashu

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

const (
	tokenPrefix = "cashuB"
	// maxProofs in one token: a mint limits a swap's inputs, and even odd
	// amounts take few proofs.
	maxProofs = 100
	// maxAmount of one token, far past any real payment, so that sums can't
	// overflow.
	maxAmount = 1 << 30
)

// Error is a payment that failed. Code is TollGate's (its notice events'
// "code" tag), so clients that know those can tell them apart. Message is for
// the payer; Err, if any, for the log.
type Error struct {
	Code, Message string
	Err           error
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }
func (e *Error) Unwrap() error { return e.Err }

const (
	CodeInvalid     = "payment-error-invalid-token"
	CodeWrongMint   = "payment-error-mint-not-accepted"
	CodeSpent       = "payment-error-token-spent"
	CodeBelowFee    = "payment-error-below-swap-fee"
	CodeUnreachable = "payment-error-mint-unreachable"
	CodeRateLimited = "mint-rate-limited"
	CodeFailed      = "payment-processing-failed"
	// CodeUnknown: the mint may or may not have taken the token. The same
	// token can be sent again: Mint.Receive finishes the same swap.
	CodeUnknown = "payment-outcome-unknown"
)

// Proof is one coin.
type Proof struct {
	Amount  uint64 `json:"amount"`
	ID      string `json:"id"` // its keyset, hex; in a token maybe only the first 8 bytes
	Secret  string `json:"secret"`
	C       string `json:"C"` // the mint's signature, hex
	Witness string `json:"witness,omitempty"`
}

// Token is money: whoever has it can spend it.
type Token struct {
	Mint, Unit string
	Proofs     []Proof
}

type tokenV4 struct {
	Mint   string       `cbor:"m"`
	Unit   string       `cbor:"u"`
	Groups []tokenGroup `cbor:"t"`
}

type tokenGroup struct {
	ID     []byte       `cbor:"i"`
	Proofs []tokenProof `cbor:"p"`
}

type tokenProof struct {
	Amount  uint64 `cbor:"a"`
	Secret  string `cbor:"s"`
	C       []byte `cbor:"c"`
	Witness string `cbor:"w,omitempty"`
}

var tokenDecoding = func() cbor.DecMode {
	m, err := cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, FieldNameMatching: cbor.FieldNameMatchingCaseSensitive}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

func invalid(msg string) error { return &Error{Code: CodeInvalid, Message: msg} }

// Decode reads a cashuB token, with or without the cashu: URI scheme.
func Decode(s string) (*Token, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "cashu:")
	enc, ok := strings.CutPrefix(s, tokenPrefix)
	if !ok {
		return nil, invalid("not a cashuB token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(enc, "="))
	if err != nil {
		return nil, invalid("not a cashuB token: bad base64")
	}
	var v tokenV4
	if err := tokenDecoding.Unmarshal(raw, &v); err != nil {
		return nil, invalid("not a cashuB token: bad CBOR")
	}
	t := &Token{Mint: strings.TrimRight(v.Mint, "/"), Unit: v.Unit}
	var sum uint64
	for _, g := range v.Groups {
		if len(g.ID) != 8 && len(g.ID) != 33 {
			return nil, invalid("bad keyset id")
		}
		for _, p := range g.Proofs {
			if len(p.C) != 33 || p.Secret == "" {
				return nil, invalid("bad proof")
			}
			if p.Amount == 0 || p.Amount > maxAmount {
				return nil, invalid("bad amount")
			}
			sum += p.Amount
			t.Proofs = append(t.Proofs, Proof{Amount: p.Amount, ID: hex.EncodeToString(g.ID), Secret: p.Secret, C: hex.EncodeToString(p.C), Witness: p.Witness})
			if len(t.Proofs) > maxProofs {
				return nil, invalid("too many proofs")
			}
		}
	}
	if len(t.Proofs) == 0 {
		return nil, invalid("the token is empty")
	}
	if sum > maxAmount {
		return nil, invalid("bad amount")
	}
	return t, nil
}

// Encode writes the token as cashuB.
func (t *Token) Encode() (string, error) {
	v := tokenV4{Mint: t.Mint, Unit: t.Unit}
	at := map[string]int{}
	for _, p := range t.Proofs {
		i, ok := at[p.ID]
		if !ok {
			id, err := hex.DecodeString(p.ID)
			if err != nil {
				return "", err
			}
			i = len(v.Groups)
			at[p.ID] = i
			v.Groups = append(v.Groups, tokenGroup{ID: id})
		}
		c, err := hex.DecodeString(p.C)
		if err != nil {
			return "", err
		}
		v.Groups[i].Proofs = append(v.Groups[i].Proofs, tokenProof{Amount: p.Amount, Secret: p.Secret, C: c, Witness: p.Witness})
	}
	raw, err := cbor.Marshal(v)
	if err != nil {
		return "", err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Amount is the token's face value in its unit.
func (t *Token) Amount() uint64 {
	var sum uint64
	for _, p := range t.Proofs {
		sum += p.Amount
	}
	return sum
}

// Key names the token by a hash of its secrets, so that the same coins have
// the same key however they're encoded, and the key can't be spent.
func (t *Token) Key() string {
	sums := make([][32]byte, len(t.Proofs))
	for i, p := range t.Proofs {
		sums[i] = sha256.Sum256([]byte(p.Secret))
	}
	slices.SortFunc(sums, func(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) })
	h := sha256.New()
	for _, s := range sums {
		h.Write(s[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}
