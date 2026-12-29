package cashu

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Blind signatures on secp256k1 (legacy NUT-00). The mint signs B_ without
// learning the secret behind it, so it can't tell which swap a coin came from.

// HashToCurve maps a secret to the point Y the mint signs.
func HashToCurve(msg []byte) (*btcec.PublicKey, error) {
	h := sha256.Sum256(append([]byte("Secp256k1_HashToCurve_Cashu_"), msg...))
	for i := range uint32(1 << 16) {
		sum := sha256.Sum256(binary.LittleEndian.AppendUint32(h[:], i))
		if p, err := btcec.ParsePubKey(append([]byte{2}, sum[:]...)); err == nil {
			return p, nil
		}
	}
	return nil, errors.New("no point for this secret") // odds of 1 in 2^65536
}

// blind is B_ = Y + rG.
func blind(secret []byte, r *btcec.PrivateKey) (*btcec.PublicKey, error) {
	y, err := HashToCurve(secret)
	if err != nil {
		return nil, err
	}
	return add(y, r.PubKey()), nil
}

// unblind is C = C_ - rK, with K the mint's key for the amount.
func unblind(c *btcec.PublicKey, r *btcec.PrivateKey, k *btcec.PublicKey) *btcec.PublicKey {
	neg := r.Key
	neg.Negate()
	return add(c, mul(&neg, k))
}

func add(a, b *btcec.PublicKey) *btcec.PublicKey {
	var ja, jb, sum btcec.JacobianPoint
	a.AsJacobian(&ja)
	b.AsJacobian(&jb)
	btcec.AddNonConst(&ja, &jb, &sum)
	sum.ToAffine()
	return btcec.NewPublicKey(&sum.X, &sum.Y)
}

func mul(k *btcec.ModNScalar, p *btcec.PublicKey) *btcec.PublicKey {
	var jp, out btcec.JacobianPoint
	p.AsJacobian(&jp)
	btcec.ScalarMultNonConst(k, &jp, &out)
	out.ToAffine()
	return btcec.NewPublicKey(&out.X, &out.Y)
}
