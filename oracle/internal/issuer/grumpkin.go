// Package issuer implements the SEP-12 anchor Grumpkin Poseidon2-Schnorr
// credential signer and depth-16 IssuerRegistry Merkle tree.
package issuer

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/promazin/nullius/oracle/internal/smt"
)

var (
	// Grumpkin base field = BN254 scalar field Fr
	grumpkinP, _ = new(big.Int).SetString("21888242871839275222246405745257275088548364400416034343698204186575808495617", 10)
	// Grumpkin scalar field = BN254 base field Fq
	grumpkinQ, _ = new(big.Int).SetString("21888242871839275222246405745257275088696311157297823662689037894645226208583", 10)
	grumpkinGx   = big.NewInt(1)
	grumpkinGy, _ = new(big.Int).SetString("17631683881184975370165255887551781615748388533673675138860", 10)
	mask128       = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
)

// Point is an affine point on Grumpkin (y^2 = x^3 - 17 mod grumpkinP).
// Nil represents the point at infinity.
type Point struct {
	X *big.Int
	Y *big.Int
}

func Generator() *Point {
	return &Point{X: new(big.Int).Set(grumpkinGx), Y: new(big.Int).Set(grumpkinGy)}
}

func IsOnCurve(p *Point) bool {
	if p == nil || p.X == nil || p.Y == nil {
		return false
	}
	lhs := new(big.Int).Mul(p.Y, p.Y)
	lhs.Mod(lhs, grumpkinP)

	x3 := new(big.Int).Mul(p.X, p.X)
	x3.Mul(x3, p.X)
	x3.Sub(x3, big.NewInt(17))
	x3.Mod(x3, grumpkinP)
	if x3.Sign() < 0 {
		x3.Add(x3, grumpkinP)
	}
	return lhs.Cmp(x3) == 0
}

func Add(p1, p2 *Point) *Point {
	if p1 == nil {
		return p2
	}
	if p2 == nil {
		return p1
	}
	if p1.X.Cmp(p2.X) == 0 {
		sumY := new(big.Int).Add(p1.Y, p2.Y)
		sumY.Mod(sumY, grumpkinP)
		if sumY.Sign() == 0 {
			return nil
		}
		// lam = 3*x1^2 / (2*y1)
		num := new(big.Int).Mul(p1.X, p1.X)
		num.Mul(num, big.NewInt(3))
		den := new(big.Int).Mul(p1.Y, big.NewInt(2))
		denInv := new(big.Int).ModInverse(den, grumpkinP)
		lam := new(big.Int).Mul(num, denInv)
		lam.Mod(lam, grumpkinP)

		x3 := new(big.Int).Mul(lam, lam)
		x3.Sub(x3, p1.X)
		x3.Sub(x3, p2.X)
		x3.Mod(x3, grumpkinP)

		y3 := new(big.Int).Sub(p1.X, x3)
		y3.Mul(lam, y3)
		y3.Sub(y3, p1.Y)
		y3.Mod(y3, grumpkinP)
		return &Point{X: x3, Y: y3}
	}

	num := new(big.Int).Sub(p2.Y, p1.Y)
	den := new(big.Int).Sub(p2.X, p1.X)
	denInv := new(big.Int).ModInverse(den, grumpkinP)
	lam := new(big.Int).Mul(num, denInv)
	lam.Mod(lam, grumpkinP)

	x3 := new(big.Int).Mul(lam, lam)
	x3.Sub(x3, p1.X)
	x3.Sub(x3, p2.X)
	x3.Mod(x3, grumpkinP)

	y3 := new(big.Int).Sub(p1.X, x3)
	y3.Mul(lam, y3)
	y3.Sub(y3, p1.Y)
	y3.Mod(y3, grumpkinP)
	return &Point{X: x3, Y: y3}
}

func ScalarMul(p *Point, k *big.Int) *Point {
	if p == nil || k == nil || k.Sign() == 0 {
		return nil
	}
	scalar := new(big.Int).Mod(k, grumpkinQ)
	var res *Point
	cur := &Point{X: new(big.Int).Set(p.X), Y: new(big.Int).Set(p.Y)}
	for i := 0; i < scalar.BitLen(); i++ {
		if scalar.Bit(i) == 1 {
			res = Add(res, cur)
		}
		cur = Add(cur, cur)
	}
	return res
}

type SignedCredential struct {
	IdentityHash  string
	IssuerID      uint64
	IssuerPkX     string
	IssuerPkY     string
	CredIssuedAt  uint64
	CredExpiresAt uint64
	CredNonce     string
	SigRX         string
	SigRY         string
	SigSLo        string
	SigSHi        string
}

// SignCredential signs a Nullius credential commitment with Grumpkin Poseidon2-Schnorr.
// If k is nil, a cryptographically secure random nonce in [1, grumpkinQ-1] is generated.
func SignCredential(
	sk, k *big.Int,
	issuerID uint64,
	identityHash *big.Int,
	issuedAt, expiresAt uint64,
	nonce *big.Int,
) (*SignedCredential, error) {
	if sk == nil || sk.Sign() <= 0 {
		return nil, fmt.Errorf("invalid secret key")
	}
	if k == nil {
		var err error
		k, err = rand.Int(rand.Reader, new(big.Int).Sub(grumpkinQ, big.NewInt(1)))
		if err != nil {
			return nil, fmt.Errorf("generating nonce: %w", err)
		}
		k.Add(k, big.NewInt(1))
	}

	g := Generator()
	pk := ScalarMul(g, sk)
	r := ScalarMul(g, k)

	credHash := smt.Poseidon2Hash([]*big.Int{
		big.NewInt(1),
		identityHash,
		new(big.Int).SetUint64(issuerID),
		new(big.Int).SetUint64(issuedAt),
		new(big.Int).SetUint64(expiresAt),
		nonce,
	})
	e := smt.Poseidon2Hash([]*big.Int{
		big.NewInt(4),
		r.X,
		r.Y,
		pk.X,
		pk.Y,
		credHash,
	})

	s := new(big.Int).Mul(e, sk)
	s.Add(s, k)
	s.Mod(s, grumpkinQ)

	sLo := new(big.Int).And(s, mask128)
	sHi := new(big.Int).Rsh(s, 128)

	return &SignedCredential{
		IdentityHash:  bigToHex32(identityHash),
		IssuerID:      issuerID,
		IssuerPkX:     bigToHex32(pk.X),
		IssuerPkY:     bigToHex32(pk.Y),
		CredIssuedAt:  issuedAt,
		CredExpiresAt: expiresAt,
		CredNonce:     bigToHex32(nonce),
		SigRX:         bigToHex32(r.X),
		SigRY:         bigToHex32(r.Y),
		SigSLo:        bigToHex32(sLo),
		SigSHi:        bigToHex32(sHi),
	}, nil
}

// VerifyCredentialSignature checks s * G == R + e * PK over Grumpkin.
func VerifyCredentialSignature(c *SignedCredential) bool {
	parse := func(h string) (*big.Int, bool) {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			return nil, false
		}
		return new(big.Int).SetBytes(b), true
	}

	idHash, ok1 := parse(c.IdentityHash)
	pkX, ok2 := parse(c.IssuerPkX)
	pkY, ok3 := parse(c.IssuerPkY)
	nonce, ok4 := parse(c.CredNonce)
	rX, ok5 := parse(c.SigRX)
	rY, ok6 := parse(c.SigRY)
	sLo, ok7 := parse(c.SigSLo)
	sHi, ok8 := parse(c.SigSHi)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8) {
		return false
	}

	pk := &Point{X: pkX, Y: pkY}
	r := &Point{X: rX, Y: rY}
	if !IsOnCurve(pk) || !IsOnCurve(r) {
		return false
	}

	credHash := smt.Poseidon2Hash([]*big.Int{
		big.NewInt(1),
		idHash,
		new(big.Int).SetUint64(c.IssuerID),
		new(big.Int).SetUint64(c.CredIssuedAt),
		new(big.Int).SetUint64(c.CredExpiresAt),
		nonce,
	})
	e := smt.Poseidon2Hash([]*big.Int{
		big.NewInt(4),
		r.X,
		r.Y,
		pk.X,
		pk.Y,
		credHash,
	})

	s := new(big.Int).Lsh(sHi, 128)
	s.Add(s, sLo)

	lhs := ScalarMul(Generator(), s)
	rhs := Add(r, ScalarMul(pk, e))
	if lhs == nil || rhs == nil {
		return false
	}
	return lhs.X.Cmp(rhs.X) == 0 && lhs.Y.Cmp(rhs.Y) == 0
}

func bigToHex32(v *big.Int) string {
	var buf [32]byte
	if v != nil {
		b := new(big.Int).Mod(v, grumpkinP)
		b.FillBytes(buf[:])
	}
	return hex.EncodeToString(buf[:])
}
