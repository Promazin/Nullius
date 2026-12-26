package issuer

import (
	"fmt"
	"math/big"

	"github.com/promazin/nullius/oracle/internal/smt"
)

const IssuerTreeDepth = 16

// IssuerTree is a depth-16 Poseidon2 Merkle tree matching circuit/src/main.nr's
// `merkle_root_16` function (empty leaf = 0).
type IssuerTree struct {
	leaves map[uint32]*big.Int
}

func NewIssuerTree() *IssuerTree {
	return &IssuerTree{leaves: make(map[uint32]*big.Int)}
}

func (t *IssuerTree) Set(index uint32, issuerID uint64, pkX, pkY *big.Int) error {
	if index >= (1 << IssuerTreeDepth) {
		return fmt.Errorf("issuer index %d out of range [0, 65536)", index)
	}
	leaf := smt.Poseidon2Hash([]*big.Int{
		big.NewInt(3), // DOMAIN_ISSUER_LEAF
		new(big.Int).SetUint64(issuerID),
		pkX,
		pkY,
	})
	t.leaves[index] = leaf
	return nil
}

func (t *IssuerTree) nodeHash(level int, index uint32) *big.Int {
	if level == 0 {
		if v, ok := t.leaves[index]; ok {
			return v
		}
		return big.NewInt(0)
	}
	// Shortcut for completely empty subtrees? Notice circuit hashes with sibling 0 at each level,
	// so we only short-circuit when no leaf exists in [index*2^level, (index+1)*2^level).
	hasLeaf := false
	prefix := index
	for idx := range t.leaves {
		if (idx >> level) == prefix {
			hasLeaf = true
			break
		}
	}
	if !hasLeaf {
		return big.NewInt(0)
	}
	left := t.nodeHash(level-1, index*2)
	right := t.nodeHash(level-1, index*2+1)
	return smt.Poseidon2Hash2(left, right)
}

func (t *IssuerTree) Root() string {
	return bigToHex32(t.nodeHash(IssuerTreeDepth, 0))
}

func (t *IssuerTree) Proof(index uint32) (path []string, indices []bool, err error) {
	if index >= (1 << IssuerTreeDepth) {
		return nil, nil, fmt.Errorf("issuer index %d out of range", index)
	}
	path = make([]string, IssuerTreeDepth)
	indices = make([]bool, IssuerTreeDepth)
	cur := index
	for level := 0; level < IssuerTreeDepth; level++ {
		isRight := (cur & 1) == 1
		indices[level] = isRight
		sibIdx := cur ^ 1
		path[level] = bigToHex32(t.nodeHash(level, sibIdx))
		cur >>= 1
	}
	return path, indices, nil
}
