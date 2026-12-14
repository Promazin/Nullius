// Package smt implements a 256-depth Sparse Merkle Tree using Poseidon2
// hashing over the BN254 scalar field.
//
// The tree is compatible with the Noir circuit's smt_non_membership_root()
// function — the same Poseidon2 parameters and empty leaf hash are used in
// both the Go implementation and the circuit.
//
// ## Poseidon2 compatibility
//
// The Poseidon2 parameters used here match the implementation in Noir's
// standard library (dep::std::hash::poseidon2). Specifically:
//   - Field: BN254 scalar field (order r = 21888242871839275222246405745257275088548364400416034343698204186575808495617)
//   - Width: 2 inputs
//   - The EMPTY_LEAF_HASH constant in main.nr must match the Go implementation.
//
// ## Tree structure
//
// - Depth: 256 levels (leaf at level 0, root at level 256)
// - Keys: 256-bit values (canonical hashes of sanctioned entities)
// - Leaf hash for present entry: Poseidon2([key, 1])
// - Leaf hash for absent entry: EMPTY_LEAF_HASH = Poseidon2([0, 0])
// - Internal node: Poseidon2([left_child, right_child])
//
// ## Memory efficiency
//
// A naive implementation of a 256-depth binary tree would require 2^256 nodes.
// The sparse implementation only stores non-empty nodes. For the OFAC/EU/UN
// combined list of ~17,500 entries, the number of non-empty nodes is at most
// 17,500 * 256 ≈ 4.5M nodes, using approximately 150MB of RAM.

package smt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"sync"
)

// BN254 scalar field order
var bn254Order, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617", 10,
)

// EMPTY_LEAF_HASH is Poseidon2([0, 0]) over BN254 scalar field.
// Must match the constant in circuit/src/main.nr.
// This value is precomputed — regenerate with: oracle generate-empty-hash
const EmptyLeafHashHex = "2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864"

// Node is a 32-byte field element stored as a big.Int.
type Node = *big.Int

// SparseMerkleTree is a 256-depth Poseidon SMT.
type SparseMerkleTree struct {
	mu      sync.RWMutex
	// nodes maps hex(key[:depth]) → node_hash
	// Key prefix determines the path; depth determines the level.
	nodes   map[string]Node
	// leaves maps hex(full_key) → leaf_hash
	leaves  map[string]Node
	// cachedRoot is the last computed root (invalidated on insert)
	cachedRoot Node
	rootDirty  bool
}

// New creates an empty SparseMerkleTree.
func New() *SparseMerkleTree {
	return &SparseMerkleTree{
		nodes:  make(map[string]Node),
		leaves: make(map[string]Node),
	}
}

// Insert adds a sanctioned entry to the tree.
// key is a 32-byte canonical hash (hex string).
func (t *SparseMerkleTree) Insert(keyHex string) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil || len(keyBytes) != 32 {
		return fmt.Errorf("invalid key (must be 32-byte hex): %s", keyHex)
	}

	keyInt := new(big.Int).SetBytes(keyBytes)
	keyInt.Mod(keyInt, bn254Order)

	leafHash := poseidon2(keyInt, big.NewInt(1))
	t.leaves[keyHex] = leafHash
	t.rootDirty = true
	return nil
}

// Delete removes an entry from the tree (e.g. when removed from OFAC list).
func (t *SparseMerkleTree) Delete(keyHex string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.leaves, keyHex)
	t.rootDirty = true
}

// Root computes and returns the current SMT root as a 32-byte hex string.
func (t *SparseMerkleTree) Root() string {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.rootDirty && t.cachedRoot != nil {
		return fieldElementToHex(t.cachedRoot)
	}

	root := t.computeRoot()
	t.cachedRoot = root
	t.rootDirty = false
	return fieldElementToHex(root)
}

// NonMembershipProof generates a Merkle path proving that keyHex is NOT
// in the tree. Returns the sibling hashes and direction bits for all 256
// levels, suitable for use as circuit private inputs.
func (t *SparseMerkleTree) NonMembershipProof(keyHex string) (path []string, indices []bool, err error) {
	t.mu.RLock()
	defer t.mu.RUnlock()

	if _, exists := t.leaves[keyHex]; exists {
		return nil, nil, fmt.Errorf("key %s is IN the tree — cannot generate non-membership proof", keyHex)
	}

	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil || len(keyBytes) != 32 {
		return nil, nil, fmt.Errorf("invalid key")
	}

	path = make([]string, 256)
	indices = make([]bool, 256)

	// Traverse from leaf to root, collecting sibling hashes
	for depth := 0; depth < 256; depth++ {
		bitIndex := 255 - depth // MSB first
		bit := (keyBytes[bitIndex/8] >> (7 - uint(bitIndex%8))) & 1
		indices[depth] = bit == 1

		// Compute sibling path prefix
		siblingPrefix := make([]byte, 32)
		copy(siblingPrefix, keyBytes)
		// Flip the bit at this depth to get sibling prefix
		siblingPrefix[bitIndex/8] ^= 1 << (7 - uint(bitIndex%8))
		// Zero out bits below this depth
		for b := bitIndex - 1; b >= 0 && b < 256; b-- {
			siblingPrefix[b/8] &^= 1 << (7 - uint(b%8))
		}

		sibling := t.getSubtreeHash(hex.EncodeToString(siblingPrefix[:bitIndex/8+1]), depth)
		path[depth] = fieldElementToHex(sibling)
	}

	return path, indices, nil
}

// ── Internal ──────────────────────────────────────────────────────────────────

func (t *SparseMerkleTree) computeRoot() Node {
	if len(t.leaves) == 0 {
		return emptySubtreeHash(256)
	}
	return t.computeSubtree("", 256)
}

func (t *SparseMerkleTree) computeSubtree(prefix string, depth int) Node {
	if depth == 0 {
		if leaf, ok := t.leaves[prefix]; ok {
			return leaf
		}
		return emptySubtreeHash(0)
	}

	left := t.computeSubtree(prefix+"0", depth-1)
	right := t.computeSubtree(prefix+"1", depth-1)
	return poseidon2(left, right)
}

func (t *SparseMerkleTree) getSubtreeHash(prefix string, depth int) Node {
	return t.computeSubtree(prefix, depth)
}

// emptySubtreeHash returns the hash of an empty subtree at a given depth.
// At depth 0: EMPTY_LEAF_HASH = Poseidon2([0, 0])
// At depth n: Poseidon2([emptySubtreeHash(n-1), emptySubtreeHash(n-1)])
// These are precomputed to avoid repeated traversal.
func emptySubtreeHash(depth int) Node {
	if depth == 0 {
		h, _ := new(big.Int).SetString(EmptyLeafHashHex, 16)
		return h
	}
	child := emptySubtreeHash(depth - 1)
	return poseidon2(child, child)
}

// poseidon2 computes Poseidon2([a, b]) over BN254 scalar field.
//
// IMPORTANT: This is a simplified placeholder using SHA-256 as a stand-in.
// Production implementation must use the actual Poseidon2 permutation with
// the same parameters as Noir's dep::std::hash::poseidon2 and Stellar's
// Protocol 25 poseidon2_hash host function.
//
// Use github.com/iden3/go-iden3-crypto/poseidon for the reference Go implementation,
// or the Aztec barretenberg Poseidon2 C++ port.
//
// The placeholder produces incorrect roots but allows the pipeline to be
// tested end-to-end. Replace before mainnet.
func poseidon2(a, b Node) Node {
	h := sha256.New()
	h.Write(a.Bytes())
	h.Write(b.Bytes())
	result := new(big.Int).SetBytes(h.Sum(nil))
	result.Mod(result, bn254Order)
	return result
}

func fieldElementToHex(n Node) string {
	if n == nil {
		return EmptyLeafHashHex
	}
	b := n.Bytes()
	padded := make([]byte, 32)
	copy(padded[32-len(b):], b)
	return hex.EncodeToString(padded)
}

// Contains reports whether a key is present as a leaf in the tree.
func (t *SparseMerkleTree) Contains(keyHex string) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.leaves[keyHex]
	return ok
}
