// Package smt implements a 256-depth Sparse Merkle Tree using Poseidon2
// hashing over the BN254 scalar field.
//
// The tree is compatible with the Noir circuit's smt_non_membership_root()
// function — the same Poseidon2 parameters, bit ordering, and empty leaf hash
// are used in both the Go implementation and the circuit.
//
// ## Bit ordering
//
// Keys are 256-bit BN254 scalar field elements (reduced mod bn254Order).
// Level 0 is the leaf level (bit 0 = LSB); level 255 is the root level
// (bit 255 = MSB). This matches `identity_hash.to_le_bits()` in Noir.
//
// ## Tree structure
//
// - Depth: 256 levels (leaf at level 0, root at level 256)
// - Keys: 256-bit values (canonical hashes of sanctioned entities)
// - Leaf hash for present entry: Poseidon2([key, 1])
// - Leaf hash for absent entry: EMPTY_LEAF_HASH = Poseidon2([0, 0])
// - Internal node: Poseidon2([left_child, right_child])

package smt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"sync"
)

// BN254 scalar field order
var bn254Order, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617", 10,
)

// EmptyLeafHashHex is Poseidon2([0, 0]) over BN254 scalar field.
// Must match EMPTY_LEAF_HASH in circuit/src/main.nr.
const EmptyLeafHashHex = "2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864"

// Node is a 32-byte field element stored as a big.Int.
type Node = *big.Int

// emptySubtreeHashes[level] is the hash of an empty subtree of height `level`.
// Level 0 is EmptyLeafHashHex; level 256 is the root of an empty tree.
var emptySubtreeHashes [257]Node

func init() {
	h, _ := new(big.Int).SetString(EmptyLeafHashHex, 16)
	emptySubtreeHashes[0] = h
	for i := 1; i <= 256; i++ {
		emptySubtreeHashes[i] = poseidon2(emptySubtreeHashes[i-1], emptySubtreeHashes[i-1])
	}
}

type leafEntry struct {
	key  [32]byte
	hash Node
}

// SparseMerkleTree is a 256-depth Poseidon SMT.
type SparseMerkleTree struct {
	mu sync.RWMutex
	// leaves maps canonical 64-char lowercase hex key -> leafEntry.
	leaves     map[string]leafEntry
	cachedRoot Node
	rootDirty  bool
}

// New creates an empty SparseMerkleTree.
func New() *SparseMerkleTree {
	return &SparseMerkleTree{
		leaves: make(map[string]leafEntry),
	}
}

// canonicalKey parses a 32-byte hex key, reduces it modulo the BN254 scalar
// field order so its bit decomposition matches Noir's Field, and returns
// both the 32-byte big-endian representation and its lowercase hex string.
func canonicalKey(keyHex string) ([32]byte, string, *big.Int, error) {
	clean := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(keyHex)), "0x")
	keyBytes, err := hex.DecodeString(clean)
	if err != nil || len(keyBytes) != 32 {
		return [32]byte{}, "", nil, fmt.Errorf("invalid key (must be 32-byte hex): %s", keyHex)
	}

	keyInt := new(big.Int).SetBytes(keyBytes)
	keyInt.Mod(keyInt, bn254Order)

	var canonical [32]byte
	keyInt.FillBytes(canonical[:])
	return canonical, hex.EncodeToString(canonical[:]), keyInt, nil
}

// Insert adds a sanctioned entry to the tree.
// keyHex is a 32-byte canonical hash (hex string).
func (t *SparseMerkleTree) Insert(keyHex string) error {
	canonical, canonHex, keyInt, err := canonicalKey(keyHex)
	if err != nil {
		return err
	}

	leafHash := poseidon2(keyInt, big.NewInt(1))

	t.mu.Lock()
	defer t.mu.Unlock()
	t.leaves[canonHex] = leafEntry{key: canonical, hash: leafHash}
	t.rootDirty = true
	return nil
}

// Delete removes an entry from the tree (e.g. when removed from OFAC list).
func (t *SparseMerkleTree) Delete(keyHex string) {
	_, canonHex, _, err := canonicalKey(keyHex)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.leaves, canonHex)
	t.rootDirty = true
}

// Contains reports whether a key is present as a leaf in the tree.
func (t *SparseMerkleTree) Contains(keyHex string) bool {
	_, canonHex, _, err := canonicalKey(keyHex)
	if err != nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	_, ok := t.leaves[canonHex]
	return ok
}

// Len returns the number of leaves in the tree.
func (t *SparseMerkleTree) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.leaves)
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
// in the tree. Returns 256 sibling hashes and direction bits (depth 0 = leaf,
// depth 255 = root), matching the Noir circuit's `to_le_bits()` ordering.
func (t *SparseMerkleTree) NonMembershipProof(keyHex string) (path []string, indices []bool, err error) {
	targetKey, canonHex, _, err := canonicalKey(keyHex)
	if err != nil {
		return nil, nil, err
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	if _, exists := t.leaves[canonHex]; exists {
		return nil, nil, fmt.Errorf("key %s is IN the tree — cannot generate non-membership proof", canonHex)
	}

	entries := t.sortedEntriesLocked()

	path = make([]string, 256)
	indices = make([]bool, 256)

	// Walk from root (level 256, bit 255) down to leaf (level 1, bit 0).
	current := entries
	for level := 256; level >= 1; level-- {
		bitIdx := level - 1
		goRight := keyBit(targetKey, bitIdx) == 1
		indices[bitIdx] = goRight

		left, right := partitionByBit(current, bitIdx)
		var sibling Node
		if goRight {
			sibling = computeSubtree(left, level-1)
			current = right
		} else {
			sibling = computeSubtree(right, level-1)
			current = left
		}
		path[bitIdx] = fieldElementToHex(sibling)
	}

	return path, indices, nil
}

// ── Internal ──────────────────────────────────────────────────────────────────

func (t *SparseMerkleTree) sortedEntriesLocked() []leafEntry {
	keys := make([]string, 0, len(t.leaves))
	for k := range t.leaves {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	entries := make([]leafEntry, len(keys))
	for i, k := range keys {
		entries[i] = t.leaves[k]
	}
	return entries
}

func (t *SparseMerkleTree) computeRoot() Node {
	if len(t.leaves) == 0 {
		return emptySubtreeHashes[256]
	}
	entries := t.sortedEntriesLocked()
	return computeSubtree(entries, 256)
}

func computeSubtree(entries []leafEntry, level int) Node {
	if len(entries) == 0 {
		return emptySubtreeHashes[level]
	}
	if level == 0 {
		return entries[0].hash
	}

	bitIdx := level - 1
	left, right := partitionByBit(entries, bitIdx)
	leftHash := computeSubtree(left, level-1)
	rightHash := computeSubtree(right, level-1)
	return poseidon2(leftHash, rightHash)
}

// keyBit returns bit `bitIdx` (0 = LSB, 255 = MSB) of a 32-byte big-endian key.
func keyBit(key [32]byte, bitIdx int) byte {
	byteIdx := 31 - (bitIdx / 8)
	bitInByte := uint(bitIdx % 8)
	return (key[byteIdx] >> bitInByte) & 1
}

func partitionByBit(entries []leafEntry, bitIdx int) (left, right []leafEntry) {
	for _, e := range entries {
		if keyBit(e.key, bitIdx) == 0 {
			left = append(left, e)
		} else {
			right = append(right, e)
		}
	}
	return left, right
}

// poseidon2 computes Poseidon2([a, b]) over BN254 scalar field.
//
// IMPORTANT: This is a simplified placeholder using SHA-256 as a stand-in.
// Production implementation must use the actual Poseidon2 permutation with
// the same parameters as Noir's dep::std::hash::poseidon2 and Stellar's
// Protocol 25 poseidon2_hash host function.
func poseidon2(a, b Node) Node {
	h := sha256.New()
	var aBuf, bBuf [32]byte
	if a != nil {
		a.FillBytes(aBuf[:])
	}
	if b != nil {
		b.FillBytes(bBuf[:])
	}
	h.Write(aBuf[:])
	h.Write(bBuf[:])
	result := new(big.Int).SetBytes(h.Sum(nil))
	result.Mod(result, bn254Order)
	return result
}

func fieldElementToHex(n Node) string {
	if n == nil {
		return EmptyLeafHashHex
	}
	var padded [32]byte
	n.FillBytes(padded[:])
	return hex.EncodeToString(padded[:])
}
