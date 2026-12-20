package smt

import (
	"encoding/hex"
	"math/big"
	"strings"
	"testing"
)

func padHex(hexSuffix string) string {
	return strings.Repeat("0", 64-len(hexSuffix)) + hexSuffix
}

func verifyNonMembershipLocally(t *testing.T, keyHex, expectedRoot string, path []string, indices []bool) {
	t.Helper()
	if len(path) != 256 || len(indices) != 256 {
		t.Fatalf("expected 256 path/indices, got %d/%d", len(path), len(indices))
	}

	canonical, _, _, err := canonicalKey(keyHex)
	if err != nil {
		t.Fatalf("canonicalKey: %v", err)
	}

	current, _ := new(big.Int).SetString(EmptyLeafHashHex, 16)
	for i := 0; i < 256; i++ {
		if want := keyBit(canonical, i) == 1; indices[i] != want {
			t.Fatalf("bit %d mismatch: got %v, want %v", i, indices[i], want)
		}
		sibBytes, err := hex.DecodeString(path[i])
		if err != nil || len(sibBytes) != 32 {
			t.Fatalf("invalid sibling at %d: %v", i, err)
		}
		sib := new(big.Int).SetBytes(sibBytes)
		if indices[i] {
			current = poseidon2(sib, current)
		} else {
			current = poseidon2(current, sib)
		}
	}

	gotRoot := fieldElementToHex(current)
	if gotRoot != expectedRoot {
		t.Fatalf("recomputed root mismatch:\n  got:  %s\n  want: %s", gotRoot, expectedRoot)
	}
}

func TestEmptyTreeRootAndProof(t *testing.T) {
	tree := New()
	root := tree.Root()
	if len(root) != 64 {
		t.Fatalf("expected 64-char hex root, got %d", len(root))
	}

	absent := padHex("deadbeef")
	path, indices, err := tree.NonMembershipProof(absent)
	if err != nil {
		t.Fatalf("NonMembershipProof on empty tree: %v", err)
	}
	verifyNonMembershipLocally(t, absent, root, path, indices)
}

func TestInsertDeleteAndNonMembershipProof(t *testing.T) {
	tree := New()
	k1 := padHex("01")
	k2 := padHex("02")
	k3 := padHex("ff00aa")

	for _, k := range []string{k1, k2, k3} {
		if err := tree.Insert(k); err != nil {
			t.Fatalf("Insert(%s): %v", k, err)
		}
	}

	if !tree.Contains(k1) || !tree.Contains(k2) || !tree.Contains(k3) {
		t.Fatal("expected inserted keys to be contained")
	}

	root := tree.Root()

	// Non-membership proof for an absent key must verify to root
	absent := padHex("03")
	path, indices, err := tree.NonMembershipProof(absent)
	if err != nil {
		t.Fatalf("NonMembershipProof(%s): %v", absent, err)
	}
	verifyNonMembershipLocally(t, absent, root, path, indices)

	// Membership key must be rejected
	if _, _, err := tree.NonMembershipProof(k2); err == nil {
		t.Fatal("expected error for key present in tree")
	}

	// Deleting k2 changes root and allows non-membership proof for k2
	tree.Delete(k2)
	if tree.Contains(k2) {
		t.Fatal("expected k2 to be deleted")
	}
	newRoot := tree.Root()
	if newRoot == root {
		t.Fatal("expected root to change after delete")
	}

	path2, indices2, err := tree.NonMembershipProof(k2)
	if err != nil {
		t.Fatalf("NonMembershipProof after delete: %v", err)
	}
	verifyNonMembershipLocally(t, k2, newRoot, path2, indices2)
}

func TestRootDeterministicAcrossInsertOrder(t *testing.T) {
	keys := []string{padHex("11"), padHex("22"), padHex("33"), padHex("44")}
	t1 := New()
	for _, k := range keys {
		_ = t1.Insert(k)
	}
	t2 := New()
	for i := len(keys) - 1; i >= 0; i-- {
		_ = t2.Insert(keys[i])
	}

	if t1.Root() != t2.Root() {
		t.Fatalf("roots differ by insertion order: %s vs %s", t1.Root(), t2.Root())
	}
}
