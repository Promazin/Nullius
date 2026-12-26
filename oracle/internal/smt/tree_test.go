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

func TestPoseidon2MatchesNoirReferenceVectors(t *testing.T) {
	mustHex := func(h string) *big.Int {
		v, ok := new(big.Int).SetString(h, 16)
		if !ok {
			t.Fatalf("bad hex: %s", h)
		}
		return v
	}

	// 1. Permutation vectors from noir_v1.0.0 acvm-repo/bn254_blackbox_solver/src/poseidon2.rs
	permCases := []struct {
		in  [4]string
		out [4]string
	}{
		{
			in:  [4]string{"0", "0", "0", "0"},
			out: [4]string{"18DFB8DC9B82229CFF974EFEFC8DF78B1CE96D9D844236B496785C698BC6732E", "095C230D1D37A246E8D2D5A63B165FE0FADE040D442F61E25F0590E5FB76F839", "0BB9545846E1AFA4FA3C97414A60A20FC4949F537A68CCECA34C5CE71E28AA59", "18A4F34C9C6F99335FF7638B82AEED9018026618358873C982BBDDE265B2ED6D"},
		},
		{
			in:  [4]string{"0", "1", "2", "3"},
			out: [4]string{"01BD538C2EE014ED5141B29E9AE240BF8DB3FE5B9A38629A9647CF8D76C01737", "239B62E7DB98AA3A2A8F6A0D2FA1709E7A35959AA6C7034814D9DAA90CBAC662", "04CBB44C61D928ED06808456BF758CBF0C18D1E15A7B6DBC8245FA7515D5E3CB", "2E11C5CFF2A22C64D01304B778D78F6998EFF1AB73163A35603F54794C30847A"},
		},
	}
	for idx, tc := range permCases {
		var in [4]*big.Int
		for i := 0; i < 4; i++ {
			in[i] = mustHex(tc.in[i])
		}
		got := Poseidon2Permutation(in)
		for i := 0; i < 4; i++ {
			want := mustHex(tc.out[i])
			if got[i].Cmp(want) != 0 {
				t.Fatalf("perm case %d lane %d: got %s, want %s", idx, i, fieldElementToHex(got[i]), fieldElementToHex(want))
			}
		}
	}

	// 2. Sponge vector from noir_stdlib/src/hash/poseidon2.nr
	gotDigest := Poseidon2Hash([]*big.Int{
		big.NewInt(1), big.NewInt(2), big.NewInt(3), big.NewInt(4), big.NewInt(5),
	})
	wantDigest := mustHex("2247be7014a54d17342a7ef677f58d28877780d203860396967f5d0a18d259db")
	if gotDigest.Cmp(wantDigest) != 0 {
		t.Fatalf("sponge digest mismatch: got %s, want %s", fieldElementToHex(gotDigest), fieldElementToHex(wantDigest))
	}

	// Log golden values for Noir cross-check
	h00 := fieldElementToHex(Poseidon2Hash2(big.NewInt(0), big.NewInt(0)))
	h12 := fieldElementToHex(Poseidon2Hash2(big.NewInt(1), big.NewInt(2)))
	emptyTree := New()
	emptyRoot := emptyTree.Root()
	oneLeafTree := New()
	_ = oneLeafTree.Insert(padHex("01"))
	oneLeafRoot := oneLeafTree.Root()
	t.Logf("GOLDEN hash_2(0,0) = 0x%s", h00)
	t.Logf("GOLDEN hash_2(1,2) = 0x%s", h12)
	t.Logf("GOLDEN empty_root  = 0x%s", emptyRoot)
	t.Logf("GOLDEN 1leaf_root  = 0x%s", oneLeafRoot)
}

func TestGenerateCircuitWitness(t *testing.T) {
	// Grumpkin scalar field order (BN254 Fq)
	grumpkinQ, _ := new(big.Int).SetString("21888242871839275222246405745257275088696311157297823662689037894645226208583", 10)

	// PK = 7 * G, R = 11 * G on Grumpkin
	pkX, _ := new(big.Int).SetString("0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842", 16)
	pkY, _ := new(big.Int).SetString("14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb", 16)
	rX, _ := new(big.Int).SetString("0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb", 16)
	rY, _ := new(big.Int).SetString("0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66", 16)

	identityHash := big.NewInt(0x42)
	nullifierSecret := big.NewInt(0x99)
	issuerID := big.NewInt(1)
	credIssuedAt := big.NewInt(1700000000)
	credExpiresAt := big.NewInt(1800000000)
	credNonce := big.NewInt(1)
	context := big.NewInt(0xabc)

	credHash := Poseidon2Hash([]*big.Int{
		big.NewInt(1), identityHash, issuerID, credIssuedAt, credExpiresAt, credNonce,
	})
	e := Poseidon2Hash([]*big.Int{
		big.NewInt(4), rX, rY, pkX, pkY, credHash,
	})

	// s = (11 + e * 7) mod grumpkinQ
	s := new(big.Int).Mul(e, big.NewInt(7))
	s.Add(s, big.NewInt(11))
	s.Mod(s, grumpkinQ)

	mask128 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	sLo := new(big.Int).And(s, mask128)
	sHi := new(big.Int).Rsh(s, 128)

	issuerLeaf := Poseidon2Hash([]*big.Int{big.NewInt(3), issuerID, pkX, pkY})
	issuerRoot := new(big.Int).Set(issuerLeaf)
	for i := 0; i < 16; i++ {
		issuerRoot = Poseidon2Hash2(issuerRoot, big.NewInt(0))
	}

	tree := New()
	if err := tree.Insert(padHex("01")); err != nil {
		t.Fatalf("insert: %v", err)
	}
	smtPath, smtIndices, err := tree.NonMembershipProof(padHex("42"))
	if err != nil {
		t.Fatalf("NonMembershipProof: %v", err)
	}
	smtRoot := tree.Root()
	nullifier := Poseidon2Hash([]*big.Int{big.NewInt(2), nullifierSecret, context})

	t.Logf("sig_s_lo    = 0x%s", fieldElementToHex(sLo))
	t.Logf("sig_s_hi    = 0x%s", fieldElementToHex(sHi))
	t.Logf("issuer_root = 0x%s", fieldElementToHex(issuerRoot))
	t.Logf("smt_root    = 0x%s", smtRoot)
	t.Logf("nullifier   = 0x%s", fieldElementToHex(nullifier))
	t.Logf("smtPath[0]  = 0x%s, smtIndices[0..7] = %v", smtPath[0], smtIndices[:8])
}
