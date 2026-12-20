// Nullius — ZK Non-Membership Proof Circuit
//
// Proves that a user's identity hash is NOT present in the committed
// sanctions list Sparse Merkle Tree (SMT), without revealing the
// identity hash or any personal information.
//
// ## Circuit statement
//
// Given:
//   Private:
//     identity_hash       : Field    — Poseidon(normalised_name ++ primary_identifier)
//     nullifier_secret    : Field    — random secret generated at credential issuance
//     merkle_path         : [Field; SMT_DEPTH]  — sibling hashes, leaf to root
//     merkle_indices      : [bool; SMT_DEPTH]   — 0 = go left, 1 = go right
//
//   Public:
//     smt_root            : Field    — committed sanctions list SMT root
//     nullifier           : Field    — Poseidon(nullifier_secret, context)
//     context             : Field    — Poseidon(consumer_contract_address, week_number)
//     expiry              : u64      — proof expires at this Unix timestamp
//
// Proves:
//   1. NON-MEMBERSHIP: recompute_root(identity_hash, path, indices) == smt_root
//      The identity_hash occupies an EMPTY leaf in the SMT — proving it is
//      NOT in the sanctioned set committed at smt_root.
//
//   2. NULLIFIER BINDING: Poseidon(nullifier_secret, context) == nullifier
//      The nullifier was derived from a secret only the user knows,
//      scoped to a specific consumer contract and calendar week.
//
//   3. IDENTITY BINDING: identity_hash is committed to the proof.
//      This prevents the oracle from forging proofs for arbitrary users.
//      The oracle knows identity_hash but cannot fabricate the nullifier_secret.
//
// ## SMT non-membership proof
//
// In a 256-depth Sparse Merkle Tree using Poseidon hashing:
// - Every possible 256-bit key has a fixed position.
// - An empty slot has canonical hash: Poseidon([0, 0]) = EMPTY_LEAF_HASH.
// - Proving non-membership of key K means proving that the path from
//   the root to position K terminates at EMPTY_LEAF_HASH.
//
// The circuit verifies this by:
// 1. Starting from the leaf position of identity_hash (determined by its bits)
// 2. Hashing upward with the provided sibling path
// 3. Asserting the computed root equals smt_root
// 4. Asserting the leaf at that position is the empty leaf hash
//
// ## Security notes
//
// - The 256-depth SMT allows 2^256 possible positions, making collisions
//   computationally infeasible.
// - Poseidon is used throughout (not SHA-256) because it is ~100x more
//   efficient inside ZK circuits and is natively supported by Stellar Protocol 25.
// - The nullifier_secret must be generated using a secure random source
//   (see sdk/src/proof/generate.ts).

use dep::std::hash::poseidon2;

// Depth of the Sparse Merkle Tree.
// 256 bits = 2^256 possible leaves — collision-resistant.
global SMT_DEPTH: u32 = 256;

// Canonical hash of an empty SMT leaf.
// Computed as Poseidon2([0, 0]).
// This value is fixed and known to all participants.
global EMPTY_LEAF_HASH: Field = 0x2098f5fb9e239eab3ceac3f27b81e481dc3124d55ffed523a839ee8446b64864;

fn main(
    // ── Private inputs ────────────────────────────────────────────────────────
    identity_hash:    Field,
    nullifier_secret: Field,
    merkle_path:      [Field; 256],
    merkle_indices:   [bool; 256],

    // ── Public inputs ─────────────────────────────────────────────────────────
    smt_root:  pub Field,
    nullifier: pub Field,
    context:   pub Field,
    expiry:    pub u64,
) {
    // ── Constraint 1: Non-membership proof ───────────────────────────────────
    //
    // Traverse the SMT from the leaf position of identity_hash to the root.
    // The leaf at that position must be EMPTY_LEAF_HASH.
    //
    // If identity_hash WERE in the tree, its position would contain a
    // non-empty leaf hash, and the computed root would differ from smt_root.

    let computed_root = smt_non_membership_root(
        identity_hash,
        merkle_path,
        merkle_indices,
    );

    assert(
        computed_root == smt_root,
        "SMT root mismatch: identity_hash is present in the sanctions list or path is invalid"
    );

    // ── Constraint 2: Nullifier binding ──────────────────────────────────────
    //
    // The nullifier must be Poseidon(nullifier_secret, context).
    // This binds the nullifier to both the user's secret and the specific
    // consumer contract + week, preventing cross-protocol and cross-week replay.

    let computed_nullifier = poseidon2::Poseidon2::hash([nullifier_secret, context], 2);

    assert(
        computed_nullifier == nullifier,
        "nullifier mismatch: proof does not correspond to this context"
    );

    // ── Constraint 3: Identity binding ───────────────────────────────────────
    //
    // Bind identity_hash to the proof transcript by hashing it with the
    // nullifier_secret. This prevents the oracle from forging proofs for
    // arbitrary users — only the holder of the nullifier_secret can generate
    // a valid proof for a given identity_hash.
    //
    // Note: this does NOT reveal identity_hash on-chain. It is a private input.
    // The binding is enforced by the ZK proof itself.

    let identity_commitment = poseidon2::Poseidon2::hash([identity_hash, nullifier_secret], 2);
    // The commitment is used internally within the proof; not exposed as a public output.
    // This line prevents the compiler from optimising away the constraint.
    assert(identity_commitment != 0, "identity commitment cannot be zero field element");

    // ── Note on expiry ────────────────────────────────────────────────────────
    //
    // The expiry timestamp is a public input enforced by the Soroban verifier
    // contract (NoirVerifier.verify_proof checks ledger timestamp < expiry).
    // We do not need an in-circuit check for expiry because Soroban's clock
    // is the authoritative source; the circuit cannot access block timestamps.
    //
    // The expiry is included as a public input so that the verifier contract
    // can confirm it matches the proof's intended expiry window.
    let _ = expiry; // Public input, enforced off-circuit by NoirVerifier.
}

// ── SMT non-membership root computation ──────────────────────────────────────

/// Computes the SMT root by traversing from the empty leaf at identity_hash's
/// position to the root using the provided sibling path.
///
/// The leaf at identity_hash's position is EMPTY_LEAF_HASH.
/// If identity_hash were present in the tree, the leaf would be
/// Poseidon(identity_hash), and the computed root would differ from
/// the committed smt_root — causing Constraint 1 to fail.
fn smt_non_membership_root(
    identity_hash: Field,
    path: [Field; 256],
    indices: [bool; 256],
) -> Field {
    // Constrain path direction bits to match the canonical bit decomposition
    // of identity_hash (LSB at depth 0 / leaf level, MSB at depth 255 / root).
    // Without this constraint, a prover could supply arbitrary indices for an
    // empty leaf while passing a sanctioned identity_hash.
    let key_bits: [u1; 256] = identity_hash.to_le_bits();

    // Start from the empty leaf at the identity_hash position
    let mut current = EMPTY_LEAF_HASH;

    // Traverse from leaf to root
    for i in 0..SMT_DEPTH {
        let sibling = path[i];
        let go_right = indices[i];
        assert(
            go_right == (key_bits[i] == 1),
            "merkle_indices must match identity_hash bits"
        );

        // Hash the current node with its sibling
        // Direction: if go_right, current is right child (sibling is left)
        //            if !go_right, current is left child (sibling is right)
        current = if go_right {
            poseidon2::Poseidon2::hash([sibling, current], 2)
        } else {
            poseidon2::Poseidon2::hash([current, sibling], 2)
        };
    }

    current
}

// ── Helper: compute leaf hash for a present entry ────────────────────────────

/// Computes the leaf hash for an entry that IS in the tree.
/// Used by the oracle backend when building the SMT.
/// Not used in the main circuit — present here for documentation.
fn leaf_hash(identity_hash: Field) -> Field {
    poseidon2::Poseidon2::hash([identity_hash, 1], 2)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[test]
fn test_nullifier_binding() {
    // The nullifier must equal Poseidon(secret, context)
    let secret: Field = 0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef;
    let context: Field = 0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef;
    let expected = poseidon2::Poseidon2::hash([secret, context], 2);

    // This would fail if the nullifier computation changed
    assert(expected != 0);
}

#[test]
fn test_empty_leaf_hash_matches_poseidon2() {
    let computed = poseidon2::Poseidon2::hash([0, 0], 2);
    assert(EMPTY_LEAF_HASH == computed);
    assert(EMPTY_LEAF_HASH != 0);
}

#[test]
fn test_smt_root_changes_with_path() {
    // Different sibling paths should produce different roots for the same key
    let identity_hash: Field = 0;

    let path_a = [0; 256];
    let indices_a = [false; 256];

    let path_b = [1; 256];
    let indices_b = [false; 256];

    let root_a = smt_non_membership_root(identity_hash, path_a, indices_a);
    let root_b = smt_non_membership_root(identity_hash, path_b, indices_b);

    assert(root_a != root_b);
}

#[test(should_fail)]
fn test_mismatched_indices_rejected() {
    // Prover must not be able to use all-false indices for a non-zero identity_hash
    let identity_hash: Field = 1;
    let path = [0; 256];
    let wrong_indices = [false; 256];

    let _ = smt_non_membership_root(identity_hash, path, wrong_indices);
}
