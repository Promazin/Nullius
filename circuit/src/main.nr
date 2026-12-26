// Nullius — Attested-Identity ZK Sanctions Clearance Circuit
//
// Proves that a user holds a valid SEP-12 anchor-signed identity credential,
// that the anchor is an active member of the on-chain IssuerRegistry, and that
// the attested identity is NOT present in the committed sanctions SMT —
// without revealing the identity, the anchor, or the credential.

mod poseidon2;
mod schnorr;

use crate::poseidon2::{hash_2, hash_3, hash_4, hash_6};
use crate::schnorr::verify_schnorr_signature;

// Depth of the Sanctions Sparse Merkle Tree (2^256 keyspace).
global SMT_DEPTH: u32 = 256;

// Depth of the IssuerRegistry Merkle Tree (up to 65,536 registered issuer keys).
global ISSUER_TREE_DEPTH: u32 = 16;

// Domain separators for Poseidon2 commitments.
global DOMAIN_CREDENTIAL: Field = 1;
global DOMAIN_NULLIFIER: Field = 2;
global DOMAIN_ISSUER_LEAF: Field = 3;

// Canonical hash of an empty SMT leaf: Poseidon2([0, 0]).
// Verified in poseidon2::test_poseidon2_golden_vectors_match_go.
global EMPTY_LEAF_HASH: Field = 0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1;

fn main(
    // ── Private inputs: Identity & Nullifier ──────────────────────────────────
    identity_hash:    Field,
    nullifier_secret: Field,

    // ── Private inputs: SEP-12 Anchor Credential & Schnorr Signature ──────────
    issuer_id:        Field,
    issuer_pk_x:      Field,
    issuer_pk_y:      Field,
    cred_issued_at:   u64,
    cred_expires_at:  u64,
    cred_nonce:       Field,
    sig_r_x:          Field,
    sig_r_y:          Field,
    sig_s_lo:         Field,
    sig_s_hi:         Field,

    // ── Private inputs: Merkle Witnesses ──────────────────────────────────────
    issuer_merkle_path:    [Field; 16],
    issuer_merkle_indices: [bool; 16],
    smt_merkle_path:       [Field; 256],
    smt_merkle_indices:    [bool; 256],

    // ── Public inputs (5 fields) ──────────────────────────────────────────────
    smt_root:     pub Field,
    issuer_root:  pub Field,
    nullifier:    pub Field,
    context:      pub Field,
    proof_expiry: pub u64,
) {
    // ── Constraint 1: Attested identity (anchor Schnorr signature) ────────────
    let cred_hash = hash_6(
        DOMAIN_CREDENTIAL,
        identity_hash,
        issuer_id,
        cred_issued_at as Field,
        cred_expires_at as Field,
        cred_nonce,
    );
    assert(
        verify_schnorr_signature(
            issuer_pk_x,
            issuer_pk_y,
            sig_r_x,
            sig_r_y,
            sig_s_lo,
            sig_s_hi,
            cred_hash,
        ),
        "invalid anchor Schnorr signature on credential",
    );

    // ── Constraint 2: Issuer membership in IssuerRegistry ─────────────────────
    let issuer_leaf = hash_4(DOMAIN_ISSUER_LEAF, issuer_id, issuer_pk_x, issuer_pk_y);
    let computed_issuer_root = merkle_root_16(issuer_leaf, issuer_merkle_path, issuer_merkle_indices);
    assert(
        computed_issuer_root == issuer_root,
        "issuer public key is not in the active IssuerRegistry root",
    );

    // ── Constraint 3: Credential validity window ──────────────────────────────
    assert(
        cred_issued_at <= proof_expiry,
        "credential issued_at is after proof_expiry",
    );
    assert(
        cred_expires_at >= proof_expiry,
        "credential expires before proof_expiry",
    );

    // ── Constraint 4: Sanctions SMT non-membership ────────────────────────────
    let computed_smt_root = smt_non_membership_root(
        identity_hash,
        smt_merkle_path,
        smt_merkle_indices,
    );
    assert(
        computed_smt_root == smt_root,
        "SMT root mismatch: identity_hash is present in sanctions list or path invalid",
    );

    // ── Constraint 5: Context-bound nullifier derivation ──────────────────────
    let computed_nullifier = hash_3(DOMAIN_NULLIFIER, nullifier_secret, context);
    assert(
        computed_nullifier == nullifier,
        "nullifier mismatch: proof does not correspond to this context",
    );
}

// ── Merkle helpers ────────────────────────────────────────────────────────────

pub fn merkle_root_16(
    leaf: Field,
    path: [Field; ISSUER_TREE_DEPTH],
    indices: [bool; ISSUER_TREE_DEPTH],
) -> Field {
    let mut current = leaf;
    for i in 0..ISSUER_TREE_DEPTH {
        let sibling = path[i];
        current = if indices[i] {
            hash_2(sibling, current)
        } else {
            hash_2(current, sibling)
        };
    }
    current
}

pub fn smt_non_membership_root(
    identity_hash: Field,
    path: [Field; SMT_DEPTH],
    indices: [bool; SMT_DEPTH],
) -> Field {
    // BN254 scalar field elements are 254-bit, so bits 254 and 255 are always 0.
    let key_bits: [bool; 254] = identity_hash.to_le_bits();
    let mut current = EMPTY_LEAF_HASH;

    for i in 0..SMT_DEPTH {
        let sibling = path[i];
        let go_right = indices[i];
        let expected_bit = if i < 254 { key_bits[i] } else { false };
        assert(
            go_right == expected_bit,
            "merkle_indices must match identity_hash bits",
        );

        current = if go_right {
            hash_2(sibling, current)
        } else {
            hash_2(current, sibling)
        };
    }

    current
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[test]
fn test_empty_leaf_hash_matches_poseidon2() {
    assert(EMPTY_LEAF_HASH == hash_2(0, 0));
}

#[test]
fn test_smt_root_changes_with_path() {
    let identity_hash: Field = 0;
    let path_a = [0; 256];
    let path_b = [1; 256];
    let indices = [false; 256];

    let root_a = smt_non_membership_root(identity_hash, path_a, indices);
    let root_b = smt_non_membership_root(identity_hash, path_b, indices);
    assert(root_a != root_b);
}

#[test(should_fail)]
fn test_mismatched_indices_rejected() {
    let identity_hash: Field = 1;
    let path = [0; 256];
    let wrong_indices = [false; 256];
    let _ = smt_non_membership_root(identity_hash, path, wrong_indices);
}

// ── End-to-end golden witness tests ──────────────────────────────────────────

fn golden_smt_path_and_indices() -> ([Field; 256], [bool; 256], Field) {
    // Sanctioned leaf: key = 1 (bit 0 = 1), leaf_hash = hash_2(1, 1).
    // Target non-member: identity_hash = 0x42 (bits 1 and 6 are 1; bit 0 = 0).
    let mut path: [Field; 256] = [0; 256];

    // Level 0: sibling of 0x42 (bit 0 = 0) is the subtree containing key 1.
    // Key 1 has bit 0 = 1, and shares no other 1-bits with empty? Wait:
    // At level 0, key 1 is on the right (1) side of root? No, bit 0 is the leaf-level split!
    // Wait: key 1 = 0b...0001 and 0x42 = 0b...01000010.
    // Bit 255..7 are identical (all 0). At bit 6: key 1 has 0, 0x42 has 1!
    // So they diverge at level 7 (bit 6)!
    // Below level 7 (levels 0..5), 0x42's subtree is empty; at level 6 (bit 6), sibling is key 1's subtree.
    // Above level 7 (levels 7..255), both are in the same left (0) subtree, so siblings are empty subtrees.
    let mut empty_subtrees: [Field; 256] = [0; 256];
    empty_subtrees[0] = EMPTY_LEAF_HASH;
    for i in 1..256 {
        empty_subtrees[i] = hash_2(empty_subtrees[i - 1], empty_subtrees[i - 1]);
    }
    for i in 0..256 {
        path[i] = empty_subtrees[i];
    }

    // Build key 1's subtree from level 0 up to level 6 (bit 0..5)
    let mut k1_node = hash_2(1, 1);
    // level 0 (bit 0 = 1): k1 is right child, left is empty_subtrees[0]
    k1_node = hash_2(empty_subtrees[0], k1_node);
    // levels 1..5 (bits 1..5 = 0): k1 is left child, right is empty_subtrees[i]
    for i in 1..6 {
        k1_node = hash_2(k1_node, empty_subtrees[i]);
    }
    // At bit 6 (level 6): 0x42 has bit 6 = 1, k1 has bit 6 = 0 -> sibling is k1_node
    path[6] = k1_node;

    // 0x42 = 0b01000010 -> bits 1 and 6 are true
    let mut indices = [false; 256];
    indices[1] = true;
    indices[6] = true;

    let smt_root: Field = 0x142fcaef9e9d835492c525a26828ab36105793a19efd45e8e521c6bb8521159a;
    (path, indices, smt_root)
}

#[test]
fn test_valid_attested_clearance_passes() {
    let (smt_path, smt_indices, smt_root) = golden_smt_path_and_indices();
    let issuer_pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let issuer_pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let sig_r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let sig_r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;
    let sig_s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let sig_s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;
    let issuer_root: Field = 0x1eb78a74ab90259d20e7926cf113623a39e1acc384df915aa1ac200d6d1cbded;
    let nullifier: Field = 0x05ebb284538bc9473ff2fd00f59bb8e5a49ed5a6cd343a46389369879c33e4d4;

    main(
        0x42,
        0x99,
        1,
        issuer_pk_x,
        issuer_pk_y,
        1700000000,
        1800000000,
        1,
        sig_r_x,
        sig_r_y,
        sig_s_lo,
        sig_s_hi,
        [0; 16],
        [false; 16],
        smt_path,
        smt_indices,
        smt_root,
        issuer_root,
        nullifier,
        0xabc,
        1750000000,
    );
}

#[test(should_fail)]
fn test_tampered_identity_hash_fails() {
    let (smt_path, smt_indices, smt_root) = golden_smt_path_and_indices();
    let issuer_pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let issuer_pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let sig_r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let sig_r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;
    let sig_s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let sig_s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;
    let issuer_root: Field = 0x1eb78a74ab90259d20e7926cf113623a39e1acc384df915aa1ac200d6d1cbded;
    let nullifier: Field = 0x05ebb284538bc9473ff2fd00f59bb8e5a49ed5a6cd343a46389369879c33e4d4;

    main(
        0x43, // tampered identity_hash (self-attestation attempt)
        0x99,
        1,
        issuer_pk_x,
        issuer_pk_y,
        1700000000,
        1800000000,
        1,
        sig_r_x,
        sig_r_y,
        sig_s_lo,
        sig_s_hi,
        [0; 16],
        [false; 16],
        smt_path,
        smt_indices,
        smt_root,
        issuer_root,
        nullifier,
        0xabc,
        1750000000,
    );
}

#[test(should_fail)]
fn test_unregistered_issuer_fails() {
    let (smt_path, smt_indices, smt_root) = golden_smt_path_and_indices();
    let issuer_pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let issuer_pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let sig_r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let sig_r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;
    let sig_s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let sig_s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;
    let nullifier: Field = 0x05ebb284538bc9473ff2fd00f59bb8e5a49ed5a6cd343a46389369879c33e4d4;

    main(
        0x42,
        0x99,
        1,
        issuer_pk_x,
        issuer_pk_y,
        1700000000,
        1800000000,
        1,
        sig_r_x,
        sig_r_y,
        sig_s_lo,
        sig_s_hi,
        [0; 16],
        [false; 16],
        smt_path,
        smt_indices,
        smt_root,
        0xdeadbeef, // wrong issuer_root
        nullifier,
        0xabc,
        1750000000,
    );
}

#[test(should_fail)]
fn test_expired_credential_fails() {
    let (smt_path, smt_indices, smt_root) = golden_smt_path_and_indices();
    let issuer_pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let issuer_pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let sig_r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let sig_r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;
    let sig_s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let sig_s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;
    let issuer_root: Field = 0x1eb78a74ab90259d20e7926cf113623a39e1acc384df915aa1ac200d6d1cbded;
    let nullifier: Field = 0x05ebb284538bc9473ff2fd00f59bb8e5a49ed5a6cd343a46389369879c33e4d4;

    main(
        0x42,
        0x99,
        1,
        issuer_pk_x,
        issuer_pk_y,
        1700000000,
        1800000000,
        1,
        sig_r_x,
        sig_r_y,
        sig_s_lo,
        sig_s_hi,
        [0; 16],
        [false; 16],
        smt_path,
        smt_indices,
        smt_root,
        issuer_root,
        nullifier,
        0xabc,
        1800000001, // proof_expiry > cred_expires_at
    );
}

#[test(should_fail)]
fn test_sanctioned_identity_fails() {
    let (smt_path, _smt_indices, smt_root) = golden_smt_path_and_indices();
    let issuer_pk_x: Field = 0x0e602b9dd6a3e8d039a17f069add3f9c2a187a8f629a1de60a33a8067b9b2842;
    let issuer_pk_y: Field = 0x14cc8e83df1b5cbb163bd2c94005cb0707fe570def5a165242b1c1419cb014cb;
    let sig_r_x: Field = 0x0c4020a2f4a3d44b1c4ed08e3e6155fa9a78154f5e2e5f8b29c69a1073e386fb;
    let sig_r_y: Field = 0x0268f0b8f765135cdd2b41d4b2b6edf0c895be0c928e3a33cce66efb90420c66;
    let sig_s_lo: Field = 0x000000000000000000000000000000002d49c066d116bfc8ec1580cd813cde94;
    let sig_s_hi: Field = 0x000000000000000000000000000000002fd255b63d8883f0089badeba8467d45;
    let issuer_root: Field = 0x1eb78a74ab90259d20e7926cf113623a39e1acc384df915aa1ac200d6d1cbded;
    let nullifier: Field = 0x05ebb284538bc9473ff2fd00f59bb8e5a49ed5a6cd343a46389369879c33e4d4;

    // Attempt to prove non-membership for sanctioned key 0x01
    let mut k1_indices = [false; 256];
    k1_indices[0] = true;

    main(
        0x01,
        0x99,
        1,
        issuer_pk_x,
        issuer_pk_y,
        1700000000,
        1800000000,
        1,
        sig_r_x,
        sig_r_y,
        sig_s_lo,
        sig_s_hi,
        [0; 16],
        [false; 16],
        smt_path,
        k1_indices,
        smt_root,
        issuer_root,
        nullifier,
        0xabc,
        1750000000,
    );
}
