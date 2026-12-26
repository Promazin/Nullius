# Architecture Overview

## System diagram

```
┌──────────────────────────────────────────────────────────────────────┐
│  SEP-12 Anchor (/sep12/issue)          OFAC / EU / UN XML Feeds      │
│   • Verifies real-world KYC             • Latin transliteration      │
│   • Signs Grumpkin Poseidon2-Schnorr    • Token-sorted name + ID     │
│     credential over identity_hash       • Primary + AKA expansion    │
└──────────────────┬───────────────────────────────┬───────────────────┘
                   │ credential (local)            │ daily SMT sync
                   ▼                               ▼
┌──────────────────────────────────┐   ┌───────────────────────────────┐
│  Client (Browser / Wallet SDK)   │   │  Go Oracle Committee          │
│   • Holds AttestedCredential     │   │   • BN254 Poseidon2 SMT (256) │
│   • Requests SMT witness (/prove)│   │   • 3-of-5 Ed25519 signers    │
│   • Runs Noir 1.0.0 + UltraHonk  │   │   • Soroban RPC root update   │
│     (Flavour::Zk, keccakZK)      │   └───────────────┬───────────────┘
└──────────────────┬───────────────┘                   │
                   │ single InvokeHostFunction op      ▼
                   ▼                       ┌───────────────────────────┐
┌──────────────────────────────────────┐   │  SanctionsOracle          │
│  NulliusGate                         │◄──┤  IssuerRegistry           │
│   1. NoirVerifier.verify_proof()     │   └───────────────────────────┘
│      (rs-soroban-ultrahonk, Zk)      │
│   2. NullifierRegistry.consume()     │
│   3. TTL'd ClearancePass             │
└──────────────────┬───────────────────┘
                   │ 1-line gate: gate.require_cleared(caller, this)
                   ▼
┌──────────────────────────────────────┐
│  Consumer Contracts (DemoRwaPool…)   │
└──────────────────────────────────────┘
```

## Five-Constraint Circuit (`circuit/src/main.nr`)

1. **Anchor Schnorr Signature:** Verifies Grumpkin Poseidon2-Schnorr `(sig_r_x, sig_r_y, sig_s_lo, sig_s_hi)` over `Poseidon2([1, identity_hash, issuer_id, cred_issued_at, cred_expires_at, cred_nonce])`.
2. **Issuer Membership:** Verifies depth-16 Poseidon2 Merkle proof of `Poseidon2([3, issuer_id, pk_x, pk_y])` against public `issuer_root`.
3. **Credential Window:** Enforces `cred_issued_at <= proof_expiry <= cred_expires_at`.
4. **Sanctions Non-Membership:** Verifies depth-256 Poseidon2 SMT path from `EMPTY_LEAF_HASH` to `smt_root`, with `smt_merkle_indices` bound to `identity_hash.to_le_bits::<254>()`.
5. **Nullifier Binding:** Enforces `Poseidon2([2, nullifier_secret, context]) == nullifier`.

## Single-Operation Soroban Submission

Soroban transactions allow at most one `InvokeHostFunction` operation. Clients call `NulliusGate.verify_and_clear(caller, consumer, proof, public_inputs)`, which atomically verifies the proof via `NoirVerifier`, consumes the nullifier in `NullifierRegistry`, and writes a temporary `ClearancePass` for `(consumer, caller)`.
