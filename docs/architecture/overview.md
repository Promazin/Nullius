# Architecture Overview

## System Diagram

```text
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
│   1. Native BN254 Poseidon2 context  │   └───────────────────────────┘
│      check (human vs agent domain)   │
│   2. NoirVerifier.verify_proof()     │
│      (rs-soroban-ultrahonk, Zk)      │
│   3. NullifierRegistry.consume()     │
│   4. TTL'd ClearancePass             │
└──────────────────┬───────────────────┘
                   │ 1-line gate: gate.require_cleared(caller, this)
                   ▼
┌──────────────────────────────────────┐
│  Consumer Contracts                  │
│   • DemoRwaPool                      │
│   • RwaCompliantToken (SEP-41 +      │
│     allow_agents policy)             │
└──────────────────────────────────────┘
```

---

## Proof & Clearance Lifecycle

1. **Credential Issuance (Off-Chain, One-Time)**
   - User completes KYC with a Stellar SEP-12 anchor.
   - Anchor normalises the subject's name (`NormaliseName`: Latin diacritic transliteration, uppercase ASCII, token-sorted) and primary document ID, computes `identity_hash = SHA-256(normName || "|" || normID) mod BN254_FR`, and signs:
     ```text
     cred_hash = Poseidon2([DOMAIN_CREDENTIAL, identity_hash, issuer_id, cred_issued_at, cred_expires_at, cred_nonce])
     ```
     using Grumpkin Poseidon2-Schnorr (`s * G == R + e * PK`).
   - User generates a random 31-byte `nullifier_secret` locally in their wallet. Neither the anchor nor the oracle ever sees `nullifier_secret`.

2. **Sanctions Witness Request (Per Interaction / Week)**
   - Wallet calls `POST /prove { identityHash }` on the oracle.
   - If `identityHash` is in the committed 256-depth Poseidon2 SMT, the oracle returns `{ isOnList: true }` and no witness.
   - Otherwise, the oracle returns the 256-element Merkle non-membership path, direction bits (`to_le_bits::<254>()` order), `smtRoot`, `listVersion`, and `recommendedExpiry`.

3. **Client-Side Proving (Noir `1.0.0` + UltraHonk `Flavour::Zk`)**
   - For a **human / Smart Account** caller:
     ```text
     context = Poseidon2([consumer_field, caller_field, week_number])
     ```
   - For a **delegated AI agent wallet (`x402` / `MPP`)**:
     ```text
     context = Poseidon2([DOMAIN_AGENT_CTX, consumer_field, agent_field, week_number])
     ```
   - Nullifier derivation:
     ```text
     nullifier = Poseidon2([DOMAIN_NULLIFIER, nullifier_secret, context])
     ```
   - Browser/wallet executes the Noir circuit and generates an UltraHonk `keccakZK` proof.

4. **Single-Operation On-Chain Submission (`NulliusGate`)**
   - Soroban transactions allow at most one `InvokeHostFunction` operation.
   - Client calls `NulliusGate.verify_and_clear(caller, consumer, proof, public_inputs)` (or `verify_and_clear_agent(submitter, agent, consumer, proof, public_inputs)`).
   - `NulliusGate` atomically:
     1. Recomputes `expected_context` (or `expected_agent_context`) using Soroban's native `env.crypto_hazmat().poseidon2_permutation` and rejects any mismatch.
     2. Calls `NoirVerifier.verify_proof(&proof, &public_inputs)` (checks `SanctionsOracle` pause/freshness/root, `IssuerRegistry` pause/root, `proof_expiry`, and `UltraHonkVerifier::verify`).
     3. Calls `NullifierRegistry.consume(&public_inputs.nullifier, &current_contract_address)`.
     4. Writes a `ClearancePass` (`is_delegated_agent: false | true`) into temporary storage under `DataKey::Clearance(consumer, subject)` with TTL bounded by `MAX_CLEARANCE_TTL_LEDGERS` (~7 days).

5. **Consumer Contract Gate**
   - Any Soroban contract enforces clearance with `gate.require_cleared(&caller, &env.current_contract_address())`.
   - Regulated SEP-41 tokens (like `RwaCompliantToken`) can additionally inspect `gate.is_delegated_agent(&party, &this)` against an `allow_agents` policy flag.

---

## Noir Circuit Specification (`circuit/src/main.nr`)

### Domain Separators

| Constant | Value | Usage |
|---|---|---|
| `DOMAIN_CREDENTIAL` | `1` | Credential commitment `hash_6(...)` |
| `DOMAIN_NULLIFIER` | `2` | Nullifier derivation `hash_3(...)` |
| `DOMAIN_ISSUER_LEAF` | `3` | `IssuerRegistry` leaf `hash_4(...)` |
| `DOMAIN_SCHNORR` | `4` | Grumpkin Schnorr challenge `hash_6(...)` |
| `DOMAIN_AGENT_CTX` | `5` | Delegated AI agent context `hash_4(...)` (Soroban & SDK) |

### Public Inputs (5 fields = 160 bytes)

| Index | Field | Type | Checked By |
|---|---|---|---|
| `0` | `smt_root` | `Field` / `BytesN<32>` | `NoirVerifier` vs `SanctionsOracle.get_root()` |
| `1` | `issuer_root` | `Field` / `BytesN<32>` | `NoirVerifier` vs `IssuerRegistry.get_issuer_root()` |
| `2` | `nullifier` | `Field` / `BytesN<32>` | `NullifierRegistry.consume()` |
| `3` | `context` | `Field` / `BytesN<32>` | `NulliusGate` via native BN254 Poseidon2 |
| `4` | `proof_expiry` | `u64` (left-padded 32B) | `NoirVerifier` vs `env.ledger().timestamp()` |

### Five In-Circuit Constraints

1. **Anchor Schnorr Signature:** Verifies `(sig_r_x, sig_r_y, sig_s_lo, sig_s_hi)` over `cred_hash` under `(issuer_pk_x, issuer_pk_y)` on Grumpkin (`y^2 = x^3 - 17 mod Fr`), enforcing 128-bit range checks on `s_lo` and `s_hi` and explicit on-curve / non-infinity checks.
2. **Issuer Membership:** Verifies `hash_4(DOMAIN_ISSUER_LEAF, issuer_id, issuer_pk_x, issuer_pk_y)` against `issuer_root` via a depth-16 Poseidon2 Merkle proof.
3. **Credential Validity Window:** Enforces `cred_issued_at <= proof_expiry <= cred_expires_at`.
4. **Sanctions SMT Non-Membership:** Traverses depth-256 from `EMPTY_LEAF_HASH = Poseidon2([0, 0])` to `smt_root`, constraining `smt_merkle_indices[0..254]` to `identity_hash.to_le_bits::<254>()` and `smt_merkle_indices[254..256]` to `false`.
5. **Nullifier Binding:** Enforces `hash_3(DOMAIN_NULLIFIER, nullifier_secret, context) == nullifier`.

---

## Cross-Stack BN254 Poseidon2 Parity

All four runtimes — **Noir `1.0.0`**, **Go (`oracle/internal/smt`)**, **TypeScript (`sdk/src/proof/poseidon2.ts`)**, and **Soroban Protocol 30 (`contracts/nullius-gate/src/poseidon2.rs`)** — use the identical BN254 Poseidon2 duplex sponge (`t = 4`, `d = 5`, `R_F = 8`, `R_P = 56`, `rate = 3`, `iv = len << 64`):

| Vector | Expected Hex Output |
|---|---|
| `hash_2(0, 0)` (`EMPTY_LEAF_HASH`) | `0x0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1` |
| `hash_2(1, 2)` | `0x038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383` |
| `hash_n([1, 2, 3, 4, 5])` | `0x2247be7014a54d17342a7ef677f58d28877780d203860396967f5d0a18d259db` |
