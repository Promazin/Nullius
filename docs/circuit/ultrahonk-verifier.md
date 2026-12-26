# UltraHonk Verifier (`NoirVerifier`)

`contracts/noir-verifier` integrates **`NethermindEth/rs-soroban-ultrahonk`** (`ultrahonk_soroban_verifier` with `Flavour::Zk`, targeting Barretenberg `6.1.0` / Noir `1.0.0` and Soroban SDK `30.x`).

## Public Inputs Layout (160 bytes)

`NoirVerifier::serialise_public_inputs` encodes the 5 circuit public inputs as concatenated 32-byte big-endian BN254 scalar field elements:

| Offset | Field | Type |
|---|---|---|
| `0..32` | `smt_root` | `BytesN<32>` |
| `32..64` | `issuer_root` | `BytesN<32>` |
| `64..96` | `nullifier` | `BytesN<32>` |
| `96..128` | `context` | `BytesN<32>` |
| `128..160` | `proof_expiry` | `[0u8; 24] \|\| u64.to_be_bytes()` |

## Pre-Flight & Cryptographic Verification

1. `SanctionsOracle`: rejects `OraclePaused` or stale/mismatched `smt_root` (`StaleSMTRoot`).
2. `IssuerRegistry`: rejects `IssuerRegistryPaused` or mismatched `issuer_root` (`InvalidIssuerRoot`).
3. Ledger clock: rejects `env.ledger().timestamp() > proof_expiry` (`ExpiredProof`).
4. `UltraHonkVerifier::verify(&proof, &pi_bytes)` (BN254 + Keccak transcript, `Flavour::Zk`): returns `Valid` or `InvalidProof`.

## Auditability

`NoirVerifier` exposes `vk_bytes()` and `flavour()` so any consumer or auditor can inspect the pinned verification key and verify `Flavour::Zk` (witness-hiding).
