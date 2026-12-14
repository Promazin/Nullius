# Architecture Overview

## System diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                 OFAC SDN / EU Consolidated / UN Lists                │
│              (XML feeds; OFAC updates 3–4x per week)                 │
└──────────────────────────┬──────────────────────────────────────────┘
                           │ automated ingestion (24h interval)
                           ▼
┌─────────────────────────────────────────────────────────────────────┐
│                       Go Oracle Backend                              │
│                                                                     │
│  Ingester ──► CanonicalHasher ──► SMT Builder ──► Root Computation  │
│  (XML parse)  (SHA-256 name‖id)   (Poseidon2      (256-depth        │
│                                    insertion)     sparse tree)      │
│                                                                     │
│  Multi-sig Publisher ──► 5 independent signers ──► 3-of-5 threshold │
│                                                                     │
│  Proof Server (POST /prove):                                         │
│    input:  identity hash (hex)                                       │
│    output: 256-element Merkle path + direction bits + root + version │
└──────────┬──────────────────────────────┬───────────────────────────┘
           │ root update (3-of-5)          │ Merkle witness (per user)
           ▼                               ▼
┌───────────────────────────┐   ┌─────────────────────────────────────┐
│  Stellar Soroban          │   │  Client (browser / wallet)           │
│                           │   │                                       │
│  SanctionsOracle          │   │  Noir circuit runs locally:           │
│   ├ current root + version│   │   private: identity_hash, secret,    │
│   ├ update_root (3-of-5)  │   │              merkle path/indices     │
│   ├ is_root_fresh (7d)    │   │   public:  root, nullifier,          │
│   └ pause / unpause       │   │              context, expiry         │
│                           │   │  UltraHonk proof generated in-browser│
│  NoirVerifier             │   └──────────────────┬───────────────────┘
│   ├ verify_proof          │◄─────────────────────┘ (proof + PI)
│   └ BN254 host fns (P25)  │
│                           │      atomic tx (single submission)
│  NullifierRegistry        │◄──── verify_proof + consume nullifier
│   ├ consume (TTL ≈ 2wks) │
│   └ consumer whitelist    │
└──────────┬────────────────┘
           │ any Soroban contract calls this gate
           ▼
┌─────────────────────────────────────────────────────────────────────┐
│        Consumer contracts (DEX, stablecoin, RWA pool, …)             │
│                                                                     │
│  swap() {                                                           │
│    require Nullius.verify_clearance(proof, nullifier) == Valid;     │
│    NullifierRegistry.consume(nullifier, this_contract);              │
│    // proceed                                                       │
│  }                                                                  │
└─────────────────────────────────────────────────────────────────────┘
```

## Proof lifecycle

```
1. Credential issuance (off-chain)
     user generates nullifier_secret (client-side randomness)
     identity_hash = SHA-256(normalise(name) || primary_identifier)
     user holds (identity_hash, nullifier_secret) — nothing on-chain

2. Witness request (per interaction)
     client → oracle POST /prove { identity_hash }
     oracle checks SMT; if present → IsOnList=true, no proof data
     oracle returns merkle path (256 siblings + bits), root, version

3. Proof generation (client-side)
     context   = Poseidon2(consumer_contract_address, week_number)
     nullifier = Poseidon2(nullifier_secret, context)
     Noir circuit proves:
       a) SMT path from EMPTY leaf at identity position → smt_root
       b) nullifier derivation from the secret bound to this context
       c) identity commitment binding (identity_hash, nullifier_secret)

4. Submission (atomic single Soroban transaction)
     op 1: NoirVerifier.verify_proof(proof, {root, nullifier, ctx, expiry})
     op 2: NullifierRegistry.consume(nullifier, consumer_address)
     atomicity means a verified proof can never go unconsumed

5. Verification gates inside the verifier contract
     oracle paused?        → OraclePaused
     root fresh (< 7d)?   → StaleSMTRoot
     root matches PI?     → StaleSMTRoot
     expiry passed?       → ExpiredProof
     BN254 pairing ok?    → InvalidProof | Valid
```

## Trust model

| Trust assumption | Holder | Mitigation |
|---|---|---|
| Sanctions list correctness | Oracle committee | 3-of-5 independent signers must compute identical roots |
| Identity ↔ hash mapping | Oracle operator | Committee-verified canonicalisation; transparency report |
| Nullifier secrecy | User only | Never transmitted; proof generation is browser-local |
| Proof soundness | UltraHonk / BN254 | Universal SRS — no circuit-specific ceremony |
| Root freshness | Consumer contracts | `is_root_fresh()` 7-day guard halts consumers on stale roots |
| Replay protection | NullifierRegistry | Consumer whitelist + temporary-storage TTL (~2 weeks) |

## Explicitly out of scope

- **OFAC 50 Percent Rule.** Blocked-by-ownership entities absent from the
  list cannot be derived from public data. Requires beneficial-ownership
  graph analysis; documented as a deployment disclaimer.
- **All 30+ national lists.** The SMT layers OFAC + EU + UN (~17,500 entries).
  Additional lists can be mounted as further SMT layers; the circuit
  generalises to multi-root non-membership with added public inputs.
- **Travel-rule / positive KYC.** Nullius proves absence from a set, not
  identity attributes. Complementary to zkKYC credential systems.

## Why UltraHonk over Groth16

| | UltraHonk | Groth16 |
|---|---|---|
| Trusted setup | universal SRS | per-circuit ceremony |
| Circuit language | Noir | Circom |
| Stellar Protocol 25 support | BN254 pairing checks | BN254 pairing checks |
| Proof size | ~2 KB | ~192 B |
| Verification instructions on Soroban | higher | lower |

For a sanctions oracle, eliminating the circuit-specific trusted setup is
worth the larger proof and higher verification cost. A Groth16 ceremony
would centralise trust in exactly the dimension this protocol exists to
decentralise.
