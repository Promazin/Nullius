# Nullius

**Attested-identity zero-knowledge sanctions clearance for Stellar Soroban.**

Nullius lets any Soroban protocol (DEX, stablecoin, RWA pool) enforce OFAC SDN / EU / UN sanctions compliance without collecting PII on-chain. A user obtains a one-time **SEP-12 anchor-signed credential** (Grumpkin Poseidon2-Schnorr), fetches a sanctions non-membership witness, and generates a client-side **UltraHonk ZK proof** proving:

1. Their identity was attested by an active anchor in `IssuerRegistry`.
2. Their attested identity is **absent** from the committed `SanctionsOracle` Poseidon2 Sparse Merkle Tree (depth 256).
3. Their credential is unexpired and bound to a context-scoped nullifier.

Stellar Protocol 30's native BN254 + Keccak host functions verify the proof on-chain via `NethermindEth/rs-soroban-ultrahonk` (`Flavour::Zk`) inside a single atomic `NulliusGate.verify_and_clear` transaction.

---

## Architecture

```
SEP-12 Anchor (/sep12/issue)              OFAC / EU / UN XML Lists
  │ signs Grumpkin Schnorr credential       │ transliterate + sort + index AKAs
  ▼                                         ▼
User Wallet (browser / SDK)               Go Oracle (--mode=coordinator|signer)
  │ fetches SMT witness (/prove)            │ 3-of-5 Ed25519 committee quorum
  │ generates UltraHonk proof (keccakZK)    │ publishes smt_root via Soroban RPC
  ▼                                         ▼
NulliusGate.verify_and_clear() ──► NoirVerifier (rs-soroban-ultrahonk, Flavour::Zk)
  │                                  ├── SanctionsOracle (3-of-5, 7d freshness)
  │                                  └── IssuerRegistry (depth-16 issuer_root)
  └──► NullifierRegistry.consume() + TTL'd ClearancePass
         ▲
         │ 1-line gate in any Soroban contract
DemoRwaPool: gate.require_cleared(&depositor, &env.current_contract_address())
```

---

## Components

| Component | Responsibility |
|---|---|
| `contracts/sanctions-oracle` | Stores committed 256-depth Poseidon2 SMT root (`3-of-5` committee, 7-day freshness, emergency pause). |
| `contracts/issuer-registry` | Approved SEP-12 anchors, Grumpkin public keys, and versioned `issuer_root`. |
| `contracts/noir-verifier` | Verifies Barretenberg 6.1.0 UltraHonk (`Flavour::Zk`) proofs over 160-byte 5-field public inputs. |
| `contracts/nullifier-registry` | Tracks consumed nullifiers in TTL'd temporary storage; whitelists `NulliusGate`. |
| `contracts/nullius-gate` | Single atomic `verify_and_clear` entrypoint + 1-line `require_cleared` consumer gate. |
| `examples/demo-rwa-pool` | Example RWA pool contract gated by `NulliusGate.require_cleared`. |
| `circuit/` | Noir `1.0.0` circuit: Grumpkin Schnorr + depth-16 `IssuerRegistry` + depth-256 Poseidon2 SMT + nullifier. |
| `oracle/` | Go backend: OFAC/EU/UN ingester (with AKA & diacritic handling), BN254 Poseidon2 SMT, `--mode=signer`, Soroban RPC client, and `/sep12/issue` adapter. |
| `sdk/` | TypeScript SDK: pure-TS BN254 Poseidon2, SEP-12 credential + witness fetch, Noir/BB prover wrapper, single-op `NulliusGate` submission. |

---

## Integration — 1-line Soroban Gate & SDK

In any Soroban consumer contract (see [examples/demo-rwa-pool/src/lib.rs](examples/demo-rwa-pool/src/lib.rs)):

```rust
gate.require_cleared(&depositor, &env.current_contract_address());
```

In TypeScript:

```ts
import { Nullius, createNoirJsBackend } from '@nullius/sdk';

const nullius = new Nullius({ oracleUrl, sorobanRpc, networkPassphrase, deployment });
const credential = await nullius.requestCredential({ fullName, primaryId });
const clearance = await nullius.requestClearance(credential, POOL_ID, caller, createNoirJsBackend(circuit));
const txHash = await nullius.submit(clearance, signerKeypair);
const ok = await nullius.confirm(txHash);
```

---

## Quick start

```bash
# 1. Soroban contracts (Protocol 30 / soroban-sdk 30.x + stellar-cli 30.x)
cargo test && stellar contract build

# 2. Noir circuit (Noir 1.0.0)
cd circuit && nargo test && nargo compile && nargo execute

# 3. Go oracle & SEP-12 issuer adapter
cd ../oracle && go test ./... && go run ./cmd/server

# 4. TypeScript SDK
cd ../sdk && npm install && npm run build && npm test

# 5. Deploy all 6 contracts
export DEPLOYER_SECRET=S...
export ORACLE_SIGNERS_JSON='["G...","G...","G..."]'
export VERIFIER_KEY_HEX=...
./scripts/deploy_contracts.sh testnet
```

---

## License

Apache 2.0 — see [LICENSE](LICENSE).
