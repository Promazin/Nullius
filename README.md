# Nullius

**Attested-identity zero-knowledge sanctions clearance for Stellar Soroban.**

Nullius lets any Soroban protocol — **tokenized RWAs, SEP-41 stablecoins, DEXs, lending pools, and `x402`/`MPP` AI agent wallets** — enforce OFAC SDN, EU Consolidated, and UN sanctions compliance without collecting personal data on-chain or maintaining rigid address allowlists.

A user obtains a one-time **SEP-12 anchor-signed credential** (Grumpkin Poseidon2-Schnorr), fetches a sanctions non-membership witness, and generates a client-side **UltraHonk ZK proof** proving:

1. Their identity was attested by an active regulated anchor in `IssuerRegistry`.
2. Their attested identity is **absent** from the committed `SanctionsOracle` Poseidon2 Sparse Merkle Tree (depth 256).
3. Their credential is unexpired and bound to a context-scoped nullifier.

On-chain, `NulliusGate` enforces **native Soroban Protocol 30 BN254 Poseidon2 context binding**, verifies the proof via `NethermindEth/rs-soroban-ultrahonk` (`Flavour::Zk`), consumes the nullifier, and issues a TTL-bounded `ClearancePass` in a **single atomic Soroban transaction**.

---

## Why Nullius for Stellar

Regulated finance on Stellar — $5B+ in tokenized treasuries and funds, regulated stablecoins, Confidential Tokens, and autonomous `x402`/`MPP` agent payments — faces a false choice:

1. **Static address allowlists** break composability with AMMs, lending markets, and bridges, and leak user graphs.
2. **Per-protocol KYC** creates redundant PII honeypots at every counterparty.

Nullius provides a **reusable negative-proof primitive**: prove *"a regulated anchor verified this identity, and that identity is not on OFAC/EU/UN sanctions lists"* — once per week, per protocol, with zero PII on-chain.

---

## Architecture

```text
SEP-12 Anchor (/sep12/issue)              OFAC / EU / UN XML Feeds
  │ signs Grumpkin Schnorr credential       │ Latin transliteration + token sort
  │ over attested identity_hash             │ primary names + AKAs + doc IDs
  ▼                                         ▼
User Wallet / Browser SDK                 Go Oracle (--mode=coordinator|signer)
  │ fetches SMT witness (POST /prove)       │ BN254 Poseidon2 SMT (depth 256)
  │ derives context + nullifier locally     │ 3-of-5 Ed25519 committee quorum
  │ generates UltraHonk proof (keccakZK)    │ publishes smt_root via Soroban RPC
  ▼                                         ▼
NulliusGate (Soroban, Protocol 30) ◄───── SanctionsOracle + IssuerRegistry
  │ 1. Verifies context via native BN254 Poseidon2 host fn
  │ 2. NoirVerifier (rs-soroban-ultrahonk, Flavour::Zk)
  │ 3. NullifierRegistry.consume() + TTL'd ClearancePass
  │
  ├──► verify_and_clear()       (human / Smart Account clearance)
  └──► verify_and_clear_agent() (delegated AI agent wallet clearance)
         ▲
         │ 1-line gate in any Soroban contract
DemoRwaPool / RwaCompliantToken (SEP-41)
```

---

## Components

| Component | Path | Responsibility |
|---|---|---|
| `SanctionsOracle` | [contracts/sanctions-oracle](file:///home/escelit/Desktop/Promazin/Nullius/contracts/sanctions-oracle/src/lib.rs) | Stores committed depth-256 Poseidon2 SMT root (`3-of-5` committee, 7-day freshness gate, emergency pause). |
| `IssuerRegistry` | [contracts/issuer-registry](file:///home/escelit/Desktop/Promazin/Nullius/contracts/issuer-registry/src/lib.rs) | Approved SEP-12 anchors, Grumpkin public keys, and versioned depth-16 `issuer_root`. |
| `NoirVerifier` | [contracts/noir-verifier](file:///home/escelit/Desktop/Promazin/Nullius/contracts/noir-verifier/src/lib.rs) | Verifies Barretenberg `6.1.0` UltraHonk (`Flavour::Zk`) proofs over 160-byte 5-field public inputs. |
| `NullifierRegistry` | [contracts/nullifier-registry](file:///home/escelit/Desktop/Promazin/Nullius/contracts/nullifier-registry/src/lib.rs) | Tracks consumed nullifiers in TTL'd temporary storage (~2 weeks); whitelists `NulliusGate`. |
| `NulliusGate` | [contracts/nullius-gate](file:///home/escelit/Desktop/Promazin/Nullius/contracts/nullius-gate/src/lib.rs) | Enforces native BN254 Poseidon2 `context` binding, verifies proof + consumes nullifier atomically, and issues `ClearancePass` (human & delegated AI agent). |
| `DemoRwaPool` | [examples/demo-rwa-pool](file:///home/escelit/Desktop/Promazin/Nullius/examples/demo-rwa-pool/src/lib.rs) | Example RWA pool contract gated by `gate.require_cleared(...)`. |
| `RwaCompliantToken` | [examples/rwa-compliant-token](file:///home/escelit/Desktop/Promazin/Nullius/examples/rwa-compliant-token/src/lib.rs) | SEP-41 fungible token enforcing Nullius clearance on `mint`, `transfer`, and `transfer_from`, with configurable `allow_agents` policy. |
| Noir Circuit | [circuit/src/main.nr](file:///home/escelit/Desktop/Promazin/Nullius/circuit/src/main.nr) | Noir `1.0.0` 5-constraint circuit: Grumpkin Schnorr + depth-16 `IssuerRegistry` + credential window + depth-256 Poseidon2 SMT + nullifier. |
| Go Oracle | [oracle/cmd/server/main.go](file:///home/escelit/Desktop/Promazin/Nullius/oracle/cmd/server/main.go) | OFAC/EU/UN ingester (diacritic transliteration + AKAs), BN254 Poseidon2 SMT, `--mode=signer`, Soroban RPC client, and `/sep12/issue` adapter. |
| TypeScript SDK | [sdk/src/client.ts](file:///home/escelit/Desktop/Promazin/Nullius/sdk/src/client.ts) | Pure-TS BN254 Poseidon2, SEP-12 credential + witness fetch, Noir/BB prover wrapper, and single-op `NulliusGate` submission (human & agent). |

---

## Integration

### 1. Consumer Contract (1-line Soroban Gate)

```rust
// Inside any Soroban contract (DEX swap, lending deposit, RWA pool):
gate.require_cleared(&caller, &env.current_contract_address());
```

For regulated SEP-41 assets that also want policy control over delegated AI agent wallets (`x402`/`MPP`), see [examples/rwa-compliant-token/src/lib.rs](file:///home/escelit/Desktop/Promazin/Nullius/examples/rwa-compliant-token/src/lib.rs):

```rust
gate.require_cleared(party, &this);
if !Self::allow_agents(env.clone()) && gate.is_delegated_agent(party, &this) {
    panic!("rwa: delegated agents disabled");
}
```

### 2. TypeScript SDK — Human Clearance

```ts
import { Nullius, createNoirJsBackend } from '@nullius/sdk';

const nullius = new Nullius({ oracleUrl, sorobanRpc, networkPassphrase, deployment });
const prover = createNoirJsBackend(compiledCircuit);

// 1. One-time SEP-12 anchor credential (stored locally in wallet)
const credential = await nullius.requestCredential({ fullName, primaryId });

// 2. Client-side UltraHonk ZK proof scoped to (TOKEN_ID, userAddress, currentWeek)
const clearance = await nullius.requestClearance(credential, TOKEN_ID, userAddress, prover);

// 3. Single atomic Soroban tx: NulliusGate.verify_and_clear()
const txHash = await nullius.submit(clearance, userKeypair);
const ok = await nullius.confirm(txHash);
```

### 3. TypeScript SDK — Delegated AI Agent Clearance (`x402` / `MPP`)

A KYC'd human or treasury can issue a clearance pass directly to an autonomous agent's Stellar wallet, submitted by any relayer or Smart Account without linking the principal's wallet on-chain:

```ts
const agentClearance = await nullius.requestAgentClearance(
  credential,
  POOL_ID,
  agentAddress,
  prover,
);
const txHash = await nullius.submitAgent(agentClearance, relayerKeypair);
```

---

## Trust & Security Model

| Assumption | Holder | Mitigation |
|---|---|---|
| Identity attestation | Approved SEP-12 anchors | `IssuerRegistry` anchor allowlist; Grumpkin Schnorr signature verified in-circuit; anchor identity hidden behind `issuer_root` |
| Sanctions list correctness | Oracle committee | `3-of-5` Ed25519 committee quorum; deterministic transliteration + token-sorted canonicalisation + AKA expansion |
| Nullifier secrecy | User wallet only | `nullifier_secret` never leaves the browser; proofs generated locally with `Flavour::Zk` (witness-hiding) |
| Context & replay safety | `NulliusGate` + `NullifierRegistry` | On-chain native BN254 Poseidon2 `context` check + domain-separated `DOMAIN_AGENT_CTX = 5` + TTL'd nullifier consumption |
| Proof soundness | UltraHonk / BN254 | Audited `NethermindEth/rs-soroban-ultrahonk` (`Flavour::Zk`, universal SRS) |
| Root freshness | `NoirVerifier` | `SanctionsOracle.is_root_fresh()` rejects proofs if root age exceeds 7 days |

**Documented scope boundaries:**
* **OFAC 50 Percent Rule:** Beneficial-ownership graph resolution for unlisted subsidiaries is out of scope of public XML list ingestion.
* **National lists beyond OFAC/EU/UN:** Additional lists can be added to the ingester without changing the circuit or contracts.

---

## Quick Start

```bash
# 1. Soroban contracts (Rust >= 1.92, stellar-cli >= 30.0.0, target wasm32v1-none)
cargo test && stellar contract build

# 2. Noir circuit (Noir 1.0.0)
cd circuit && nargo test && nargo compile && nargo execute

# 3. Go oracle & SEP-12 issuer adapter
cd ../oracle && go test ./... && go run ./cmd/server

# 4. TypeScript SDK
cd ../sdk && npm install && npm run build && npm test

# 5. Deploy & wire all 6 contracts
export DEPLOYER_SECRET=S...
export ORACLE_SIGNERS_JSON='["G...","G...","G..."]'
export VERIFIER_KEY_HEX=...
./scripts/deploy_contracts.sh testnet
```

---

## Documentation

* [Architecture Overview & Cryptographic Spec](file:///home/escelit/Desktop/Promazin/Nullius/docs/architecture/overview.md)
* [UltraHonk Verifier (`NoirVerifier`)](file:///home/escelit/Desktop/Promazin/Nullius/docs/circuit/ultrahonk-verifier.md)
* [Development Setup & Operator Guide](file:///home/escelit/Desktop/Promazin/Nullius/docs/guides/development-setup.md)
* [Security Policy](file:///home/escelit/Desktop/Promazin/Nullius/SECURITY.md) & [Contributing](file:///home/escelit/Desktop/Promazin/Nullius/CONTRIBUTING.md)

## License

Apache 2.0 — see [LICENSE](file:///home/escelit/Desktop/Promazin/Nullius/LICENSE).
