# Nullius

**Prove no claim attaches — without revealing who you are.**

A protocol-level sanctions clearance primitive for Stellar Soroban. A user
generates a zero-knowledge proof that their identity is **not present** in
the committed OFAC SDN / EU / UN sanctions lists. Any Soroban contract —
DEX, stablecoin, RWA pool — verifies that proof with a single gate. No
personal data touches the chain. No positive KYC. No identity disclosure.

Nullius is Latin: *of nobody; belonging to no one* — the same root as the
cryptographic nullifier at the core of the design.

---

## The problem

Compliant DeFi today forces a choice between two failures:

1. **Blanket address screening** — protocols block or freeze addresses
   flagged by chain-analytics vendors. It is reactive, list-driven, and
   produces false positives that strand legitimate users' funds.
2. **Full KYC onboarding** — users hand passports to every protocol,
   surrendering privacy to each counterparty and creating honeypots of
   PII.

The missing primitive is the **negative proof**: a cryptographic statement
that *this identity is absent from the sanctions set* — provable, verifiable
on-chain by any contract, and revealing nothing else. zkKYC systems prove
positive attributes ("this user is verified"). Nullius proves the negative
case, which is what a DEX swap gate, a stablecoin transfer hook, and an RWA
pool actually need.

Stellar's Protocol 25 (X-Ray, January 2026) shipped native BN254 curve
operations and Poseidon2 hashing to Soroban. That is what makes on-chain
UltraHonk verification economically viable here.

---

## How it works

```
OFAC / EU / UN XML lists
        │  (ingested daily, canonicalised, hashed)
        ▼
Poseidon2 Sparse Merkle Tree (256 depth, ~17,500 leaves)
        │  root published on-chain by 3-of-5 oracle committee
        ▼
SanctionsOracle contract ── current root, version, freshness gate
        ▲
        │ verify (ZK proof of EMPTY leaf at identity position)
NoirVerifier contract ── BN254 host functions, UltraHonk check
        ▲
        │ atomic tx: verify + consume
NullifierRegistry ── replay prevention, consumer whitelist
        ▲
        │ three-line gate in any consumer contract
DEX / stablecoin / RWA pool
```

**The user experience**: the wallet fetches a Merkle witness from the oracle
(identity hash only), runs the Noir circuit **in the browser**, and submits
one Soroban transaction that verifies the proof and consumes the nullifier
atomically. The oracle never sees the nullifier secret; the chain never
sees the identity.

---

## Components

| Component | Responsibility |
|---|---|
| `contracts/sanctions-oracle` | Stores the committed SMT root. 3-of-5 committee updates. 7-day freshness gate. Emergency pause. |
| `contracts/noir-verifier` | Verifies UltraHonk proofs via Protocol 25 BN254 host functions, with pre-flight root/expiry/pause gates. |
| `contracts/nullifier-registry` | Tracks consumed nullifiers in TTL'd temporary storage; whitelists consumer contracts. |
| `circuit/` | Noir circuit: 256-level Poseidon2 SMT non-membership + nullifier binding + identity commitment. |
| `oracle/` | Go backend: list ingestion, canonical hashing, SMT construction, committee signing coordination, witness-serving `/prove` endpoint, on-chain root submission. |
| `sdk/` | TypeScript SDK: witness fetch, browser-local proof generation, atomic verify+consume transaction builder. |

---

## Integration — three calls

```ts
import { Nullius } from '@nullius/sdk';

const nullius = new Nullius({ oracleUrl, sorobanRpc, networkPassphrase, deployment });

// user-side: clearance scoped to your contract address
const clearance = await nullius.requestClearance(credential, MY_CONTRACT_ID);

// protocol-side: one atomic transaction
const txHash = await nullius.submit(clearance, signerKeypair);
const ok = await nullius.confirm(txHash);
```

Or directly in a Soroban contract:

```rust
let res = noir_verifier.verify_proof(&proof, &public_inputs);
if res != VerificationResult::Valid { panic!("clearance rejected"); }
nullifier_registry.consume(&public_inputs.nullifier, &env.current_contract_address());
```

---

## Trust model

| Assumption | Holder | Mitigation |
|---|---|---|
| List correctness | Oracle committee | Five independent signers must compute identical roots; 3 required on-chain |
| Identity↔hash mapping | Oracle operators | Deterministic canonicalisation, committee-verified; transparency report |
| Nullifier secrecy | User only | Secret never transmitted; proofs generated browser-side |
| Proof soundness | UltraHonk over BN254 | Universal SRS — no circuit-specific ceremony |
| Root freshness | Consumer contracts | `is_root_fresh()` halts consumers if the root exceeds 7 days |
| Replay | NullifierRegistry | Context = Poseidon(contract, week) + consumer whitelist + TTL storage |

**Out of scope**: the OFAC 50 Percent Rule (blocked-by-ownership entities
absent from the list — requires beneficial-ownership graph analysis) and
full national-list coverage beyond OFAC/EU/UN. Both are documented
deployment caveats, not silent gaps.

---

## Quick start

```bash
cargo test && cargo build --release --target wasm32-unknown-unknown   # contracts

cd circuit && nargo check && nargo test                               # circuit

cd ../oracle && go run ./cmd/server                                    # oracle (fetches lists, serves /prove)

cd ../sdk && npm install && npm test                                   # SDK

export DEPLOYER_SECRET=S...
./scripts/deploy_contracts.sh testnet                                  # deploy + wire verifier
```

Full setup: [docs/guides/development-setup.md](docs/guides/development-setup.md).
Verifier port plan: [docs/circuit/ultrahonk-verifier.md](docs/circuit/ultrahonk-verifier.md).
Architecture detail: [docs/architecture/overview.md](docs/architecture/overview.md).

---

## Contributing / Security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Circuit, root-update, and nullifier changes require two approvals plus a
cryptographic rationale note.

## License

Apache 2.0 — see [LICENSE](LICENSE).
