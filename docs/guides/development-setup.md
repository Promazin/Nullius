# Development Setup & Operator Guide

## Prerequisites

| Tool | Required Version | Install / Notes |
|---|---|---|
| Rust | `>= 1.92.0` | `rustup update stable` |
| Soroban WASM target | `wasm32v1-none` | `rustup target add wasm32v1-none` |
| Stellar CLI | `>= 30.0.0` | `cargo install --locked stellar-cli@30.0.1` |
| Noir (`nargo`) | `1.0.0` | `noirup -v 1.0.0` (pinned to match `rs-soroban-ultrahonk`) |
| Barretenberg (`bb`) | `6.1.0` | `bbup -v 6.1.0` (native binary requires AVX-512; use `@aztec/bb.js` on AVX2-only CPUs) |
| Go | `>= 1.22` | `go.dev/dl` |
| Node.js | `>= 22` | `nvm install 22` |

---

## 1. Soroban Contracts (`contracts/` & `examples/`)

Run all 7 workspace crate test suites (including native Soroban Protocol 30 Poseidon2 tests, real `Flavour::Zk` UltraHonk verification, `NulliusGate` human + agent delegation tests, `DemoRwaPool`, and `RwaCompliantToken`):

```bash
cargo test
```

Build and optimize all 7 contracts to `target/wasm32v1-none/release/*.wasm` (note: `soroban-sdk 30.x` requires building with `stellar contract build`, not raw `cargo build`):

```bash
stellar contract build
```

---

## 2. Noir Circuit (`circuit/`)

```bash
cd circuit
nargo test      # runs all 10 unit + negative security tests
nargo compile   # compiles circuit to target/nullius.json
nargo execute   # solves witness against Prover.toml -> target/nullius.gz
```

If your CPU supports AVX-512 and you have native `bb 6.1.0` installed, you can generate the circuit verification key and `keccakZK` proof directly:

```bash
bb write_vk -b target/nullius.json -o target --oracle_hash keccak
bb prove -b target/nullius.json -w target/nullius.gz -k target/vk -o target --oracle_hash keccak
```

On AVX2-only CPUs without AVX-512, use `@aztec/bb.js` via `createNoirJsBackend(compiledCircuit)` in the TypeScript SDK.

---

## 3. Go Oracle & SEP-12 Issuer Adapter (`oracle/`)

Run all Go unit tests (`ingester`, `issuer`, `publisher`, `smt`, `stellar`):

```bash
cd oracle
go test -v ./...
```

Start the coordinator (ingests OFAC/EU/UN lists, builds Poseidon2 SMT, serves `/prove`, `/root`, `/sep12/issue`, `/issuer/root`):

```bash
go run ./cmd/server --mode=coordinator
```

Start a committee signer node (`POST /sign`):

```bash
SIGNER_SEED_SECRET=S... PORT=8091 go run ./cmd/server --mode=signer
```

### Environment Variables

| Variable | Mode | Purpose |
|---|---|---|
| `PORT` | Both | HTTP listen port (default `8090`) |
| `NULLIUS_MODE` | Both | `coordinator` (default) or `signer` |
| `LIST_REFRESH_INTERVAL` | Both | Sanctions XML ingest interval (default `24h`) |
| `SIGNER_SEED_SECRET` | `signer` | Stellar `S...` Ed25519 seed for committee signing |
| `SIGNER_1_URL` … `SIGNER_5_URL` | `coordinator` | Committee signer base URLs |
| `SIGNER_1_ADDRESS` … `SIGNER_5_ADDRESS` | `coordinator` | Expected `G...` Stellar addresses of signers |
| `SANCTIONS_ORACLE_CONTRACT_ID` | `coordinator` | Deployed `SanctionsOracle` `C...` ID (optional in local dev) |
| `ORACLE_SUBMITTER_SECRET` | `coordinator` | Stellar `S...` key submitting `update_root` |
| `SOROBAN_RPC_URL` | `coordinator` | Soroban RPC URL (default testnet) |
| `STELLAR_NETWORK_PASSPHRASE` | `coordinator` | Network passphrase |
| `ISSUER_SK_HEX` | `coordinator` | Grumpkin secret key hex for `/sep12/issue` (dev default `07`) |

---

## 4. TypeScript SDK (`sdk/`)

```bash
cd sdk
npm install
npm run build   # compiles src/ -> dist/ via tsc
npm test        # runs vitest (Poseidon2 parity, StrKey, circuit inputs, ScVal encoding)
```

---

## 5. Deploy & Wire All 6 Contracts

`scripts/deploy_contracts.sh` builds all contracts, validates that `ORACLE_SIGNERS_JSON` contains at least 3 distinct signer addresses, deploys all 6 contracts, wires `NullifierRegistry` to `NulliusGate`, and writes `.env.contracts`:

```bash
export DEPLOYER_SECRET=S...
export ORACLE_SIGNERS_JSON='["G...","G...","G..."]'
export VERIFIER_KEY_HEX=...   # hex-encoded 1,888-byte Barretenberg 6.1.0 VK
./scripts/deploy_contracts.sh testnet
```

---

## Repository Layout

```text
Nullius/
├── contracts/
│   ├── sanctions-oracle/     # Depth-256 SMT root, 3-of-5 committee, 7d freshness
│   ├── issuer-registry/      # Approved SEP-12 anchors & depth-16 issuer_root
│   ├── noir-verifier/        # UltraHonk (Flavour::Zk) via rs-soroban-ultrahonk
│   ├── nullifier-registry/   # Replay prevention in TTL'd temporary storage
│   └── nullius-gate/         # Native BN254 Poseidon2 context check + human & agent passes
├── examples/
│   ├── demo-rwa-pool/        # Minimal 1-line require_cleared RWA pool consumer
│   └── rwa-compliant-token/  # SEP-41 RWA token with NulliusGate + allow_agents policy
├── circuit/                  # Noir 1.0.0 circuit (Grumpkin Schnorr + Issuer + SMT + Nullifier)
├── oracle/                   # Go backend (ingester, Poseidon2 SMT, issuer, multisig, Soroban RPC)
├── sdk/                      # TypeScript SDK (Poseidon2, witness, prover, NulliusGate submit)
├── docs/                     # Architecture, verifier, and developer guides
└── scripts/                  # Protocol 30 deployment script
```
