# Development Setup

## Prerequisites

| Tool | Version | Install |
|---|---|---|
| Rust | ≥ 1.81 | `rustup` |
| wasm32 target | — | `rustup target add wasm32-unknown-unknown` |
| stellar CLI | ≥ 0.9 | `cargo install --locked stellar-cli --features opt` |
| Noir toolchain (nargo) | ≥ 0.36 | `curl -L https://raw.githubusercontent.com/noir-lang/noirup/main/install | bash` |
| Go | 1.23 | go.dev/dl |
| Node.js | ≥ 22 | nvm |
| Docker | — | compose stack |

## 1. Contracts

```bash
cargo test                                     # all three contract suites
cargo build --release --target wasm32-unknown-unknown
```

## 2. Circuit

```bash
cd circuit
nargo check                                     # compile circuit
nargo test                                      # run the 3 circuit tests
nargo prove                                    # generate proof against Prover.toml witness
nargo vk                                       # export the verifier key blob
```

## 3. Oracle backend

```bash
cd oracle
go mod download
go run ./cmd/server
# List ingestion begins immediately; first SMT root computes once OFAC XML is fetched.
# Endpoints: GET /health, GET /root, POST /prove
```

Environment variables:

| Variable | Purpose |
|---|---|
| `LIST_REFRESH_INTERVAL` | ingest cadence (default `24h`) |
| `SIGNER_1_URL` … `SIGNER_5_URL` | committee signer endpoints |
| `SIGNER_1_ADDRESS` … `SIGNER_5_ADDRESS` | committee Stellar addresses |
| `ORACLE_SUBMITTER_SECRET` | key that submits update_root on-chain |
| `SANCTIONS_ORACLE_CONTRACT_ID` | deployed oracle contract |
| `STELLAR_NETWORK_PASSPHRASE` | testnet/mainnet passphrase |

## 4. SDK

```bash
cd sdk
npm install
npm test        # vitest — error path coverage
npm run build
```

## 5. Deploy contracts

```bash
export DEPLOYER_SECRET=S...
./scripts/deploy_contracts.sh testnet
```

## Repository layout

```
Nullius/
├── contracts/
│   ├── sanctions-oracle/     # SMT root storage, 3-of-5 updates, freshness
│   ├── noir-verifier/        # proof verification gate (BN254 host fns)
│   └── nullifier-registry/  # replay prevention with TTL storage
├── circuit/                  # Noir non-membership circuit
├── oracle/                   # Go backend: ingest → SMT → multi-sig → prove
├── sdk/                      # TS SDK: witness fetch → browser proof → submit
├── docs/
└── scripts/
```
