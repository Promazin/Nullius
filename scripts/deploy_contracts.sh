#!/usr/bin/env bash
# Deploy and wire all 6 Nullius Soroban contracts (Protocol 30 / wasm32v1-none).

set -euo pipefail

NETWORK="${1:-testnet}"
RPC_URL="https://soroban-testnet.stellar.org"
PASSPHRASE="Test SDF Network ; September 2015"
[[ "$NETWORK" == "mainnet" ]] && {
  RPC_URL="https://soroban-mainnet.stellar.org"
  PASSPHRASE="Public Global Stellar Network ; September 2015"
}

: "${DEPLOYER_SECRET:?DEPLOYER_SECRET (S...) is required}"
: "${ORACLE_SIGNERS_JSON:?ORACLE_SIGNERS_JSON (JSON array of >= 3 distinct G... addresses) is required}"
: "${VERIFIER_KEY_HEX:?VERIFIER_KEY_HEX (Barretenberg 6.1.0 VK hex) is required}"

SIGNER_COUNT=$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); assert isinstance(s,list) and len(set(s))>=3, "need >=3 distinct signers"; print(len(s))' "$ORACLE_SIGNERS_JSON")
echo "=== Nullius Deployment ($NETWORK, $SIGNER_COUNT committee signers) ==="

stellar contract build
WASM="target/wasm32v1-none/release"
ARGS=(--source-account "$DEPLOYER_SECRET" --network "$NETWORK" --rpc-url "$RPC_URL" --network-passphrase "$PASSPHRASE")

deploy() {
  local name=$1 wasm=$2
  echo -n "Deploying $name ... "
  local id
  id=$(stellar contract deploy --wasm "$wasm" "${ARGS[@]}" 2>&1 | grep -E '^C[A-Z0-9]{55}$' | head -1)
  [[ -z "$id" ]] && { echo FAILED; exit 1; }
  echo "$id"
}

ADMIN=$(stellar keys address "$DEPLOYER_SECRET" 2>/dev/null || stellar account address --source "$DEPLOYER_SECRET")

ORACLE_ID=$(deploy SanctionsOracle "$WASM/sanctions_oracle.wasm")
ISSUER_ID=$(deploy IssuerRegistry "$WASM/issuer_registry.wasm")
VERIFIER_ID=$(deploy NoirVerifier "$WASM/noir_verifier.wasm")
NULLIFIER_ID=$(deploy NullifierRegistry "$WASM/nullifier_registry.wasm")
GATE_ID=$(deploy NulliusGate "$WASM/nullius_gate.wasm")
DEMO_POOL_ID=$(deploy DemoRwaPool "$WASM/demo_rwa_pool.wasm")

echo "Initialising and wiring contracts..."

stellar contract invoke --id "$ORACLE_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --signers "$ORACLE_SIGNERS_JSON"

stellar contract invoke --id "$ISSUER_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN"

stellar contract invoke --id "$VERIFIER_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --verifier_key "$VERIFIER_KEY_HEX" --sanctions_oracle "$ORACLE_ID" --issuer_registry "$ISSUER_ID"

stellar contract invoke --id "$NULLIFIER_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN"

stellar contract invoke --id "$GATE_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --verifier "$VERIFIER_ID" --nullifier_registry "$NULLIFIER_ID"

stellar contract invoke --id "$NULLIFIER_ID" "${ARGS[@]}" -- \
  register_consumer --consumer "$GATE_ID"

stellar contract invoke --id "$DEMO_POOL_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --nullius_gate "$GATE_ID"

cat > .env.contracts <<EOF
SANCTIONS_ORACLE_CONTRACT_ID=$ORACLE_ID
ISSUER_REGISTRY_CONTRACT_ID=$ISSUER_ID
NOIR_VERIFIER_CONTRACT_ID=$VERIFIER_ID
NULLIFIER_REGISTRY_CONTRACT_ID=$NULLIFIER_ID
NULLIUS_GATE_CONTRACT_ID=$GATE_ID
DEMO_RWA_POOL_CONTRACT_ID=$DEMO_POOL_ID
EOF

echo "=== Done ==="
cat .env.contracts
