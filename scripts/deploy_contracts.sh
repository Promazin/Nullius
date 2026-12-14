#!/usr/bin/env bash
# Deploy the three Nullius Soroban contracts and wire the verifier to the oracle.

set -euo pipefail

NETWORK="${1:-testnet}"
RPC_URL="https://soroban-testnet.stellar.org"
PASSPHRASE="Test SDF Network ; September 2015"
[[ "$NETWORK" == "mainnet" ]] && {
  RPC_URL="https://soroban-mainnet.stellar.org"
  PASSPHRASE="Public Global Stellar Network ; September 2015"
}

[[ -z "${DEPLOYER_SECRET:-}" ]] && { echo "ERROR: DEPLOYER_SECRET required"; exit 1; }

echo "=== Nullius Deployment ($NETWORK) ==="

cargo build --release --target wasm32-unknown-unknown 2>&1 | tail -3
WASM="target/wasm32-unknown-unknown/release"
ARGS=(--source-account "$DEPLOYER_SECRET" --network "$NETWORK" --rpc-url "$RPC_URL" --network-passphrase "$PASSPHRASE")

deploy() {
  local name=$1 wasm=$2
  echo -n "Deploying $name … "
  local id
  id=$(stellar contract deploy --wasm "$wasm" "${ARGS[@]}" 2>&1 | grep -E '^C[A-Z0-9]{55}$' | head -1)
  [[ -z "$id" ]] && { echo FAILED; exit 1; }
  echo "$id"
}

ADMIN=$(stellar account address --source "$DEPLOYER_SECRET")

ORACLE_ID=$(deploy SanctionsOracle "$WASM/sanctions_oracle.wasm")
VERIFIER_ID=$(deploy NoirVerifier "$WASM/noir_verifier.wasm")
NULLIFIER_ID=$(deploy NullifierRegistry "$WASM/nullifier_registry.wasm")

echo "Initialising contracts…"

# SanctionsOracle: admin + placeholder signer set (rotate via committee ceremony)
stellar contract invoke --id "$ORACLE_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --signers "[\"$ADMIN\"]"

# NoirVerifier: verifier key blob exported by `nargo vk`, hex-encoded
VK_HEX="${VERIFIER_KEY_HEX:?Run 'cd circuit && nargo vk' and export VERIFIER_KEY_HEX}"
stellar contract invoke --id "$VERIFIER_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN" --verifier_key "$VK_HEX" --sanctions_oracle "$ORACLE_ID"

stellar contract invoke --id "$NULLIFIER_ID" "${ARGS[@]}" -- \
  init --admin "$ADMIN"

# Register the demo consumer as authorised to consume nullifiers
if [[ -n "${CONSUMER_CONTRACT_ID:-}" ]]; then
  stellar contract invoke --id "$NULLIFIER_ID" "${ARGS[@]}" -- \
    register_consumer --consumer "$CONSUMER_CONTRACT_ID"
fi

cat > .env.contracts <<EOF
SANCTIONS_ORACLE_CONTRACT_ID=$ORACLE_ID
NOIR_VERIFIER_CONTRACT_ID=$VERIFIER_ID
NULLIFIER_REGISTRY_CONTRACT_ID=$NULLIFIER_ID
EOF

echo "=== Done ==="; cat .env.contracts
