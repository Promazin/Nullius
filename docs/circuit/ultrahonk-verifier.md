# UltraHonk Verifier Port Plan (NoirVerifier)

The `NoirVerifier` contract currently gates on administrative checks
(paused, freshness, root match, expiry) and stubs the final cryptographic
check. This document specifies the production port.

## Host functions available (Protocol 25 / X-Ray)

| Function | Purpose |
|---|---|
| `bn254_g1_add(p1, p2)` | transcript point accumulation |
| `bn254_g1_mul(point, scalar)` | challenge-weighted commitments |
| `bn254_multi_pairing_check(pairs)` | final KZG opening check |
| `poseidon2_hash(inputs)` | Fiat–Shamir transcript sponge |

## Verification algorithm outline

1. Deserialise proof bytes into wire-format commitments (G1 points) and
   polynomial evaluations (field elements).
2. Load the verifier key from persistent storage (set at `init`).
3. Build transcript: append public inputs (serialised via
   `serialise_public_inputs`), then absorb each commitment in wire order.
4. Derive Fiat–Shamir challenges via `poseidon2_hash` sponge rounds.
5. Compute the linearisation commitment using `bn254_g1_add` /
   `bn254_g1_mul` over the challenge-weighted point sequence.
6. Emit the final KZG claim as pairing pairs and verify with
   `bn254_multi_pairing_check`.

## Cost envelope

Nethermind's cost analysis of UltraHonk verification on Stellar
(https://www.nethermind.io/blog/making-noir-verification-cheaper-on-stellar)
places a ~200-constraint circuit within Soroban instruction limits when the
transcript sponge uses the native Poseidon2 host function rather than a
pure-Rust permutation. The Nullius circuit is dominated by 256 Poseidon2
node hashes (circuit-side), but the *verifier* cost scales with the
circuit's arithmetic size, not tree depth, because the tree walk happens
inside the witness, not inside the verifier.

## Porting steps

1. Export the verifier key: `nargo vk` → serialise into the `init` blob.
2. Port `barretenberg/cpp/src/ultra_honk/ultra_verifier.cpp` to Rust,
   replacing each group op with the Soroban host-function equivalent.
3. Cross-check proof acceptance against `nargo verify` for the golden
   witness committed under `circuit/Prover.toml`.
4. Fuzz deserialisation: malformed proof bytes must fail closed, never
   panic the contract instance.
5. Instruction-budget test on testnet; raise `BaseFee` multiplier in the
   oracle submitter if the verify invocation exceeds the default budget.
