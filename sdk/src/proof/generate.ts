/**
 * Proof generation — runs the Nullius Noir circuit entirely client-side.
 *
 * The oracle never sees the nullifier secret. The flow:
 *   1. Request Merkle witness from the oracle (identity hash only).
 *   2. Derive the context for the target consumer contract.
 *   3. Compute the nullifier from the secret and context.
 *   4. Execute the Noir circuit with witness + public inputs.
 *   5. Return proof bytes + public inputs for on-chain submission.
 */

import {
  ClearanceCredential,
  CircuitPublicInputs,
  Hex32,
  MerkleWitness,
  NulliusError,
  ProofRequestResult,
  weekNumber,
} from '../types';

/** Poseidon2 over BN254 — browser build via @aztec/bb.js / noir_js backend. */
async function poseidon2Pair(a: Hex32, b: Hex32): Promise<Hex32> {
  // noir_js exposes the circuit's hash functions; the SDK calls the
  // backend's pedantic Poseidon2 through the compiled witness generator.
  // Implementation delegates to @aztec/bb.js at runtime.
  const { Barretenberg } = await import('@aztec/bb.js');
  const bb = await Barretenberg.new();
  const aBytes = hexToBytes(a);
  const bBytes = hexToBytes(b);
  const out = await bb.poseidon2Hash(new Uint8Array([...aBytes, ...bBytes]));
  return bytesToHex(out);
}

export function hexToBytes(h: string): Uint8Array {
  const clean = h.startsWith('0x') ? h.slice(2) : h;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('');
}

/** Requests a Merkle non-membership witness from the oracle. */
export async function requestWitness(
  oracleBaseUrl: string,
  identityHash: Hex32,
): Promise<ProofRequestResult> {
  let resp: Response;
  try {
    resp = await fetch(`${oracleBaseUrl.replace(/\/$/, '')}/prove`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identityHash }),
    });
  } catch (e) {
    throw new NulliusError(`oracle unreachable: ${e}`, 'ORACLE_UNREACHABLE');
  }

  if (!resp.ok) {
    throw new NulliusError(`oracle returned HTTP ${resp.status}`, 'ORACLE_UNREACHABLE');
  }

  const result = (await resp.json()) as ProofRequestResult;

  if (result.isOnList) {
    throw new NulliusError('identity is on the sanctions list — clearance denied', 'SANCTIONED');
  }

  if (!result.merklePath || !result.smtRoot) {
    throw new NulliusError('oracle returned no witness data', 'PROOF_GENERATION_FAILED');
  }

  return result;
}

/** Builds the circuit input map for noir_js execution. */
export async function buildCircuitInputs(
  credential: ClearanceCredential,
  witness: MerkleWitness,
  smtRoot: Hex32,
  consumerContractAddress: string,
  expiry: number,
): Promise<Record<string, unknown>> {
  // context = Poseidon2(consumer_contract_address_field, week_number)
  const contractField = bytesToHex(hexToBytes(consumerContractAddress)).slice(0, 64);
  const context = await poseidon2Pair(contractField, weekField());

  // nullifier = Poseidon2(nullifier_secret, context)
  const nullifier = await poseidon2Pair(credential.nullifierSecret, context);

  return {
    identity_hash: credential.identityHash,
    nullifier_secret: credential.nullifierSecret,
    merkle_path: witness.path,
    merkle_indices: witness.indices,
    smt_root: smtRoot,
    nullifier,
    context,
    expiry,
  };
}

function weekField(): Hex32 {
  const w = weekNumber();
  return w.toString(16).padStart(64, '0');
}

/**
 * Generates the full clearance artefact for a consumer contract.
 *
 * @param oracleBaseUrl   Oracle /prove endpoint base URL.
 * @param credential      Client-side credential (identity hash + nullifier secret).
 * @param consumerAddress The Soroban contract the clearance is scoped to.
 * @param smtRootOverride Optional root override (defaults to oracle root).
 */
export async function generateClearance(
  oracleBaseUrl: string,
  credential: ClearanceCredential,
  consumerAddress: string,
  smtRootOverride?: Hex32,
): Promise<{
  proof: string;
  publicInputs: CircuitPublicInputs;
}> {
  const result = await requestWitness(oracleBaseUrl, credential.identityHash);
  const smtRoot = smtRootOverride ?? result.smtRoot!;
  const expiry = result.recommendedExpiry ?? Math.floor(Date.now() / 1000) + 7 * 24 * 3600;

  const inputs = await buildCircuitInputs(
    credential,
    { path: result.merklePath!, indices: result.merkleIndices ?? [] },
    smtRoot,
    consumerAddress,
    expiry,
  );

  // Execute the Noir circuit via noir_js.
  // The compiled circuit artifact is loaded from ../circuit/target.
  let proof: string;
  try {
    const { Noir } = await import('@noir-lang/noir_js');
    const circuit = await import('noir_smt_circuit');
    const noir = new Noir(circuit.default);
    const execution = await noir.executeFinalNoirWitness(inputs as never);
    proof = bytesToHex(new Uint8Array(await execution.proof()));
  } catch (e) {
    throw new NulliusError(`circuit execution failed: ${e}`, 'PROOF_GENERATION_FAILED');
  }

  const nullifier = inputs.nullifier as Hex32;
  const context = inputs.context as Hex32;

  return {
    proof,
    publicInputs: { smtRoot, nullifier, context, expiry },
  };
}
