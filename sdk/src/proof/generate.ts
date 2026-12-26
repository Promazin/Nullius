/**
 * Proof generation — runs the Nullius attested-identity Noir circuit client-side.
 *
 * The oracle never sees the nullifier secret. The flow:
 *   1. Obtain an anchor-signed AttestedCredential from POST /sep12/issue.
 *   2. Request a Merkle non-membership witness from the oracle (POST /prove).
 *   3. Derive context = Poseidon2(consumer, caller, week_number) and
 *      nullifier = Poseidon2(2, nullifier_secret, context) locally.
 *   4. Execute the Noir circuit + UltraHonk backend (keccakZK) locally.
 *   5. Return proof bytes + 5 public inputs for NulliusGate.verify_and_clear.
 */

import {
  AttestedCredential,
  CircuitPublicInputs,
  Hex32,
  MerkleWitness,
  NulliusError,
  ProofRequestResult,
  weekNumber,
} from '../types';
import {
  bigIntToHex32,
  poseidon2Hash,
  strKeyToBigInt,
} from './poseidon2';

const DOMAIN_NULLIFIER = 2n;
export const DOMAIN_AGENT_CTX = 5n;

export interface ProverBackend {
  prove(circuitInputs: Record<string, unknown>): Promise<Uint8Array>;
}

export function hexToBytes(h: string): Uint8Array {
  const clean = h.startsWith('0x') ? h.slice(2) : h;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(b: Uint8Array): string {
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, '0'))
    .join('');
}

function generateNullifierSecret(): Hex32 {
  const bytes = new Uint8Array(31);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes).padStart(64, '0');
}

/** Requests a SEP-12 anchor-signed credential and pairs it with a local nullifierSecret. */
export async function requestAttestedCredential(
  issuerBaseUrl: string,
  subject: { fullName: string; primaryId: string; identityHash?: Hex32 },
): Promise<AttestedCredential> {
  let resp: Response;
  try {
    resp = await fetch(`${issuerBaseUrl.replace(/\/$/, '')}/sep12/issue`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(subject),
    });
  } catch (e) {
    throw new NulliusError(`issuer unreachable: ${e}`, 'ISSUER_UNREACHABLE');
  }

  if (!resp.ok) {
    throw new NulliusError(`issuer returned HTTP ${resp.status}`, 'ISSUER_UNREACHABLE');
  }

  const data = (await resp.json()) as Omit<AttestedCredential, 'nullifierSecret'>;
  return {
    ...data,
    nullifierSecret: generateNullifierSecret(),
  };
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

function toFieldHex(h: string): string {
  const clean = h.startsWith('0x') ? h.slice(2) : h;
  return '0x' + clean.padStart(64, '0');
}

/** Builds the 21-field Noir circuit input map matching circuit/src/main.nr. */
export function buildCircuitInputs(
  credential: AttestedCredential,
  witness: MerkleWitness,
  smtRoot: Hex32,
  consumerContractAddress: string,
  callerAddress: string,
  proofExpiry: number,
  epochWeek: number = weekNumber(),
  isDelegatedAgent: boolean = false,
): {
  inputs: Record<string, unknown>;
  publicInputs: CircuitPublicInputs;
} {
  const consumerField = strKeyToBigInt(consumerContractAddress);
  const subjectField = strKeyToBigInt(callerAddress);
  const contextVal = isDelegatedAgent
    ? poseidon2Hash([DOMAIN_AGENT_CTX, consumerField, subjectField, BigInt(epochWeek)])
    : poseidon2Hash([consumerField, subjectField, BigInt(epochWeek)]);

  const secretClean = credential.nullifierSecret.startsWith('0x')
    ? credential.nullifierSecret.slice(2)
    : credential.nullifierSecret;
  const nullifierVal = poseidon2Hash([
    DOMAIN_NULLIFIER,
    BigInt('0x' + secretClean),
    contextVal,
  ]);

  const contextHex = bigIntToHex32(contextVal);
  const nullifierHex = bigIntToHex32(nullifierVal);

  const inputs: Record<string, unknown> = {
    identity_hash: toFieldHex(credential.identityHash),
    nullifier_secret: toFieldHex(credential.nullifierSecret),
    issuer_id: toFieldHex(BigInt(credential.issuerId).toString(16)),
    issuer_pk_x: toFieldHex(credential.issuerPkX),
    issuer_pk_y: toFieldHex(credential.issuerPkY),
    cred_issued_at: credential.credIssuedAt,
    cred_expires_at: credential.credExpiresAt,
    cred_nonce: toFieldHex(credential.credNonce),
    sig_r_x: toFieldHex(credential.sigRX),
    sig_r_y: toFieldHex(credential.sigRY),
    sig_s_lo: toFieldHex(credential.sigSLo),
    sig_s_hi: toFieldHex(credential.sigSHi),
    issuer_merkle_path: credential.issuerMerklePath.map(toFieldHex),
    issuer_merkle_indices: credential.issuerMerkleIndices,
    smt_merkle_path: witness.path.map(toFieldHex),
    smt_merkle_indices: witness.indices,
    smt_root: toFieldHex(smtRoot),
    issuer_root: toFieldHex(credential.issuerRoot),
    nullifier: toFieldHex(nullifierHex),
    context: toFieldHex(contextHex),
    proof_expiry: proofExpiry,
  };

  return {
    inputs,
    publicInputs: {
      smtRoot: smtRoot.replace(/^0x/, ''),
      issuerRoot: credential.issuerRoot.replace(/^0x/, ''),
      nullifier: nullifierHex,
      context: contextHex,
      proofExpiry,
    },
  };
}

/**
 * Creates a ProverBackend backed by @noir-lang/noir_js + @aztec/bb.js (UltraHonk keccakZK).
 */
export function createNoirJsBackend(compiledCircuit: unknown): ProverBackend {
  return {
    async prove(circuitInputs: Record<string, unknown>): Promise<Uint8Array> {
      const noirPkg = '@noir-lang/noir_js';
      const bbPkg = '@aztec/bb.js';
      const { Noir } = (await import(noirPkg)) as { Noir: new (c: unknown) => { execute: (i: unknown) => Promise<{ witness: Uint8Array }> } };
      const { UltraHonkBackend } = (await import(bbPkg)) as { UltraHonkBackend: new (b: string) => { generateProof: (w: Uint8Array, o: { keccakZK: boolean }) => Promise<{ proof: Uint8Array }> } };
      const noir = new Noir(compiledCircuit as never);
      const { witness } = await noir.execute(circuitInputs as never);
      const backend = new UltraHonkBackend((compiledCircuit as { bytecode: string }).bytecode);
      const { proof } = await backend.generateProof(witness, { keccakZK: true });
      return proof;
    },
  };
}

/**
 * Builds the 21-field Noir circuit input map scoped to a delegated AI agent wallet (x402 / MPP).
 */
export function buildAgentCircuitInputs(
  credential: AttestedCredential,
  witness: MerkleWitness,
  smtRoot: Hex32,
  consumerContractAddress: string,
  agentAddress: string,
  proofExpiry: number,
  epochWeek: number = weekNumber(),
): {
  inputs: Record<string, unknown>;
  publicInputs: CircuitPublicInputs;
} {
  return buildCircuitInputs(
    credential,
    witness,
    smtRoot,
    consumerContractAddress,
    agentAddress,
    proofExpiry,
    epochWeek,
    true,
  );
}

/**
 * Generates the full clearance artefact for a consumer contract + caller (or delegated agent).
 */
export async function generateClearance(
  oracleBaseUrl: string,
  credential: AttestedCredential,
  consumerAddress: string,
  callerAddress: string,
  prover: ProverBackend,
  smtRootOverride?: Hex32,
  isDelegatedAgent: boolean = false,
): Promise<{
  proof: string;
  publicInputs: CircuitPublicInputs;
}> {
  const result = await requestWitness(oracleBaseUrl, credential.identityHash);
  const smtRoot = smtRootOverride ?? result.smtRoot!;
  const maxExpiry = credential.credExpiresAt;
  const recommended = result.recommendedExpiry ?? Math.floor(Date.now() / 1000) + 7 * 24 * 3600;
  const proofExpiry = Math.min(recommended, maxExpiry);

  const { inputs, publicInputs } = buildCircuitInputs(
    credential,
    { path: result.merklePath!, indices: result.merkleIndices ?? [] },
    smtRoot,
    consumerAddress,
    callerAddress,
    proofExpiry,
    weekNumber(),
    isDelegatedAgent,
  );

  let proofBytes: Uint8Array;
  try {
    proofBytes = await prover.prove(inputs);
  } catch (e) {
    throw new NulliusError(`circuit execution failed: ${e}`, 'PROOF_GENERATION_FAILED');
  }

  return {
    proof: bytesToHex(proofBytes),
    publicInputs,
  };
}

/** Generates a delegated AI agent clearance artefact (x402 / MPP). */
export async function generateAgentClearance(
  oracleBaseUrl: string,
  credential: AttestedCredential,
  consumerAddress: string,
  agentAddress: string,
  prover: ProverBackend,
  smtRootOverride?: Hex32,
): Promise<{
  proof: string;
  publicInputs: CircuitPublicInputs;
}> {
  return generateClearance(
    oracleBaseUrl,
    credential,
    consumerAddress,
    agentAddress,
    prover,
    smtRootOverride,
    true,
  );
}
