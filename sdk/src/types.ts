/**
 * Shared types for the Nullius SDK.
 */

/** A 32-byte hex string (no 0x prefix, lowercase). */
export type Hex32 = string;

/** Merkle non-membership witness returned by the oracle. */
export interface MerkleWitness {
  /** 256 sibling hashes, leaf → root. */
  path: Hex32[];
  /** 256 direction bits; true = current node is the right child. */
  indices: boolean[];
}

/** Proof request result from the oracle /prove endpoint. */
export interface ProofRequestResult {
  isOnList: boolean;
  merklePath?: Hex32[];
  merkleIndices?: boolean[];
  smtRoot?: Hex32;
  listVersion?: number;
  recommendedExpiry?: number;
}

/** The circuit's public inputs, in submission order. */
export interface CircuitPublicInputs {
  smtRoot: Hex32;
  nullifier: Hex32;
  context: Hex32;
  expiry: number;
}

/** Consumer contract deployment addresses. */
export interface NulliusDeployment {
  sanctionsOracle: string;
  noirVerifier: string;
  nullifierRegistry: string;
}

/** Verification outcome reported by the NoirVerifier contract. */
export type VerificationResult =
  | 'Valid'
  | 'InvalidProof'
  | 'StaleSMTRoot'
  | 'ExpiredProof'
  | 'OraclePaused';

/** A fully assembled clearance artefact ready for on-chain submission. */
export interface Clearance {
  /** Serialised UltraHonk proof bytes (base64). */
  proof: string;
  publicInputs: CircuitPublicInputs;
  /** The consumer contract this clearance is scoped to. */
  scopedTo: string;
}

/** Errors thrown by the SDK. */
export class NulliusError extends Error {
  constructor(
    message: string,
    public readonly code:
      | 'SANCTIONED'
      | 'ORACLE_UNREACHABLE'
      | 'ROOT_STALE'
      | 'PROOF_GENERATION_FAILED'
      | 'VERIFICATION_FAILED'
      | 'NULLIFIER_CONSUMED'
      | 'MISSING_CREDENTIAL'
  ) {
    super(message);
    this.name = 'NulliusError';
  }
}

/** Client-side credential material. Never leaves the browser. */
export interface ClearanceCredential {
  /** SHA-256(normalised_name || primary_identifier) — the identity hash. */
  identityHash: Hex32;
  /** Random 32-byte secret (hex). Used for nullifier derivation. */
  nullifierSecret: Hex32;
}

/** Computes the week-scoped context binding for a consumer contract. */
export function weekNumber(now: Date = new Date()): number {
  return Math.floor(now.getTime() / (7 * 24 * 3600 * 1000));
}
