/**
 * Shared types for the Nullius SDK.
 */

/** A 32-byte hex string (no 0x prefix, lowercase). */
export type Hex32 = string;

/** Merkle non-membership witness returned by the oracle. */
export interface MerkleWitness {
  /** 256 sibling hashes, leaf -> root. */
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

/** The 5 public inputs to the Nullius attested-identity ZK circuit. */
export interface CircuitPublicInputs {
  smtRoot: Hex32;
  issuerRoot: Hex32;
  nullifier: Hex32;
  context: Hex32;
  proofExpiry: number;
}

/** Consumer contract deployment addresses. */
export interface NulliusDeployment {
  sanctionsOracle: string;
  issuerRegistry: string;
  noirVerifier: string;
  nullifierRegistry: string;
  nulliusGate: string;
}

/** Verification outcome reported by the NoirVerifier contract. */
export type VerificationResult =
  | 'Valid'
  | 'InvalidProof'
  | 'StaleSMTRoot'
  | 'InvalidIssuerRoot'
  | 'ExpiredProof'
  | 'OraclePaused'
  | 'IssuerRegistryPaused';

/** A fully assembled clearance artefact ready for on-chain submission. */
export interface Clearance {
  /** Serialised UltraHonk proof bytes (hex). */
  proof: string;
  publicInputs: CircuitPublicInputs;
  /** The consumer contract this clearance is scoped to. */
  scopedTo: string;
  /** The Stellar account address (G...) that will submit and receive the pass. */
  callerAddress: string;
}

/** Errors thrown by the SDK. */
export class NulliusError extends Error {
  constructor(
    message: string,
    public readonly code:
      | 'SANCTIONED'
      | 'ORACLE_UNREACHABLE'
      | 'ISSUER_UNREACHABLE'
      | 'ROOT_STALE'
      | 'PROOF_GENERATION_FAILED'
      | 'VERIFICATION_FAILED'
      | 'NULLIFIER_CONSUMED'
      | 'MISSING_CREDENTIAL'
      | 'INVALID_ADDRESS'
  ) {
    super(message);
    this.name = 'NulliusError';
  }
}

/**
 * Attested SEP-12 credential returned by the anchor's /sep12/issue endpoint
 * paired with a client-local nullifier secret.
 */
export interface AttestedCredential {
  identityHash: Hex32;
  nullifierSecret: Hex32;
  issuerId: number;
  issuerPkX: Hex32;
  issuerPkY: Hex32;
  credIssuedAt: number;
  credExpiresAt: number;
  credNonce: Hex32;
  sigRX: Hex32;
  sigRY: Hex32;
  sigSLo: Hex32;
  sigSHi: Hex32;
  issuerMerklePath: Hex32[];
  issuerMerkleIndices: boolean[];
  issuerRoot: Hex32;
}

/** Computes the week-scoped context binding for a consumer contract. */
export function weekNumber(now: Date = new Date()): number {
  return Math.floor(now.getTime() / (7 * 24 * 3600 * 1000));
}
