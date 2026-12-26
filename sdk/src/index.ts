export { Nullius } from './client';
export type { NulliusConfig } from './client';

export {
  BN254_FR,
  bigIntToHex32,
  poseidon2Hash,
  poseidon2HashHex,
  poseidon2Permutation,
  strKeyToBigInt,
  strKeyToFieldHex,
} from './proof/poseidon2';

export {
  buildCircuitInputs,
  bytesToHex,
  createNoirJsBackend,
  generateClearance,
  hexToBytes,
  requestAttestedCredential,
  requestWitness,
} from './proof/generate';
export type { ProverBackend } from './proof/generate';

export {
  buildVerifyAndClearArgs,
  confirmTransaction,
  parseVerificationResult,
  submitClearance,
} from './contracts/submit';

export * from './types';
