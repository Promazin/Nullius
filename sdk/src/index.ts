/**
 * @nullius/sdk — ZK sanctions clearance for Stellar Soroban.
 *
 * Three-call integration for consumer contracts:
 *
 *   import { Nullius } from '@nullius/sdk';
 *
 *   const nullius = new Nullius({
 *     oracleUrl: 'https://oracle.nullius.dev',
 *     sorobanRpc: 'https://soroban-testnet.stellar.org',
 *     networkPassphrase: 'Test SDF Network ; September 2015',
 *     deployment: {
 *       sanctionsOracle: 'C...', noirVerifier: 'C...', nullifierRegistry: 'C...',
 *     },
 *   });
 *
 *   // 1. User requests clearance scoped to your contract.
 *   const clearance = await nullius.requestClearance(credential, MY_CONTRACT_ID);
 *
 *   // 2. Submit the proof on-chain (atomic verify + nullifier consume).
 *   const txHash = await nullius.submit(clearance, signerKeypair);
 *
 *   // 3. Read the verification result.
 *   const ok = await nullius.confirm(txHash);
 */

export { Nullius } from './client';
export type { NulliusConfig } from './client';

export {
  generateClearance,
  requestWitness,
  buildCircuitInputs,
  hexToBytes,
  bytesToHex,
} from './proof/generate';

export {
  submitClearance,
  confirmTransaction,
  parseVerificationResult,
} from './contracts/submit';

export * from './types';
