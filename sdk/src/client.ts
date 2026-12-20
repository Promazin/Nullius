/**
 * High-level Nullius client matching the three-call integration API:
 *   1. requestClearance(credential, consumerContractId)
 *   2. submit(clearance, signerKeypair)
 *   3. confirm(txHash)
 */

import { Keypair } from '@stellar/stellar-sdk';
import { generateClearance } from './proof/generate';
import { confirmTransaction, submitClearance } from './contracts/submit';
import {
  Clearance,
  ClearanceCredential,
  NulliusDeployment,
  NulliusError,
} from './types';

export interface NulliusConfig {
  oracleUrl: string;
  sorobanRpc: string;
  networkPassphrase: string;
  deployment: NulliusDeployment;
}

export class Nullius {
  private readonly config: NulliusConfig;

  constructor(config: NulliusConfig) {
    this.config = config;
  }

  /**
   * Generates a client-side ZK non-membership proof scoped to `consumerContractId`.
   * Only the identity hash is sent to the oracle; the nullifier secret stays local.
   */
  async requestClearance(
    credential: ClearanceCredential,
    consumerContractId: string,
  ): Promise<Clearance> {
    if (!credential.identityHash || !credential.nullifierSecret) {
      throw new NulliusError(
        'credential must include identityHash and nullifierSecret',
        'MISSING_CREDENTIAL',
      );
    }

    const { proof, publicInputs } = await generateClearance(
      this.config.oracleUrl,
      credential,
      consumerContractId,
    );

    return {
      proof,
      publicInputs,
      scopedTo: consumerContractId,
    };
  }

  /**
   * Submits a clearance proof and consumes its nullifier in a single Soroban transaction.
   */
  async submit(clearance: Clearance, signerKeypair: Keypair): Promise<string> {
    return submitClearance(
      this.config.sorobanRpc,
      this.config.networkPassphrase,
      signerKeypair,
      this.config.deployment,
      clearance,
    );
  }

  /**
   * Polls Soroban RPC for the outcome of a submitted clearance transaction.
   */
  async confirm(txHash: string): Promise<boolean> {
    return confirmTransaction(this.config.sorobanRpc, txHash);
  }
}
