/**
 * High-level Nullius client matching the attested-identity flow:
 *   1. requestCredential(subject)
 *   2. requestClearance(credential, consumerContractId, callerAddress, prover)
 *   3. submit(clearance, signerKeypair)
 *   4. confirm(txHash)
 */

import { Keypair } from '@stellar/stellar-sdk';
import {
  ProverBackend,
  generateAgentClearance,
  generateClearance,
  requestAttestedCredential,
} from './proof/generate';
import {
  confirmTransaction,
  submitAgentClearance,
  submitClearance,
} from './contracts/submit';
import {
  AttestedCredential,
  Clearance,
  Hex32,
  NulliusDeployment,
  NulliusError,
} from './types';

export interface NulliusConfig {
  oracleUrl: string;
  issuerUrl?: string;
  sorobanRpc: string;
  networkPassphrase: string;
  deployment: NulliusDeployment;
}

export class Nullius {
  private readonly config: NulliusConfig;

  constructor(config: NulliusConfig) {
    this.config = config;
  }

  async requestCredential(subject: {
    fullName: string;
    primaryId: string;
    identityHash?: Hex32;
  }): Promise<AttestedCredential> {
    const issuerBase = this.config.issuerUrl ?? this.config.oracleUrl;
    return requestAttestedCredential(issuerBase, subject);
  }

  /**
   * Generates a client-side ZK non-membership proof scoped to (consumerContractId, callerAddress).
   * Only the identity hash is sent to the oracle; the nullifier secret stays local.
   */
  async requestClearance(
    credential: AttestedCredential,
    consumerContractId: string,
    callerAddress: string,
    prover: ProverBackend,
  ): Promise<Clearance> {
    if (!credential.identityHash || !credential.nullifierSecret || !credential.sigSLo) {
      throw new NulliusError(
        'credential must include identityHash, nullifierSecret, and anchor signature',
        'MISSING_CREDENTIAL',
      );
    }

    const { proof, publicInputs } = await generateClearance(
      this.config.oracleUrl,
      credential,
      consumerContractId,
      callerAddress,
      prover,
    );

    return {
      proof,
      publicInputs,
      scopedTo: consumerContractId,
      callerAddress,
    };
  }

  /**
   * Generates a delegated AI agent ZK clearance proof scoped to (consumerContractId, agentAddress).
   */
  async requestAgentClearance(
    credential: AttestedCredential,
    consumerContractId: string,
    agentAddress: string,
    prover: ProverBackend,
  ): Promise<Clearance> {
    if (!credential.identityHash || !credential.nullifierSecret || !credential.sigSLo) {
      throw new NulliusError(
        'credential must include identityHash, nullifierSecret, and anchor signature',
        'MISSING_CREDENTIAL',
      );
    }

    const { proof, publicInputs } = await generateAgentClearance(
      this.config.oracleUrl,
      credential,
      consumerContractId,
      agentAddress,
      prover,
    );

    return {
      proof,
      publicInputs,
      scopedTo: consumerContractId,
      callerAddress: agentAddress,
    };
  }

  /**
   * Submits a clearance proof to NulliusGate.verify_and_clear() in a single Soroban transaction.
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
   * Submits a delegated AI agent clearance proof to NulliusGate.verify_and_clear_agent().
   */
  async submitAgent(clearance: Clearance, signerKeypair: Keypair): Promise<string> {
    return submitAgentClearance(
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
