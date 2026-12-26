/**
 * On-chain submission — assembles a single Soroban InvokeHostFunction transaction
 * calling NulliusGate.verify_and_clear(caller, consumer, proof, public_inputs).
 */

import {
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  TransactionBuilder,
  rpc,
  xdr,
} from '@stellar/stellar-sdk';

import {
  Clearance,
  NulliusDeployment,
  NulliusError,
  VerificationResult,
} from '../types';

import { hexToBytes } from '../proof/generate';

/**
 * Builds the 4 ScVal arguments for NulliusGate.verify_and_clear():
 *   (caller: Address, consumer: Address, proof: Bytes, public_inputs: PublicInputs)
 *
 * Struct fields in PublicInputs ScMap are ordered alphabetically per Soroban XDR spec:
 *   context, issuer_root, nullifier, proof_expiry, smt_root
 */
export function buildVerifyAndClearArgs(clearance: Clearance): xdr.ScVal[] {
  const proofBytes = Buffer.from(hexToBytes(clearance.proof));
  const smtRootBytes = Buffer.from(hexToBytes(clearance.publicInputs.smtRoot));
  const issuerRootBytes = Buffer.from(hexToBytes(clearance.publicInputs.issuerRoot));
  const nullifierBytes = Buffer.from(hexToBytes(clearance.publicInputs.nullifier));
  const contextBytes = Buffer.from(hexToBytes(clearance.publicInputs.context));
  const expiryU64 = xdr.Uint64.fromString(clearance.publicInputs.proofExpiry.toString());

  const publicInputsVal = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('context'),
      val: xdr.ScVal.scvBytes(contextBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('issuer_root'),
      val: xdr.ScVal.scvBytes(issuerRootBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('nullifier'),
      val: xdr.ScVal.scvBytes(nullifierBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('proof_expiry'),
      val: xdr.ScVal.scvU64(expiryU64),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('smt_root'),
      val: xdr.ScVal.scvBytes(smtRootBytes),
    }),
  ]);

  return [
    new Address(clearance.callerAddress).toScVal(),
    new Address(clearance.scopedTo).toScVal(),
    xdr.ScVal.scvBytes(proofBytes),
    publicInputsVal,
  ];
}

/**
 * Builds the 5 ScVal arguments for NulliusGate.verify_and_clear_agent():
 *   (submitter: Address, agent: Address, consumer: Address, proof: Bytes, public_inputs: PublicInputs)
 */
export function buildVerifyAndClearAgentArgs(
  submitterAddress: string,
  clearance: Clearance,
): xdr.ScVal[] {
  const [, consumerVal, proofVal, piVal] = buildVerifyAndClearArgs(clearance);
  return [
    new Address(submitterAddress).toScVal(),
    new Address(clearance.callerAddress).toScVal(),
    consumerVal,
    proofVal,
    piVal,
  ];
}

/**
 * Submits a delegated AI agent clearance proof to NulliusGate.verify_and_clear_agent().
 */
export async function submitAgentClearance(
  serverUrl: string,
  networkPassphrase: string,
  signerKeypair: Keypair,
  deployment: NulliusDeployment,
  clearance: Clearance,
): Promise<string> {
  const server = new rpc.Server(serverUrl);
  const account = await server.getAccount(signerKeypair.publicKey());
  const gate = new Contract(deployment.nulliusGate);

  const built = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(
      gate.call(
        'verify_and_clear_agent',
        ...buildVerifyAndClearAgentArgs(signerKeypair.publicKey(), clearance),
      ),
    )
    .setTimeout(60)
    .build();

  const prepared = await server.prepareTransaction(built);
  prepared.sign(signerKeypair);

  const resp = await server.sendTransaction(prepared);
  if (resp.status === 'ERROR') {
    throw new NulliusError(
      `agent submission failed: ${JSON.stringify(resp.errorResult ?? '')}`,
      'VERIFICATION_FAILED',
    );
  }
  return resp.hash;
}

/**
 * Submits a clearance proof to NulliusGate.verify_and_clear() in a single
 * atomic Soroban transaction.
 */
export async function submitClearance(
  serverUrl: string,
  networkPassphrase: string,
  signerKeypair: Keypair,
  deployment: NulliusDeployment,
  clearance: Clearance,
): Promise<string> {
  const server = new rpc.Server(serverUrl);
  const account = await server.getAccount(signerKeypair.publicKey());
  const gate = new Contract(deployment.nulliusGate);

  const built = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(gate.call('verify_and_clear', ...buildVerifyAndClearArgs(clearance)))
    .setTimeout(60)
    .build();

  const prepared = await server.prepareTransaction(built);
  prepared.sign(signerKeypair);

  const resp = await server.sendTransaction(prepared);
  if (resp.status === 'ERROR') {
    throw new NulliusError(
      `submission failed: ${JSON.stringify(resp.errorResult ?? '')}`,
      'VERIFICATION_FAILED',
    );
  }
  return resp.hash;
}

/** Confirms whether a submitted clearance transaction succeeded on-chain. */
export async function confirmTransaction(
  serverUrl: string,
  txHash: string,
): Promise<boolean> {
  const server = new rpc.Server(serverUrl);
  const tx = await server.getTransaction(txHash);
  return tx.status === rpc.Api.GetTransactionStatus.SUCCESS;
}

/** Reads the verification result enum value from a verify_proof call result. */
export function parseVerificationResult(resultScv: xdr.ScVal): VerificationResult {
  if (resultScv.switch().name === 'scvVec') {
    const first = resultScv.vec()?.[0];
    if (first && first.switch().name === 'scvSymbol') {
      const sym = first.sym().toString();
      if (
        [
          'Valid',
          'InvalidProof',
          'StaleSMTRoot',
          'InvalidIssuerRoot',
          'ExpiredProof',
          'OraclePaused',
          'IssuerRegistryPaused',
        ].includes(sym)
      ) {
        return sym as VerificationResult;
      }
    }
  }
  if (resultScv.switch().name === 'scvSymbol') {
    const sym = resultScv.sym().toString();
    if (
      [
        'Valid',
        'InvalidProof',
        'StaleSMTRoot',
        'InvalidIssuerRoot',
        'ExpiredProof',
        'OraclePaused',
        'IssuerRegistryPaused',
      ].includes(sym)
    ) {
      return sym as VerificationResult;
    }
  }
  return 'InvalidProof';
}
