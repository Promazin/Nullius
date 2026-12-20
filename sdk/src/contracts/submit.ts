/**
 * On-chain submission — assembles the Soroban transaction that verifies
 * a clearance proof and consumes its nullifier against a consumer contract.
 */

import {
  Address,
  BASE_FEE,
  Keypair,
  Operation,
  StrKey,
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

/** Builds the ScVals for NoirVerifier.verify_proof(). */
function buildVerifierArgs(clearance: Clearance): xdr.ScVal[] {
  const proofBytes = Buffer.from(clearance.proof, 'hex');
  const rootBytes = Buffer.from(hexToBytes(clearance.publicInputs.smtRoot));
  const nullifierBytes = Buffer.from(hexToBytes(clearance.publicInputs.nullifier));
  const contextBytes = Buffer.from(hexToBytes(clearance.publicInputs.context));

  const expiryU64 = xdr.Uint64.fromString(clearance.publicInputs.expiry.toString());

  const structVal = xdr.ScVal.scvMap([
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('context'),
      val: xdr.ScVal.scvBytes(contextBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('expiry'),
      val: xdr.ScVal.scvU64(expiryU64),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('nullifier'),
      val: xdr.ScVal.scvBytes(nullifierBytes),
    }),
    new xdr.ScMapEntry({
      key: xdr.ScVal.scvSymbol('smt_root'),
      val: xdr.ScVal.scvBytes(rootBytes),
    }),
  ]);

  return [xdr.ScVal.scvBytes(proofBytes), structVal];
}

/** Builds the ScVals for NullifierRegistry.consume(). */
function buildConsumeArgs(clearance: Clearance, consumerAddress: string): xdr.ScVal[] {
  const nullifierBytes = Buffer.from(hexToBytes(clearance.publicInputs.nullifier));
  return [
    xdr.ScVal.scvBytes(nullifierBytes),
    new Address(consumerAddress).toScVal(),
  ];
}

function contractHashFromId(contractId: string): xdr.Hash {
  const raw = StrKey.decodeContract(contractId);
  return Buffer.from(raw);
}

/**
 * Submits a clearance proof to the NoirVerifier contract and consumes the
 * nullifier in the same Soroban transaction (atomic — either both operations
 * succeed or neither does).
 *
 * @returns the transaction hash.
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

  const built = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(
          new xdr.InvokeContractArgs({
            contractAddress: new xdr.ScAddress({
              type: xdr.ScAddressType.scAddressTypeContract(),
              contractId: contractHashFromId(deployment.noirVerifier),
            }),
            functionName: 'verify_proof',
            args: buildVerifierArgs(clearance),
          }),
        ),
        auth: [],
      }),
    )
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFunctionTypeInvokeContract(
          new xdr.InvokeContractArgs({
            contractAddress: new xdr.ScAddress({
              type: xdr.ScAddressType.scAddressTypeContract(),
              contractId: contractHashFromId(deployment.nullifierRegistry),
            }),
            functionName: 'consume',
            args: buildConsumeArgs(clearance, clearance.scopedTo),
          }),
        ),
        auth: [],
      }),
    )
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
  if (resultScv.switch().name === 'scvSymbol') {
    const sym = resultScv.sym().toString();
    if (['Valid', 'InvalidProof', 'StaleSMTRoot', 'ExpiredProof', 'OraclePaused'].includes(sym)) {
      return sym as VerificationResult;
    }
  }
  return 'InvalidProof';
}
