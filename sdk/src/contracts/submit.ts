/**
 * On-chain submission — assembles the Soroban transaction that verifies
 * a clearance proof and consumes its nullifier against a consumer contract.
 */

import {
  Asset,
  Aurora,
  BASE_FEE,
  Keypair,
  Operation,
  TransactionBuilder,
  xdr,
} from '@stellar/stellar-sdk';

import {
  Clearance,
  Hex32,
  NulliusDeployment,
  NulliusError,
  VerificationResult,
} from '../types';

import { hexToBytes, bytesToHex } from '../proof/generate';

/** Builds the ScVals for NoirVerifier.verify_proof(). */
function buildVerifierArgs(clearance: Clearance): xdr.ScVal[] {
  const proofBytes = xdr.ScBytes(Buffer.from(clearance.proof, 'hex'));

  const rootBytes = xdr.ScBytes(Buffer.from(hexToBytes(clearance.publicInputs.smtRoot)));
  const nullifierBytes = xdr.ScBytes(
    Buffer.from(hexToBytes(clearance.publicInputs.nullifier)),
  );
  const contextBytes = xdr.ScBytes(
    Buffer.from(hexToBytes(clearance.publicInputs.context)),
  );

  // Struct encoding for PublicInputs { smt_root, nullifier, context, expiry }
  const expiry = clearance.publicInputs.expiry;
  const expiryU64 = xdr.Uint64.fromString(expiry.toString());
  const expiryVal = new xdr.ScVal({ type: xdr.ScValType.scvU64(), u64: expiryU64 });

  const map = new xdr.ScMapEntry([
    new xdr.ScVal({ type: xdr.ScValType.scvSymbol(), sym: 'smt_root' }),
    new xdr.ScVal({ type: xdr.ScValType.scvBytes(), bytes: rootBytes }),
  ]);
  const map2 = new xdr.ScMapEntry([
    new xdr.ScVal({ type: xdr.ScValType.scvSymbol(), sym: 'nullifier' }),
    new xdr.ScVal({ type: xdr.ScValType.scvBytes(), bytes: nullifierBytes }),
  ]);
  const map3 = new xdr.ScMapEntry([
    new xdr.ScVal({ type: xdr.ScValType.scvSymbol(), sym: 'context' }),
    new xdr.ScVal({ type: xdr.ScValType.scvBytes(), bytes: contextBytes }),
  ]);
  const map4 = new xdr.ScMapEntry([
    new xdr.ScVal({ type: xdr.ScValType.scvSymbol(), sym: 'expiry' }),
    expiryVal,
  ]);

  const structVal = new xdr.ScVal({
    type: xdr.ScValType.scvMap(),
    map: [map, map2, map3, map4],
  });

  return [
    new xdr.ScVal({ type: xdr.ScValType.scvBytes(), bytes: proofBytes }),
    structVal,
  ];
}

/** Builds the ScVals for NullifierRegistry.consume(). */
function buildConsumeArgs(clearance: Clearance, consumerAddress: string): xdr.ScVal[] {
  const nullifierBytes = xdr.ScBytes(
    Buffer.from(hexToBytes(clearance.publicInputs.nullifier)),
  );
  const nullifierVal = new xdr.ScVal({
    type: xdr.ScValType.scvBytes(),
    bytes: nullifierBytes,
  });

  var aid = new xdr.AccountId();
  aid.setAddress(consumerAddress);
  const addrVal = new xdr.ScVal({
    type: xdr.ScValType.scvAddress(),
    address: new xdr.ScAddress({
      type: xdr.ScAddressType.scAddressTypeAccount(),
      accountId: aid,
    }),
  });

  return [nullifierVal, addrVal];
}

function contractHashFromId(contractId: string): xdr.Hash {
  const kp = Keypair.fromPublicKey(contractId);
  const raw = kp.rawPublicKey();
  const h = new xdr.Hash();
  Buffer.from(h).set(raw.subarray(0, 32));
  return h;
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
  const server = new Aurora.Server(serverUrl);
  const account = await server.loadAccount(signerKeypair.publicKey());

  const tx = new TransactionBuilder(account, {
    fee: BASE_FEE,
    networkPassphrase,
  })
    .addOperation(
      Operation.invokeHostFunction({
        func: xdr.HostFunction.hostFnInvokeContract(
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
        func: xdr.HostFunction.hostFnInvokeContract(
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

  tx.sign(signerKeypair);

  const resp = await server.sendTransaction(tx);
  if (resp.status === 'ERROR') {
    throw new NulliusError(
      `submission failed: ${JSON.stringify(resp.errorResultXdr ?? '')}`,
      'VERIFICATION_FAILED',
    );
  }
  return resp.hash;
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
