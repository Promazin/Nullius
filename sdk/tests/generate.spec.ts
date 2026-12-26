import { describe, expect, it, vi } from 'vitest';
import { Keypair } from '@stellar/stellar-sdk';

describe('SDK proof & poseidon2 modules', () => {
  it('poseidon2Hash matches Noir v1.0.0 and Go golden vectors', async () => {
    const { poseidon2HashHex } = await import('../src/proof/poseidon2');

    expect(poseidon2HashHex([0n, 0n])).toBe(
      '0b63a53787021a4a962a452c2921b3663aff1ffd8d5510540f8e659e782956f1',
    );
    expect(poseidon2HashHex([1n, 2n])).toBe(
      '038682aa1cb5ae4e0a3f13da432a95c77c5c111f6f030faf9cad641ce1ed7383',
    );
    expect(poseidon2HashHex([1n, 2n, 3n, 4n, 5n])).toBe(
      '2247be7014a54d17342a7ef677f58d28877780d203860396967f5d0a18d259db',
    );
  });

  it('strKeyToFieldHex decodes Stellar C... and G... addresses', async () => {
    const { strKeyToFieldHex } = await import('../src/proof/poseidon2');

    const contractField = strKeyToFieldHex(
      'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
    );
    expect(contractField).toBe('00'.repeat(31) + '01');

    const kp = Keypair.random();
    const acctField = strKeyToFieldHex(kp.publicKey());
    expect(acctField).toHaveLength(64);
  });

  it('buildCircuitInputs produces all 21 Phase 1 circuit inputs', async () => {
    const { buildCircuitInputs } = await import('../src/proof/generate');
    const caller = Keypair.random().publicKey();
    const consumer = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM';

    const { inputs, publicInputs } = buildCircuitInputs(
      {
        identityHash: '00'.repeat(31) + '42',
        nullifierSecret: '00'.repeat(31) + '99',
        issuerId: 1,
        issuerPkX: '01'.repeat(32),
        issuerPkY: '02'.repeat(32),
        credIssuedAt: 1700000000,
        credExpiresAt: 1800000000,
        credNonce: '00'.repeat(31) + '01',
        sigRX: '03'.repeat(32),
        sigRY: '04'.repeat(32),
        sigSLo: '05'.repeat(32),
        sigSHi: '06'.repeat(32),
        issuerMerklePath: Array(16).fill('00'.repeat(32)),
        issuerMerkleIndices: Array(16).fill(false),
        issuerRoot: '07'.repeat(32),
      },
      {
        path: Array(256).fill('00'.repeat(32)),
        indices: Array(256).fill(false),
      },
      '08'.repeat(32),
      consumer,
      caller,
      1750000000,
      2000,
    );

    expect(Object.keys(inputs)).toHaveLength(21);
    expect(publicInputs.proofExpiry).toBe(1750000000);
    expect(publicInputs.nullifier).toHaveLength(64);
    expect(publicInputs.context).toHaveLength(64);
  });

  it('buildVerifyAndClearArgs encodes 4 args with 5-key PublicInputs ScMap', async () => {
    const { buildVerifyAndClearArgs } = await import('../src/contracts/submit');
    const caller = Keypair.random().publicKey();
    const consumer = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM';

    const args = buildVerifyAndClearArgs({
      proof: 'ab'.repeat(32),
      scopedTo: consumer,
      callerAddress: caller,
      publicInputs: {
        smtRoot: '01'.repeat(32),
        issuerRoot: '02'.repeat(32),
        nullifier: '03'.repeat(32),
        context: '04'.repeat(32),
        proofExpiry: 1750000000,
      },
    });

    expect(args).toHaveLength(4);
    const piEntries = args[3].map();
    expect(piEntries?.map((e) => e.key().sym().toString())).toEqual([
      'context',
      'issuer_root',
      'nullifier',
      'proof_expiry',
      'smt_root',
    ]);
  });

  it('buildAgentCircuitInputs domain-separates agent context and buildVerifyAndClearAgentArgs encodes 5 args', async () => {
    const { buildAgentCircuitInputs, buildCircuitInputs } = await import('../src/proof/generate');
    const { buildVerifyAndClearAgentArgs } = await import('../src/contracts/submit');
    const agent = Keypair.random().publicKey();
    const submitter = Keypair.random().publicKey();
    const consumer = 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM';

    const cred = {
      identityHash: '00'.repeat(31) + '42',
      nullifierSecret: '00'.repeat(31) + '99',
      issuerId: 1,
      issuerPkX: '01'.repeat(32),
      issuerPkY: '02'.repeat(32),
      credIssuedAt: 1700000000,
      credExpiresAt: 1800000000,
      credNonce: '00'.repeat(31) + '01',
      sigRX: '03'.repeat(32),
      sigRY: '04'.repeat(32),
      sigSLo: '05'.repeat(32),
      sigSHi: '06'.repeat(32),
      issuerMerklePath: Array(16).fill('00'.repeat(32)),
      issuerMerkleIndices: Array(16).fill(false),
      issuerRoot: '07'.repeat(32),
    };
    const witness = {
      path: Array(256).fill('00'.repeat(32)),
      indices: Array(256).fill(false),
    };

    const humanOut = buildCircuitInputs(cred, witness, '08'.repeat(32), consumer, agent, 1750000000, 2000);
    const agentOut = buildAgentCircuitInputs(cred, witness, '08'.repeat(32), consumer, agent, 1750000000, 2000);

    expect(agentOut.publicInputs.context).not.toBe(humanOut.publicInputs.context);
    expect(agentOut.publicInputs.nullifier).not.toBe(humanOut.publicInputs.nullifier);

    const agentArgs = buildVerifyAndClearAgentArgs(submitter, {
      proof: 'ab'.repeat(32),
      scopedTo: consumer,
      callerAddress: agent,
      publicInputs: agentOut.publicInputs,
    });
    expect(agentArgs).toHaveLength(5);
  });

  it('requestWitness throws SANCTIONED when oracle reports list presence', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ isOnList: true }), { status: 200 })),
    );

    const { requestWitness } = await import('../src/proof/generate');
    const { NulliusError } = await import('../src/types');

    await expect(requestWitness('https://oracle.test', 'a'.repeat(64))).rejects.toBeInstanceOf(
      NulliusError,
    );
  });

  it('requestWitness throws ORACLE_UNREACHABLE on network failure', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('down'); }));

    const { requestWitness } = await import('../src/proof/generate');

    await expect(requestWitness('https://oracle.test', 'a'.repeat(64))).rejects.toMatchObject({
      code: 'ORACLE_UNREACHABLE',
    });
  });

  it('Nullius.requestClearance rejects missing credentials', async () => {
    const { Nullius } = await import('../src/client');
    const client = new Nullius({
      oracleUrl: 'https://oracle.test',
      sorobanRpc: 'https://soroban-testnet.stellar.org',
      networkPassphrase: 'Test SDF Network ; September 2015',
      deployment: {
        sanctionsOracle: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        issuerRegistry: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        noirVerifier: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        nullifierRegistry: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        nulliusGate: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
      },
    });

    await expect(
      client.requestClearance(
        {
          identityHash: '',
          nullifierSecret: '',
          issuerId: 1,
          issuerPkX: '',
          issuerPkY: '',
          credIssuedAt: 0,
          credExpiresAt: 0,
          credNonce: '',
          sigRX: '',
          sigRY: '',
          sigSLo: '',
          sigSHi: '',
          issuerMerklePath: [],
          issuerMerkleIndices: [],
          issuerRoot: '',
        },
        'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        Keypair.random().publicKey(),
        { prove: async () => new Uint8Array() },
      ),
    ).rejects.toMatchObject({ code: 'MISSING_CREDENTIAL' });
  });
});
