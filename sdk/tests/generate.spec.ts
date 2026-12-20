import { describe, expect, it, vi } from 'vitest';

describe('SDK proof module', () => {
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
    const { NulliusError } = await import('../src/types');

    await expect(requestWitness('https://oracle.test', 'a'.repeat(64))).rejects.toMatchObject({
      code: 'ORACLE_UNREACHABLE',
    });
  });

  it('hexToBytes and bytesToHex round-trip 32-byte values', async () => {
    const { hexToBytes, bytesToHex } = await import('../src/proof/generate');
    const hex = '0123456789abcdef'.repeat(4);
    const bytes = hexToBytes('0x' + hex);
    expect(bytes).toHaveLength(32);
    expect(bytesToHex(bytes)).toBe(hex);
  });

  it('weekNumber computes deterministic 7-day epochs', async () => {
    const { weekNumber } = await import('../src/types');
    const epochStart = new Date(0);
    const oneWeekLater = new Date(7 * 24 * 3600 * 1000);
    expect(weekNumber(epochStart)).toBe(0);
    expect(weekNumber(oneWeekLater)).toBe(1);
  });

  it('Nullius.requestClearance rejects missing credentials', async () => {
    const { Nullius } = await import('../src/client');
    const client = new Nullius({
      oracleUrl: 'https://oracle.test',
      sorobanRpc: 'https://soroban-testnet.stellar.org',
      networkPassphrase: 'Test SDF Network ; September 2015',
      deployment: {
        sanctionsOracle: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        noirVerifier: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
        nullifierRegistry: 'CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM',
      },
    });

    await expect(
      client.requestClearance({ identityHash: '', nullifierSecret: '' }, 'C...'),
    ).rejects.toMatchObject({ code: 'MISSING_CREDENTIAL' });
  });
});
