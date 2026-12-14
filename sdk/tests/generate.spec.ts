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
});
