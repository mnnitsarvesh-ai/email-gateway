import { describe, expect, it } from 'vitest';
import {
  CampaignLockLostError,
  CampaignLockTimeoutError,
  campaignLockKey,
  campaignWindowKey,
  CampaignWindowStore,
  parseWindowMember,
  windowMember,
} from './window-store';

/** Step ATP-5 C1, C4: per-organization keys and the lock. */
describe('campaign window store', () => {
  it('keeps every key inside the organization hash tag', () => {
    expect(campaignLockKey(42n)).toBe('cmp:{42}:lock');
    expect(campaignWindowKey(42n, 'w', 'url', 'ab')).toBe('cmp:{42}:w:url:ab');
    expect(campaignWindowKey(7n, 'c', 'template_band', 'ab')).toBe('cmp:{7}:c:template_band:ab');
    expect(campaignWindowKey(42n, 'w', 'url', 'ab')).not.toBe(
      campaignWindowKey(43n, 'w', 'url', 'ab'),
    );
  });

  it('round-trips window members and refuses malformed ones', () => {
    const at = new Date('2026-11-01T10:00:00.123Z');
    expect(parseWindowMember(windowMember(9007199254740993n, at))).toEqual({
      messageId: 9007199254740993n,
      receivedAt: at,
      simhash: null,
    });
    // Template-band members carry the SimHash (unsigned, 16 hex).
    expect(windowMember(5n, at, 0xbdef54dcc3bf5b87n)).toBe(`5@${at.getTime()}#bdef54dcc3bf5b87`);
    expect(parseWindowMember(windowMember(5n, at, 0xbdef54dcc3bf5b87n))).toEqual({
      messageId: 5n,
      receivedAt: at,
      simhash: 0xbdef54dcc3bf5b87n,
    });
    expect(parseWindowMember('5@1#xyz')).toBeNull();
    expect(parseWindowMember('x@1')).toBeNull();
    expect(parseWindowMember('0@1')).toBeNull();
  });

  it('waits for the lock with a bound and always releases it', async () => {
    const calls: string[] = [];
    let held = true;
    const redis = {
      set: () => Promise.resolve(held ? null : 'OK'),
      eval: (...args: unknown[]) => {
        calls.push(String(args[2]));
        return Promise.resolve(1);
      },
    };
    let now = 0;
    const store = new CampaignWindowStore(redis as never, {
      windowMs: 1000,
      maxMembers: 10,
      campaignTtlMs: 1000,
      lockWaitMs: 100,
      sleep: (ms) => {
        now += ms;
        return Promise.resolve();
      },
      now: () => now,
      setInterval: () => 0,
      clearInterval: () => undefined,
    });
    await expect(store.withLock(1n, () => Promise.resolve('x'))).rejects.toBeInstanceOf(
      CampaignLockTimeoutError,
    );
    held = false;
    await expect(store.withLock(1n, () => Promise.resolve('y'))).resolves.toBe('y');
    await expect(store.withLock(1n, () => Promise.reject(new Error('boom')))).rejects.toThrow(
      'boom',
    );
    expect(calls).toEqual(['cmp:{1}:lock', 'cmp:{1}:lock']);
  });

  it('renews the lease while the holder works and refuses to commit after losing it', async () => {
    let owner: string | null = null;
    const evals: string[] = [];
    let tick: (() => void) | null = null;
    let cleared = false;
    const redis = {
      set: (_key: string, token: string) => {
        if (owner !== null) return Promise.resolve(null);
        owner = token;
        return Promise.resolve('OK');
      },
      eval: (script: string, _n: number, _key: string, token: string) => {
        const renew = script.includes('PEXPIRE');
        evals.push(renew ? 'renew' : 'release');
        if (owner !== token) return Promise.resolve(0);
        if (!renew) owner = null;
        return Promise.resolve(1);
      },
    };
    let interval = 0;
    const store = new CampaignWindowStore(redis as never, {
      windowMs: 1000,
      maxMembers: 10,
      campaignTtlMs: 1000,
      lockTtlMs: 15_000,
      setInterval: (fn, ms) => {
        tick = fn;
        interval = ms;
        return 1;
      },
      clearInterval: () => {
        cleared = true;
      },
    });
    await store.withLock(1n, async (lease) => {
      tick!();
      await lease.assertHeld();
    });
    expect(interval).toBe(5_000);
    expect(cleared).toBe(true);
    expect(evals).toEqual(['renew', 'renew', 'release']);
    // Another worker took the key after our lease expired: the commit check throws.
    await expect(
      store.withLock(1n, async (lease) => {
        owner = 'someone-else';
        await lease.assertHeld();
      }),
    ).rejects.toBeInstanceOf(CampaignLockLostError);
    owner = null;
  });
});
