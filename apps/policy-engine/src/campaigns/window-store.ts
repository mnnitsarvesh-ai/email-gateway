import { randomUUID } from 'node:crypto';
import type { RedisService } from '@email-gateway/common';
import type { CampaignStrongKeyKind } from '@email-gateway/security-contracts';

/**
 * The per-organization Redis state of the correlator (step ATP-5 C4 steps 2, 3, 6;
 * docs/plan/steps/45-atp-campaign-correlation.md). Every key carries the organization in a hash
 * tag, so one organization's keys share a slot and never mix with another's:
 *
 * - `cmp:{<org>}:lock` — the organization's correlation lock (SET NX PX, token-checked release);
 * - `cmp:{<org>}:w:<kind>:<hash>` — sorted set of the key's window: member `<messageId>@<ms>`
 *   (template bands: `<messageId>@<ms>#<16 hex SimHash>`, so a band member is counted only when
 *   its full SimHash is near the message's), score = `received_at` in ms;
 * - `cmp:{<org>}:t:<kind>:<hash>` — the same for threat messages only;
 * - `cmp:{<org>}:c:<kind>:<hash>` — the campaign id the key maps to (PX = active days).
 *
 * Redis is never the source of truth: a flushed Redis restarts the windows and the MySQL
 * indicator fallback keeps joins to existing campaigns (C4, §5).
 */

export const CAMPAIGN_KEY_PREFIX = 'cmp';

type Redis = RedisService['client'];

export const campaignLockKey = (organizationId: bigint): string =>
  `${CAMPAIGN_KEY_PREFIX}:{${organizationId.toString()}}:lock`;

export const campaignWindowKey = (
  organizationId: bigint,
  part: 'w' | 't' | 'c',
  kind: CampaignStrongKeyKind,
  hash: string,
): string => `${CAMPAIGN_KEY_PREFIX}:{${organizationId.toString()}}:${part}:${kind}:${hash}`;

/**
 * `<messageId>@<receivedAtMs>`, the window member of a message; template-band windows append
 * `#<16 hex>` of the message's SimHash.
 */
export const windowMember = (messageId: bigint, receivedAt: Date, simhash?: bigint): string =>
  `${messageId.toString()}@${receivedAt.getTime()}` +
  (simhash === undefined ? '' : `#${BigInt.asUintN(64, simhash).toString(16).padStart(16, '0')}`);

export interface WindowMember {
  messageId: bigint;
  receivedAt: Date;
  /** The member's template SimHash (template-band windows only). */
  simhash: bigint | null;
}

export function parseWindowMember(member: string): WindowMember | null {
  const match = /^([1-9][0-9]{0,19})@([0-9]{1,15})(?:#([0-9a-f]{16}))?$/.exec(member);
  if (!match) return null;
  return {
    messageId: BigInt(match[1]!),
    receivedAt: new Date(Number(match[2])),
    simhash: match[3] === undefined ? null : BigInt(`0x${match[3]}`),
  };
}

/**
 * One atomic step for every strong key of a message (C4 step 3): add the member to the window
 * (and the threat set for a threat), trim members older than the window, cap the set (oldest
 * dropped), refresh the TTL, and return `[count, threatCount, campaignId|false]` per key.
 * KEYS = triples (w, t, c); ARGV = score, threat (0/1), cutoff score, max members, ttl ms, then
 * the member of each key triple (template bands carry the SimHash).
 */
export const WINDOW_SCRIPT = `
local score = tonumber(ARGV[1])
local threat = ARGV[2] == '1'
local cutoff = ARGV[3]
local cap = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local out = {}
for i = 1, #KEYS, 3 do
  local member = ARGV[5 + (i + 2) / 3]
  local w = KEYS[i]
  local t = KEYS[i + 1]
  local c = KEYS[i + 2]
  redis.call('ZADD', w, score, member)
  if threat then redis.call('ZADD', t, score, member) end
  redis.call('ZREMRANGEBYSCORE', w, '-inf', '(' .. cutoff)
  redis.call('ZREMRANGEBYSCORE', t, '-inf', '(' .. cutoff)
  local n = redis.call('ZCARD', w)
  if n > cap then redis.call('ZREMRANGEBYRANK', w, 0, n - cap - 1) end
  local m = redis.call('ZCARD', t)
  if m > cap then redis.call('ZREMRANGEBYRANK', t, 0, m - cap - 1) end
  redis.call('PEXPIRE', w, ttl)
  if redis.call('EXISTS', t) == 1 then redis.call('PEXPIRE', t, ttl) end
  table.insert(out, redis.call('ZCARD', w))
  table.insert(out, redis.call('ZCARD', t))
  table.insert(out, redis.call('GET', c) or '')
end
return out
`;

/** Deletes the lock only when it still holds our token. */
const RELEASE_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('DEL', KEYS[1]) end
return 0
`;

export interface WindowKeyInput {
  kind: CampaignStrongKeyKind;
  hash: string;
}

export interface WindowKeyResult extends WindowKeyInput {
  count: number;
  threatCount: number;
  campaignId: bigint | null;
}

/** The organization lock could not be taken in time (transient: the event is retried). */
export class CampaignLockTimeoutError extends Error {
  override readonly name = 'CampaignLockTimeoutError';
  constructor() {
    super('campaign correlation lock busy');
  }
}

/** The organization lock was lost while its holder worked (the work must not commit). */
export class CampaignLockLostError extends Error {
  override readonly name = 'CampaignLockLostError';
  constructor() {
    super('campaign correlation lock lost');
  }
}

/** The holder's view of the organization lock. */
export interface CampaignLease {
  /** Throws `CampaignLockLostError` when the lease is no longer held (call before committing). */
  assertHeld(): Promise<void>;
}

/** Renews the lease when it still holds our token; returns 1 when renewed. */
const RENEW_SCRIPT = `
if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) end
return 0
`;

export interface WindowStoreOptions {
  /** CAMPAIGN_WINDOW_HOURS in ms. */
  windowMs: number;
  /** CAMPAIGN_MAX_WINDOW_MEMBERS. */
  maxMembers: number;
  /** CAMPAIGN_ACTIVE_DAYS in ms (the campaign map TTL). */
  campaignTtlMs: number;
  /**
   * Lock lease (CAMPAIGN_LOCK_TTL_MS, 15 s; renewed every third of it while the holder works) and
   * the longest wait for it (CAMPAIGN_LOCK_WAIT_MS, 30 s).
   */
  lockTtlMs?: number;
  lockWaitMs?: number;
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  /** Lease renewal timer (tests). */
  setInterval?: (fn: () => void, ms: number) => unknown;
  clearInterval?: (handle: unknown) => void;
}

export class CampaignWindowStore {
  private readonly lockTtlMs: number;
  private readonly lockWaitMs: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly now: () => number;
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (handle: unknown) => void;

  constructor(
    private readonly redis: Redis,
    private readonly options: WindowStoreOptions,
  ) {
    this.lockTtlMs = options.lockTtlMs ?? 15_000;
    this.lockWaitMs = options.lockWaitMs ?? 30_000;
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.now = options.now ?? Date.now;
    this.setTimer =
      options.setInterval ??
      ((fn, ms) => {
        const handle = setInterval(fn, ms);
        handle.unref();
        return handle;
      });
    this.clearTimer =
      options.clearInterval ??
      ((handle) => clearInterval(handle as ReturnType<typeof setInterval>));
  }

  /**
   * Runs `fn` under the organization's lock (SET NX PX `lockTtlMs`; waits ≤ `lockWaitMs` with
   * jitter, else `CampaignLockTimeoutError`). While `fn` runs the lease is renewed every third of
   * its TTL (token-checked), so a long seed backfill or writer transaction keeps it; a renewal
   * that finds another token (or fails) marks the lease lost and `lease.assertHeld()` throws
   * `CampaignLockLostError` — the correlator calls it inside the writer transaction before it
   * commits, so two workers never commit correlations of one organization concurrently. The lock
   * is released (token-checked) whatever `fn` does.
   */
  async withLock<T>(organizationId: bigint, fn: (lease: CampaignLease) => Promise<T>): Promise<T> {
    const key = campaignLockKey(organizationId);
    const token = randomUUID();
    const deadline = this.now() + this.lockWaitMs;
    for (;;) {
      const ok = await this.redis.set(key, token, 'PX', this.lockTtlMs, 'NX');
      if (ok === 'OK') break;
      if (this.now() >= deadline) throw new CampaignLockTimeoutError();
      await this.sleep(25 + Math.floor(Math.random() * 75));
    }
    let lost = false;
    const renew = async (): Promise<boolean> => {
      if (lost) return false;
      try {
        const renewed = await this.redis.eval(RENEW_SCRIPT, 1, key, token, String(this.lockTtlMs));
        if (Number(renewed) !== 1) lost = true;
      } catch {
        lost = true;
      }
      return !lost;
    };
    const timer = this.setTimer(() => void renew(), Math.max(100, Math.floor(this.lockTtlMs / 3)));
    const lease: CampaignLease = {
      assertHeld: async () => {
        if (!(await renew())) throw new CampaignLockLostError();
      },
    };
    try {
      return await fn(lease);
    } finally {
      this.clearTimer(timer);
      await this.redis.eval(RELEASE_SCRIPT, 1, key, token).catch(() => undefined);
    }
  }

  /** CAMPAIGN_MAX_WINDOW_MEMBERS (the most members a window holds). */
  get maxMembers(): number {
    return this.options.maxMembers;
  }

  /** C4 step 3 for every strong key of one message (one script, atomic). */
  async observe(
    organizationId: bigint,
    keys: readonly WindowKeyInput[],
    message: { messageId: bigint; receivedAt: Date; threat: boolean; simhash: bigint | null },
  ): Promise<WindowKeyResult[]> {
    if (keys.length === 0) return [];
    const redisKeys = keys.flatMap((k) => [
      campaignWindowKey(organizationId, 'w', k.kind, k.hash),
      campaignWindowKey(organizationId, 't', k.kind, k.hash),
      campaignWindowKey(organizationId, 'c', k.kind, k.hash),
    ]);
    const score = message.receivedAt.getTime();
    const cutoff = this.now() - this.options.windowMs;
    const reply = (await this.redis.eval(
      WINDOW_SCRIPT,
      redisKeys.length,
      ...redisKeys,
      String(score),
      message.threat ? '1' : '0',
      String(cutoff),
      String(this.options.maxMembers),
      String(this.options.windowMs),
      ...keys.map((k) =>
        windowMember(
          message.messageId,
          message.receivedAt,
          k.kind === 'template_band' && message.simhash !== null ? message.simhash : undefined,
        ),
      ),
    )) as Array<number | string>;
    return keys.map((k, i) => {
      const campaign = String(reply[i * 3 + 2] ?? '');
      return {
        ...k,
        count: Number(reply[i * 3]),
        threatCount: Number(reply[i * 3 + 1]),
        campaignId: /^[1-9][0-9]{0,19}$/.test(campaign) ? BigInt(campaign) : null,
      };
    });
  }

  /**
   * The window members of one key (`part` `w`, or `t` for its threat members), newest first
   * (≤ `limit`), excluding expired ones.
   */
  async members(
    organizationId: bigint,
    key: WindowKeyInput,
    limit: number,
    part: 'w' | 't' = 'w',
  ): Promise<WindowMember[]> {
    const cutoff = this.now() - this.options.windowMs;
    const raw = await this.redis.zrevrangebyscore(
      campaignWindowKey(organizationId, part, key.kind, key.hash),
      '+inf',
      String(cutoff),
      'LIMIT',
      0,
      limit,
    );
    return raw.map(parseWindowMember).filter((m): m is NonNullable<typeof m> => m !== null);
  }

  /** C4 step 6: maps the strong keys of inserted members to the campaign (PX active days). */
  async mapCampaign(
    organizationId: bigint,
    keys: readonly WindowKeyInput[],
    campaignId: bigint,
  ): Promise<void> {
    if (keys.length === 0) return;
    const pipeline = this.redis.multi();
    for (const k of keys) {
      pipeline.set(
        campaignWindowKey(organizationId, 'c', k.kind, k.hash),
        campaignId.toString(),
        'PX',
        this.options.campaignTtlMs,
      );
    }
    await pipeline.exec();
  }

  /** Removes a stale map entry (the campaign was purged). */
  async unmap(organizationId: bigint, keys: readonly WindowKeyInput[]): Promise<void> {
    if (keys.length === 0) return;
    await this.redis.del(
      ...keys.map((k) => campaignWindowKey(organizationId, 'c', k.kind, k.hash)),
    );
  }
}
