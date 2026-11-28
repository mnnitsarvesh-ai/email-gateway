import { Prisma } from '@email-gateway/database';
import type { IntelSqlClient } from './repository';

/**
 * Cache generations (docs/plan/steps/39-atp-threat-intelligence.md TI9, ADR-0110):
 * `threat_intel_generations` holds one counter for the platform (`platform`) and one per
 * organization with tenant indicators (`org:<id>`). Every writer bumps the counter **in the same
 * transaction** as its change (`bumpGeneration`), so an invalidation can never be lost after a
 * commit; readers memoize the counters in process for `TI_GENERATION_MEMO_MS` (default 1 000 ms)
 * and key their cache entries by them, so "an analyst change applies to the next scan and click"
 * holds within the memo time. An organization without a row has no tenant indicators: its tenant
 * query is skipped entirely.
 */

export const PLATFORM_SCOPE_KEY = 'platform';
const ORG_SCOPE_KEY = /^org:[1-9][0-9]{0,19}$/;

/** `org:<id>` of an organization. */
export const orgScopeKey = (organizationId: bigint): string => {
  if (organizationId <= 0n) throw new Error('orgScopeKey: invalid organization id');
  return `org:${organizationId}`;
};

export interface GenerationSnapshot {
  platform: bigint;
  /** Null: the organization has no generation row (no tenant indicators). */
  tenant: bigint | null;
}

export interface IntelGenerationsOptions {
  /** TI_GENERATION_MEMO_MS (0 = always read). */
  memoMs: number;
  now?: () => number;
}

interface RawGeneration {
  scope_key: string;
  generation: bigint | number;
}

export class IntelGenerations {
  private readonly memo = new Map<string, { value: bigint | null; at: number }>();
  private readonly now: () => number;

  constructor(
    private readonly prisma: IntelSqlClient,
    private readonly options: IntelGenerationsOptions,
  ) {
    if (!Number.isInteger(options.memoMs) || options.memoMs < 0 || options.memoMs > 60_000) {
      throw new Error('TI_GENERATION_MEMO_MS must be an integer in 0..60000');
    }
    this.now = options.now ?? Date.now;
  }

  /** The platform generation and (with an organization) its tenant generation. */
  async get(organizationId: bigint | null): Promise<GenerationSnapshot> {
    const keys =
      organizationId === null
        ? [PLATFORM_SCOPE_KEY]
        : [PLATFORM_SCOPE_KEY, orgScopeKey(organizationId)];
    const at = this.now();
    const stale = keys.filter((key) => {
      const entry = this.memo.get(key);
      return entry === undefined || at - entry.at >= this.options.memoMs;
    });
    if (stale.length > 0) {
      const rows = await this.prisma.$queryRaw<RawGeneration[]>(Prisma.sql`
        SELECT scope_key, generation FROM threat_intel_generations
         WHERE scope_key IN (${Prisma.join(stale)})`);
      const found = new Map<string, bigint>();
      for (const row of rows) {
        if (!stale.includes(row.scope_key))
          throw new Error('threat_intel_generations: inconsistent read');
        found.set(row.scope_key, BigInt(row.generation));
      }
      for (const key of stale) this.memo.set(key, { value: found.get(key) ?? null, at });
      if (this.memo.size > 10_000) {
        for (const [key, entry] of this.memo)
          if (at - entry.at >= this.options.memoMs) this.memo.delete(key);
      }
    }
    return {
      // A missing platform row (never expected: the migration inserts it) counts as generation 0.
      platform: this.memo.get(PLATFORM_SCOPE_KEY)?.value ?? 0n,
      tenant:
        organizationId === null
          ? null
          : (this.memo.get(orgScopeKey(organizationId))?.value ?? null),
    };
  }

  /** Forgets the memo (a writer in the same process after its commit). */
  invalidate(): void {
    this.memo.clear();
  }
}

/** The subset of a Prisma transaction client used by `bumpGeneration`. */
export interface IntelSqlExecutor {
  $executeRaw(query: Prisma.Sql): PromiseLike<number>;
}

/**
 * Bumps a generation inside the writer's transaction (`INSERT … ON DUPLICATE KEY UPDATE
 * generation = generation + 1`): `platform`, or `org:<id>` (with that organization id).
 */
export async function bumpGeneration(tx: IntelSqlExecutor, scopeKey: string): Promise<void> {
  let organizationId: bigint | null = null;
  if (scopeKey !== PLATFORM_SCOPE_KEY) {
    if (!ORG_SCOPE_KEY.test(scopeKey)) throw new Error('bumpGeneration: invalid scope key');
    organizationId = BigInt(scopeKey.slice(4));
  }
  await tx.$executeRaw(Prisma.sql`
    INSERT INTO threat_intel_generations (scope_key, organization_id, generation, updated_at)
    VALUES (${scopeKey}, ${organizationId}, 1, NOW(3))
    ON DUPLICATE KEY UPDATE generation = generation + 1, updated_at = NOW(3)`);
}
