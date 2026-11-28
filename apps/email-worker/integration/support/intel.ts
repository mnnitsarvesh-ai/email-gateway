import type { PrismaClient } from '@email-gateway/database';
import { feedSourceName, TI_SOURCE_ANALYST } from '@email-gateway/security-contracts';
import { bumpGeneration, orgScopeKey, PLATFORM_SCOPE_KEY } from '@email-gateway/threat-intel';

/**
 * Threat-intelligence rows of one integration run (step ATP-1 §10.3), written the way the api and
 * the intel-worker write them: each change commits together with its cache-generation bump
 * (TI9), so the engines' generation-invalidated cache can never serve a stale entry. Sources are
 * `it-ti-<prefix>-<trust>[-off]` feed sources (`plain_list`, a `.test` URL that is never fetched:
 * `next_run_at` is a year ahead, so a running intel-worker would not pick them up), analyst rows
 * use `source = 'analyst'`, tenant rows `source = 'tenant'` of a fixture organization. Everything
 * is removed by id in `cleanup()` (never by a shared source name).
 */

export type FeedTrust = 'high' | 'medium' | 'low';
export type FixtureTrust = 'analyst' | FeedTrust;
type Severity = 'low' | 'medium' | 'high' | 'critical';
type Category = 'phishing' | 'malware' | 'spam' | 'scam' | 'c2' | 'other';

const YEAR_MS = 365 * 86_400_000;

export class IntelFixtures {
  private readonly sources = new Map<string, bigint>();
  private readonly indicatorIds = new Set<bigint>();
  private readonly hashIds = new Set<bigint>();
  private readonly orgScopes = new Set<bigint>();

  /** `prefix`: `<area>-<suffix>`, e.g. `url-1a2b3c4d` (source keys stay ≤ 40 characters). */
  constructor(
    private readonly prisma: PrismaClient,
    private readonly prefix: string,
  ) {}

  private async bump(organizationId: bigint | null): Promise<void> {
    await bumpGeneration(
      this.prisma,
      organizationId === null ? PLATFORM_SCOPE_KEY : orgScopeKey(organizationId),
    );
  }

  /** The run's feed source of a trust tier (created once, enabled unless `enabled: false`). */
  async source(trust: FeedTrust, options: { enabled?: boolean } = {}): Promise<bigint> {
    const enabled = options.enabled ?? true;
    const key = `it-ti-${this.prefix}-${trust}${enabled ? '' : '-off'}`;
    const known = this.sources.get(key);
    if (known !== undefined) return known;
    const row = await this.prisma.threatIntelSource.create({
      data: {
        sourceKey: key,
        displayName: `integration ${key}`,
        format: 'plain_list',
        url: 'https://feeds.ti-feed.test/lists/plain.txt',
        config: { format: 'plain_list', indicatorType: 'auto' },
        trust,
        defaultConfidence: 90,
        removalMode: 'expire_missing',
        enabled,
        nextRunAt: new Date(Date.now() + YEAR_MS),
      },
      select: { id: true },
    });
    this.sources.set(key, row.id);
    return row.id;
  }

  /** Enables or disables a source (bumps the platform generation, as the api does). */
  async setSourceEnabled(id: bigint, enabled: boolean): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.threatIntelSource.update({ where: { id }, data: { enabled } });
      await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
    });
  }

  private async sourceFields(
    trust: FixtureTrust,
  ): Promise<{ source: string; sourceId: bigint | null }> {
    if (trust === 'analyst') return { source: TI_SOURCE_ANALYST, sourceId: null };
    const sourceId = await this.source(trust);
    const key = [...this.sources.entries()].find(([, id]) => id === sourceId)![0];
    return { source: feedSourceName(key), sourceId };
  }

  /**
   * One indicator. Platform rows (`organizationId` absent) by trust tier (default: a `high`
   * feed source at confidence 90 → gate `malicious` for high/critical); tenant rows with an
   * organization (`source = 'tenant'`, not gated).
   */
  async indicator(input: {
    type: 'url' | 'domain' | 'ip' | 'cidr' | 'email' | 'file_sha256';
    value: string;
    valueSha256: string;
    severity?: Severity;
    category?: Category;
    confidence?: number;
    trust?: FixtureTrust;
    organizationId?: bigint;
    listedAt?: Date;
  }): Promise<bigint> {
    const tenant = input.organizationId ?? null;
    const fields =
      tenant === null
        ? await this.sourceFields(input.trust ?? 'high')
        : { source: 'tenant', sourceId: null };
    const now = new Date();
    const id = await this.prisma.$transaction(async (tx) => {
      const row = await tx.threatIndicator.create({
        data: {
          organizationId: tenant,
          indicatorType: input.type,
          value: input.value,
          valueSha256: input.valueSha256,
          source: fields.source,
          sourceId: fields.sourceId,
          severity: input.severity ?? 'high',
          category: input.category ?? 'phishing',
          confidence: input.confidence ?? 90,
          firstSeenAt: now,
          lastSeenAt: now,
          listedAt: input.listedAt ?? now,
          reason: 'step ATP-1 integration test',
        },
        select: { id: true },
      });
      await bumpGeneration(tx, tenant === null ? PLATFORM_SCOPE_KEY : orgScopeKey(tenant));
      return row.id;
    });
    this.indicatorIds.add(id);
    if (tenant !== null) this.orgScopes.add(tenant);
    return id;
  }

  /** One platform hash row (analyst by default, confidence 100). */
  async hash(input: {
    sha256: string;
    severity?: Severity;
    family?: string | null;
    confidence?: number;
    trust?: FixtureTrust;
  }): Promise<bigint> {
    const fields = await this.sourceFields(input.trust ?? 'analyst');
    const now = new Date();
    const id = await this.prisma.$transaction(async (tx) => {
      const row = await tx.malwareSignature.create({
        data: {
          sha256: input.sha256,
          severity: input.severity ?? 'high',
          family: input.family === undefined ? 'IT.Test' : input.family,
          source: fields.source,
          sourceId: fields.sourceId,
          confidence: input.confidence ?? (input.trust && input.trust !== 'analyst' ? 90 : 100),
          reason: 'it',
          firstSeenAt: now,
          lastSeenAt: now,
          listedAt: now,
        },
        select: { id: true },
      });
      await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
      return row.id;
    });
    this.hashIds.add(id);
    return id;
  }

  /** Suppresses an indicator (TI13; platform false-positive override). */
  async suppressIndicator(id: bigint): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.threatIndicator.update({
        where: { id },
        data: { status: 'suppressed', suppressedAt: new Date(), suppressionReason: 'it' },
      });
      await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
    });
  }

  async removeIndicator(id: bigint): Promise<void> {
    const row = await this.prisma.threatIndicator.findUnique({
      where: { id },
      select: { organizationId: true },
    });
    if (!row) return;
    await this.prisma.$transaction(async (tx) => {
      await tx.threatIndicator.deleteMany({ where: { id } });
      await bumpGeneration(
        tx,
        row.organizationId === null ? PLATFORM_SCOPE_KEY : orgScopeKey(row.organizationId),
      );
    });
    this.indicatorIds.delete(id);
  }

  async removeHash(id: bigint): Promise<void> {
    await this.prisma.$transaction(async (tx) => {
      await tx.malwareSignature.deleteMany({ where: { id } });
      await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
    });
    this.hashIds.delete(id);
  }

  /** Removes every row and source of the run; tenant generation rows of the run's organizations. */
  async cleanup(): Promise<void> {
    if (this.indicatorIds.size > 0) {
      await this.prisma.threatIndicator.deleteMany({
        where: { id: { in: [...this.indicatorIds] } },
      });
    }
    if (this.hashIds.size > 0) {
      await this.prisma.malwareSignature.deleteMany({ where: { id: { in: [...this.hashIds] } } });
    }
    const sourceIds = [...this.sources.values()];
    if (sourceIds.length > 0) {
      // Rows another code path wrote for these sources (none expected) go first (FK RESTRICT).
      await this.prisma.threatIndicator.deleteMany({ where: { sourceId: { in: sourceIds } } });
      await this.prisma.malwareSignature.deleteMany({ where: { sourceId: { in: sourceIds } } });
      await this.prisma.threatIntelSource.deleteMany({ where: { id: { in: sourceIds } } });
    }
    if (this.orgScopes.size > 0) {
      await this.prisma.threatIntelGeneration.deleteMany({
        where: { scopeKey: { in: [...this.orgScopes].map((id) => orgScopeKey(id)) } },
      });
    }
    await this.bump(null);
    this.indicatorIds.clear();
    this.hashIds.clear();
    this.sources.clear();
    this.orgScopes.clear();
  }
}
