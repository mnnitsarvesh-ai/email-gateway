/**
 * Step ATP-1 (docs/plan/steps/39-atp-threat-intelligence.md §10.5): the threat-intelligence data
 * of the portal end-to-end run. Synthetic rows only, written on the writer with the columns the
 * api and the intel-worker write (never organizations 1, 2, 16946 or user 21416; `.test` names
 * and documentation IP ranges; no secret-shaped values):
 *
 * - tenant `theta` (`e2e-portal-theta`): two own indicators (domain, IP) and its generation row;
 *   a custom role "Threat intel viewer" holding only `threat_intel:read` (the read-only user of
 *   the spec);
 * - a platform feed source `e2e-portal-feed` (plain list on the local fixture host, trust
 *   `high`, enabled with a recorded licence confirmation, next run 30 days ahead so no scheduler
 *   picks it up during the run) with three sync runs (succeeded, partial with the removal guard,
 *   failed with `http_status`) and two feed indicators: `phish.theta-feed.e2e-portal.test`
 *   (critical, confidence 95 → gate malicious) and `suppress-me.theta-feed.e2e-portal.test`
 *   (high, 90; the spec suppresses it);
 * - the platform generation is bumped after every write (consumer caches see the rows at once).
 *
 * The spec creates its own source `e2e-portal-ui-<suffix>` through the portal; `cleanupThreatIntel`
 * removes every `e2e-portal-*` source with its indicators, hashes and runs.
 */
import { createHash } from 'node:crypto';
import { type Prisma, type PrismaClient } from '@email-gateway/database';

export const THETA = { slug: 'e2e-portal-theta', name: 'E2E Portal Theta threat intel' } as const;
export const THETA_DOMAIN = 'theta.e2e-portal.test';
export const TI_SOURCE_PREFIX = 'e2e-portal-';
export const TI_FEED_SOURCE_KEY = 'e2e-portal-feed';
export const TI_FEED_SOURCE_NAME = 'E2E portal feed';
export const TI_FEED_INDICATOR = 'phish.theta-feed.e2e-portal.test';
export const TI_SUPPRESS_INDICATOR = 'suppress-me.theta-feed.e2e-portal.test';
export const THETA_INDICATORS = {
  domain: 'tenant-only.theta.e2e-portal.test',
  ip: '198.51.100.23',
} as const;
export const TI_VIEWER_ROLE = { key: 'e2e-ti-viewer', name: 'Threat intel viewer' } as const;

export interface ThreatIntelState {
  feedSourceId: string;
  feedSourceKey: string;
  feedSourceName: string;
  feedIndicator: string;
  suppressIndicator: string;
  thetaIndicators: { domain: string; ip: string };
  /** The fixture feed URL the spec's own source points at (never fetched by the browser). */
  fixtureFeedUrl: string;
  sourcePrefix: string;
}

const sha = (value: string) => createHash('sha256').update(value, 'utf8').digest('hex');
const MIN = 60_000;
const HOUR = 60 * MIN;
const DAY = 24 * HOUR;

/** `INSERT … ON DUPLICATE KEY UPDATE generation = generation + 1` (TI9). */
export async function bumpGeneration(
  p: PrismaClient,
  scopeKey: string,
  organizationId: bigint | null,
): Promise<void> {
  await p.$executeRaw`INSERT INTO threat_intel_generations (scope_key, organization_id, generation, updated_at)
    VALUES (${scopeKey}, ${organizationId}, 1, NOW(3))
    ON DUPLICATE KEY UPDATE generation = generation + 1, updated_at = NOW(3)`;
}

/** The custom role of the read-only threat-intelligence user (only `threat_intel:read`). */
export async function createViewerRole(p: PrismaClient, orgId: bigint): Promise<bigint> {
  const permission = await p.permission.findUniqueOrThrow({
    where: { key: 'threat_intel:read' },
    select: { id: true },
  });
  const role = await p.role.create({
    data: {
      organizationId: orgId,
      key: TI_VIEWER_ROLE.key,
      name: TI_VIEWER_ROLE.name,
      description: 'Looks up threat intelligence and lists the organization indicators (e2e)',
      isSystem: false,
    },
    select: { id: true },
  });
  await p.rolePermission.create({ data: { roleId: role.id, permissionId: permission.id } });
  return role.id;
}

export async function seedThreatIntel(
  p: PrismaClient,
  theta: { id: bigint },
): Promise<ThreatIntelState> {
  const now = Date.now();
  const at = (ms: number) => new Date(now - ms);

  // Tenant theta's own indicators (TI4).
  for (const [type, value, severity] of [
    ['domain', THETA_INDICATORS.domain, 'high'],
    ['ip', THETA_INDICATORS.ip, 'medium'],
  ] as const) {
    await p.threatIndicator.create({
      data: {
        organizationId: theta.id,
        indicatorType: type,
        value,
        valueSha256: sha(value),
        source: 'tenant',
        severity,
        confidence: 100,
        firstSeenAt: at(3 * DAY),
        lastSeenAt: at(3 * DAY),
        listedAt: at(3 * DAY),
        reason: 'Seeded by the portal e2e run',
        category: type === 'domain' ? 'phishing' : null,
        tags: ['tlp:green'],
      },
    });
  }
  await bumpGeneration(p, `org:${theta.id.toString()}`, theta.id);

  // The platform feed source (enabled after a recorded licence confirmation, D2).
  const licence = {
    licenceName: 'Synthetic e2e licence 1.0',
    licenceUrl: 'https://licences.e2e-portal.test/synthetic',
    termsNote: 'Synthetic data of the portal e2e run; checked by the e2e seed',
  };
  const feedUrl = 'https://feeds.ti-feed.test/lists/plain.txt';
  // The api's licence terms hash: licence fields and the feed URL (ATP-1 review round 1).
  const termsSha = sha(
    `${licence.licenceName}\n${licence.licenceUrl}\n${licence.termsNote}\n${feedUrl}`,
  );
  const source = await p.threatIntelSource.create({
    data: {
      sourceKey: TI_FEED_SOURCE_KEY,
      displayName: TI_FEED_SOURCE_NAME,
      description: 'Seeded by the portal e2e run (synthetic plain list)',
      format: 'plain_list',
      url: feedUrl,
      config: { indicatorType: 'auto' },
      trust: 'high',
      defaultConfidence: 90,
      defaultSeverity: 'high',
      defaultCategory: 'phishing',
      removalMode: 'expire_missing',
      scheduleMinutes: 10_080,
      enabled: true,
      ...licence,
      licenceConfirmedAt: at(2 * DAY),
      licenceTermsSha256: termsSha,
      nextRunAt: new Date(now + 30 * DAY),
      lastSuccessAt: at(2 * HOUR),
      lastFailureAt: at(26 * HOUR),
      activeIndicatorCount: 2,
    },
    select: { id: true, publicId: true },
  });
  const runs: Prisma.ThreatIntelSyncRunCreateManyInput[] = [
    {
      sourceId: source.id,
      trigger: 'retry',
      status: 'failed',
      startedAt: at(26 * HOUR),
      finishedAt: at(26 * HOUR - 2_000),
      durationMs: 2_000,
      httpStatus: 500,
      errorCode: 'http_status',
      warnings: [],
      rejectedByReason: {},
    },
    {
      sourceId: source.id,
      trigger: 'schedule',
      status: 'partial',
      startedAt: at(14 * HOUR),
      finishedAt: at(14 * HOUR - 3_000),
      durationMs: 3_000,
      httpStatus: 200,
      bytesDownloaded: 512n,
      pages: 1,
      entriesTotal: 3,
      entriesAccepted: 2,
      entriesRejected: 1,
      unchanged: 2,
      rejectedByReason: { public_suffix: 1 },
      warnings: ['removal_guard'],
    },
    {
      sourceId: source.id,
      trigger: 'manual',
      status: 'succeeded',
      startedAt: at(2 * HOUR),
      finishedAt: at(2 * HOUR - 1_500),
      durationMs: 1_500,
      httpStatus: 200,
      bytesDownloaded: 640n,
      pages: 1,
      entriesTotal: 2,
      entriesAccepted: 2,
      inserted: 1,
      unchanged: 1,
      rejectedByReason: {},
      warnings: [],
    },
  ];
  await p.threatIntelSyncRun.createMany({ data: runs });
  const last = await p.threatIntelSyncRun.findFirstOrThrow({
    where: { sourceId: source.id },
    orderBy: { startedAt: 'desc' },
    select: { id: true },
  });
  await p.threatIntelSource.update({ where: { id: source.id }, data: { lastRunId: last.id } });
  for (const [value, severity, confidence] of [
    [TI_FEED_INDICATOR, 'critical', 95],
    [TI_SUPPRESS_INDICATOR, 'high', 90],
  ] as const) {
    await p.threatIndicator.create({
      data: {
        organizationId: null,
        indicatorType: 'domain',
        value,
        valueSha256: sha(value),
        source: `feed:${TI_FEED_SOURCE_KEY}`,
        sourceId: source.id,
        severity,
        confidence,
        category: 'phishing',
        firstSeenAt: at(DAY),
        lastSeenAt: at(2 * HOUR),
        listedAt: at(DAY),
        tags: ['tlp:green'],
      },
    });
  }
  await bumpGeneration(p, 'platform', null);
  return {
    feedSourceId: source.publicId,
    feedSourceKey: TI_FEED_SOURCE_KEY,
    feedSourceName: TI_FEED_SOURCE_NAME,
    feedIndicator: TI_FEED_INDICATOR,
    suppressIndicator: TI_SUPPRESS_INDICATOR,
    thetaIndicators: { ...THETA_INDICATORS },
    fixtureFeedUrl: 'https://feeds.ti-feed.test/lists/plain.txt',
    sourcePrefix: TI_SOURCE_PREFIX,
  };
}

/**
 * Removes every platform source of the run (`e2e-portal-*`) with its indicators, hashes and
 * runs (runs cascade), whatever the intel-worker did meanwhile, then bumps the platform
 * generation. Tenant rows go with the organizations (cleanup.ts ORDER).
 */
export async function cleanupThreatIntel(p: PrismaClient): Promise<number> {
  const sources = await p.threatIntelSource.findMany({
    where: { sourceKey: { startsWith: TI_SOURCE_PREFIX } },
    select: { id: true },
  });
  if (sources.length === 0) return 0;
  const ids = sources.map((s) => s.id);
  await p.threatIndicator.deleteMany({ where: { sourceId: { in: ids } } });
  await p.malwareSignature.deleteMany({ where: { sourceId: { in: ids } } });
  await p.threatIntelSource.deleteMany({ where: { id: { in: ids } } });
  await bumpGeneration(p, 'platform', null);
  return ids.length;
}
