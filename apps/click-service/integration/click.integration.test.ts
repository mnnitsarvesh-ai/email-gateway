import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import type { INestApplication } from '@nestjs/common';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { NestFactory } from '@nestjs/core';
import { MetricsService, PrismaService, RedisService } from '@email-gateway/common';
import { PrismaClient } from '@email-gateway/database';
import { bumpGeneration, orgScopeKey, PLATFORM_SCOPE_KEY } from '@email-gateway/threat-intel';
import { urlClickedV1 } from '@email-gateway/event-contracts';
import { normalizeUrl, sha256Hex, signToken } from '@email-gateway/url-security';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { AppModule } from '../src/app.module';
import { ClickMetrics } from '../src/click/click-metrics';
import { createClickIntel, type ClickIntelRedis } from '../src/click/intel';
import { silentLogger } from '../src/click/click.test-support';
import { loadClickConfig, type ClickConfig } from '../src/config';
import { configurePublicApp } from '../src/http/configure';

/**
 * click-service against the live stack (step 4.3 §9): the real MySQL writer through the
 * `gateway_click` account (CLICK_DATABASE_URL), Redis, dns-sink (127.0.0.1:DNS_SINK_HOST_PORT)
 * and url-test (smtp-test profile, through URL_FETCH_TEST_DIAL_MAP). Fixtures are written with
 * the app account (DATABASE_URL); the click account only reads and logs. Values from .env are
 * never printed.
 */

const REPO = resolve(__dirname, '../../..');
const ORG = 910_000_000n + BigInt(Math.floor(Math.random() * 1_000_000));
const MESSAGE = 9_100_000_000_000n + BigInt(Math.floor(Math.random() * 1_000_000_000));
const RECEIVED_AT = new Date(Date.now() - 3_600_000);
const FEED_SOURCE = 'analyst';
const FEED_HOST = `wp4-${MESSAGE}.clean-site.test`;
const fixtures = new PrismaClient({ datasourceUrl: process.env.DATABASE_URL });
const clickClient = new PrismaClient({ datasourceUrl: process.env.CLICK_DATABASE_URL });
const feedIds: bigint[] = [];
const apps: INestApplication[] = [];
// Step ATP-1: tenant indicators need real organizations (`it-ti-click-<run>-*`, FK RESTRICT).
const RUN = MESSAGE.toString(36);
const TI_MESSAGE_A = MESSAGE + 1n;
const TI_MESSAGE_B = MESSAGE + 2n;
const tiOrgs: bigint[] = [];
const tiSources: bigint[] = [];
let tiPlanId: bigint | undefined;

let config: ClickConfig;
let app: INestApplication;

async function startApp(overrides: Record<string, string> = {}): Promise<INestApplication> {
  // Writes (with their generation bump) and clicks follow each other within a second: no memo.
  const cfg = loadClickConfig({ ...process.env, TI_GENERATION_MEMO_MS: '0', ...overrides });
  const nest = await NestFactory.create<NestExpressApplication>(
    AppModule.forRoot(cfg, silentLogger()),
    { logger: false },
  );
  configurePublicApp(nest, { trustProxyHops: 0, hsts: false, logger: silentLogger() });
  await nest.init();
  apps.push(nest);
  return nest;
}

async function addUrl(
  seq: number,
  url: string,
  scan: { verdict: 'clean' | 'suspicious' | 'malicious' | 'unknown' } | null,
  target: { organizationId: bigint; messageId: bigint } = {
    organizationId: ORG,
    messageId: MESSAGE,
  },
): Promise<string> {
  const result = normalizeUrl(url);
  if (!result.ok) throw new Error('fixture URL does not normalize');
  const n = result.url;
  const { organizationId, messageId } = target;
  await fixtures.messageUrl.create({
    data: {
      receivedAt: RECEIVED_AT,
      messageId,
      organizationId,
      urlSeq: seq,
      url: n.stored,
      urlSha256: n.sha256,
      scheme: n.scheme,
      host: n.host,
      unicodeHost: n.unicodeHost,
      registrableDomain: n.registrableDomain,
      hostKind: n.hostKind,
      port: n.port,
      truncated: n.truncated,
      flags: n.flags,
      sources: { html_href: 1 },
      occurrences: 1,
      firstLifecycleRound: 0,
      extractorVersion: 'url-extract/1',
    },
  });
  if (scan) {
    await fixtures.urlScanResult.create({
      data: {
        receivedAt: RECEIVED_AT,
        messageId,
        organizationId,
        scanId: 1n,
        urlSeq: seq,
        urlSha256: n.sha256,
        verdict: scan.verdict,
        reasonCodes: scan.verdict === 'clean' ? ['clean.no_findings'] : ['url.fetch_not_performed'],
        reputation: [],
        lookalike: [],
        fetchStatus: 'not_attempted',
        rewritten: true,
        dynamicRequested: false,
        fetchCache: 'none',
        durationMs: 1,
      },
    });
  }
  return signToken(
    {
      organizationId,
      messageId,
      receivedAtMs: RECEIVED_AT.getTime(),
      urlSeq: seq,
      expiresAt: Math.floor(Date.now() / 1000) + 86_400,
    },
    config.tokenKeys.current,
  );
}

async function events(): Promise<
  Array<{
    decision: string;
    verdict: string | null;
    reasonCodes: unknown;
    publicId: string;
    clientNetwork: string | null;
    recheck: unknown;
  }>
> {
  return fixtures.urlClickEvent.findMany({
    where: { messageId: MESSAGE, messageReceivedAt: RECEIVED_AT },
    orderBy: { id: 'asc' },
    select: {
      decision: true,
      verdict: true,
      reasonCodes: true,
      publicId: true,
      clientNetwork: true,
      recheck: true,
    },
  });
}

async function waitForEvents(
  count: number,
  timeoutMs = 10_000,
): Promise<Awaited<ReturnType<typeof events>>> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const rows = await events();
    if (rows.length >= count || Date.now() > deadline) return rows;
    await new Promise((r) => setTimeout(r, 100));
  }
}

/** Holds a WRITE lock on url_click_events for `seconds` (root inside the mysql container). */
function lockClickEvents(seconds: number): Promise<void> {
  return new Promise((resolveLock, reject) => {
    const database = process.env.MYSQL_DATABASE ?? 'email_gateway';
    const child = spawn(
      'docker',
      [
        'compose',
        'exec',
        '-T',
        'mysql',
        'sh',
        '-c',
        `MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot -e "LOCK TABLES \\\`${database}\\\`.url_click_events WRITE; SELECT SLEEP(${seconds}); UNLOCK TABLES;"`,
      ],
      { cwd: REPO, stdio: ['ignore', 'ignore', 'ignore'] },
    );
    child.once('error', reject);
    child.once('exit', () => resolveLock());
  });
}

beforeAll(async () => {
  config = loadClickConfig(process.env);
  app = await startApp();
});

afterAll(async () => {
  for (const nest of apps) await nest.close();
  const messageId = { in: [MESSAGE, TI_MESSAGE_A, TI_MESSAGE_B] };
  await fixtures.urlClickEvent.deleteMany({ where: { messageId } });
  await fixtures.urlScanResult.deleteMany({ where: { messageId } });
  await fixtures.urlDynamicInspection.deleteMany({ where: { messageId } });
  await fixtures.messageUrl.deleteMany({ where: { messageId } });
  await fixtures.messageOutbox.deleteMany({
    where: {
      eventType: 'mail.url.clicked.v1',
      aggregateId: { in: [TI_MESSAGE_A.toString(), TI_MESSAGE_B.toString()] },
    },
  });
  // The test organization does not exist: its click events must not stay in the outbox (an
  // event-relay without the step 4.3 registry would retry them as unknown_event_type).
  await fixtures.messageOutbox.deleteMany({
    where: {
      eventType: 'mail.url.clicked.v1',
      aggregateId: MESSAGE.toString(),
      organizationId: ORG,
    },
  });
  if (feedIds.length > 0)
    await fixtures.threatIndicator.deleteMany({ where: { id: { in: feedIds } } });
  if (tiSources.length > 0)
    await fixtures.threatIntelSource.deleteMany({ where: { id: { in: tiSources } } });
  if (tiOrgs.length > 0) {
    await fixtures.threatIntelGeneration.deleteMany({
      where: { scopeKey: { in: tiOrgs.map((id) => orgScopeKey(id)) } },
    });
    await fixtures.organization.deleteMany({ where: { id: { in: tiOrgs } } });
  }
  if (tiPlanId !== undefined)
    await fixtures.organizationPlan.deleteMany({ where: { id: tiPlanId } });
  await bumpGeneration(fixtures, PLATFORM_SCOPE_KEY);
  await fixtures.$disconnect();
  await clickClient.$disconnect();
});

describe('gateway_click account (U14 grants)', () => {
  it('step ATP-1: reads the permitted threat-intel columns only (column-level grant)', async () => {
    await expect(
      clickClient.$queryRawUnsafe(
        'SELECT id, trust, enabled, status FROM threat_intel_sources LIMIT 1',
      ),
    ).resolves.toBeDefined();
    await expect(
      clickClient.$queryRawUnsafe('SELECT scope_key, generation FROM threat_intel_generations'),
    ).resolves.toBeDefined();
    await expect(
      clickClient.$queryRawUnsafe('SELECT credential_ciphertext FROM threat_intel_sources LIMIT 1'),
    ).rejects.toThrow(/1143|denied/i);
    await expect(
      clickClient.$executeRawUnsafe(
        'UPDATE threat_intel_generations SET generation = 0 WHERE 1 = 0',
      ),
    ).rejects.toThrow(/1142|denied/i);
  });

  it('reads its tables and nothing else', async () => {
    await expect(
      clickClient.$queryRawUnsafe('SELECT COUNT(*) FROM message_urls'),
    ).resolves.toBeDefined();
    await expect(
      clickClient.$queryRawUnsafe('SELECT id FROM email_messages LIMIT 1'),
    ).rejects.toThrow(/1142|denied/i);
    await expect(
      clickClient.$queryRawUnsafe('SELECT id FROM organizations LIMIT 1'),
    ).rejects.toThrow(/1142|denied/i);
    await expect(
      clickClient.$queryRawUnsafe('SELECT id FROM url_click_events LIMIT 1'),
    ).rejects.toThrow(/1142|denied/i);
  });

  it('inserts only into url_click_events and message_outbox', async () => {
    await expect(
      clickClient.$executeRawUnsafe(
        "INSERT INTO message_urls (received_at, message_id, organization_id, url_seq, url, url_sha256, scheme, host, host_kind, sources, occurrences, first_lifecycle_round, extractor_version) VALUES (NOW(3), 1, 1, 1, 'http://a.test/', REPEAT('a',64), 'http', 'a.test', 'domain', '{}', 1, 0, 'x')",
      ),
    ).rejects.toThrow(/1142|denied/i);
    await expect(
      clickClient.$executeRawUnsafe('DELETE FROM url_click_events WHERE id = 0'),
    ).rejects.toThrow(/1142|denied/i);
    await expect(
      clickClient.$executeRawUnsafe('UPDATE threat_indicators SET reason = NULL WHERE id = 0'),
    ).rejects.toThrow(/1142|denied/i);
    await expect(
      clickClient.$executeRawUnsafe('DELETE FROM message_outbox WHERE id = 0'),
    ).rejects.toThrow(/1142|denied/i);
  });
});

describe('time of click (live stack)', () => {
  it('clean → 302; after a feed row is added → block page + event + outbox (time-of-click)', async () => {
    const url = `http://${FEED_HOST}/landing?a=1`;
    const token = await addUrl(0, url, { verdict: 'clean' });
    const allowed = await request(app.getHttpServer()).get(`/c/${token}`).expect(302);
    expect(allowed.headers.location).toBe(url);

    const value = FEED_HOST.split('.').slice(-3).join('.');
    // As the api writes it: the row and its platform generation bump in one transaction (TI9),
    // so the negative cache entry of the first click is never served again.
    const feed = await fixtures.$transaction(async (tx) => {
      const row = await tx.threatIndicator.create({
        data: {
          indicatorType: 'domain',
          value,
          valueSha256: sha256Hex(value),
          source: FEED_SOURCE,
          severity: 'high',
          category: 'phishing',
          confidence: 90,
          firstSeenAt: new Date(),
          lastSeenAt: new Date(),
          reason: 'step 4.3 WP4 click-service integration test',
        },
        select: { id: true },
      });
      await bumpGeneration(tx, PLATFORM_SCOPE_KEY);
      return row;
    });
    feedIds.push(feed.id);
    const blocked = await request(app.getHttpServer()).get(`/c/${token}`).expect(403);
    const rows = await waitForEvents(2);
    expect(rows.map((r) => r.decision)).toEqual(['allowed', 'blocked']);
    expect(rows[1]?.verdict).toBe('malicious');
    expect(rows[1]?.reasonCodes).toContain('url.feed_malicious');
    expect(blocked.text).toContain(rows[1]?.publicId);
    expect(rows[0]?.clientNetwork).toMatch(/\/(24|48)$/);

    const outbox = await fixtures.messageOutbox.findMany({
      where: { eventType: 'mail.url.clicked.v1', aggregateId: MESSAGE.toString() },
      select: { organizationId: true, aggregateType: true, payload: true },
    });
    expect(outbox).toHaveLength(2);
    for (const row of outbox) {
      expect(row.organizationId).toBe(ORG);
      expect(row.aggregateType).toBe('message');
      const payload = urlClickedV1.parse(row.payload);
      expect(JSON.stringify(payload)).not.toContain(FEED_HOST);
    }
  });

  it('shortener → chain re-resolved through the guard → 302 to the stored short URL', async () => {
    const token = await addUrl(1, 'http://short-link.test/s/clean', { verdict: 'unknown' });
    const res = await request(app.getHttpServer()).get(`/c/${token}`);
    expect(res.status).toBe(302);
    expect(res.headers.location).toBe('http://short-link.test/s/clean');
    const rows = await waitForEvents(3);
    expect(rows[2]?.recheck).toMatchObject({ chain: expect.stringMatching(/fresh|cached/) });
    expect(rows[2]?.reasonCodes).toEqual(
      expect.arrayContaining(['url.shortened', 'url.redirected']),
    );
  });

  it('SSRF redirect at click time → redirect_blocked_internal → warn page', async () => {
    const token = await addUrl(2, 'http://short-link.test/s/metadata', null);
    const res = await request(app.getHttpServer()).get(`/c/${token}`).expect(200);
    expect(res.text).toContain('short-link.test');
    const rows = await waitForEvents(4);
    expect(rows[3]?.decision).toBe('warned');
    expect(rows[3]?.reasonCodes).toContain('url.redirect_blocked_internal');
  });

  it('recheck budget exceeded → unknown → policy (warn), response bounded', async () => {
    const budgetApp = await startApp({ CLICK_RECHECK_BUDGET_MS: '1200' });
    const token = await addUrl(3, 'http://slow-site.test/x', { verdict: 'unknown' });
    const started = Date.now();
    await request(budgetApp.getHttpServer()).get(`/c/${token}`).expect(200);
    expect(Date.now() - started).toBeLessThan(4000);
    const rows = await waitForEvents(5);
    expect(rows[4]).toMatchObject({ decision: 'warned', verdict: 'unknown' });
    expect(rows[4]?.reasonCodes).toContain('url.fetch_timeout');
  });

  it('a slow database write keeps the response bounded; the event lands afterwards', async () => {
    const token = await addUrl(4, `http://${FEED_HOST}/other`, { verdict: 'clean' });
    const lock = lockClickEvents(4);
    await new Promise((r) => setTimeout(r, 800)); // the lock is held
    const started = Date.now();
    const res = await request(app.getHttpServer()).get(`/c/${token}`);
    const elapsed = Date.now() - started;
    expect(res.status).toBe(403); // the feed row of the first test covers the whole domain
    expect(elapsed).toBeLessThan(2500);
    await lock;
    const rows = await waitForEvents(6, 15_000);
    expect(rows).toHaveLength(6);
  });

  it('IP reputation at click time: bad-ip-host.test resolves to an RBL-listed address → warn', async () => {
    // dns-sink answers 203.0.113.66 (listed on the test RBL, nothing listens there); the
    // address is looked up in parallel with the chain, so the listing is found even though the
    // fetch cannot complete within the budget.
    const token = await addUrl(6, 'http://bad-ip-host.test/x', { verdict: 'clean' });
    const res = await request(app.getHttpServer()).get(`/c/${token}`);
    expect(res.status).toBe(200);
    const rows = await waitForEvents(7, 15_000);
    expect(rows[6]?.decision).toBe('warned');
    expect(rows[6]?.verdict).not.toBe('clean');
    expect(rows[6]?.reasonCodes).toContain('url.dnsbl_spam');
  });

  it('rate limits in the real Redis (Lua window with expiry)', async () => {
    const limited = await startApp({ CLICK_RATE_LIMIT_TOKEN_PER_MINUTE: '2' });
    const token = await addUrl(5, 'http://clean-site.test/rate-limit', { verdict: 'clean' });
    await request(limited.getHttpServer()).get(`/c/${token}`);
    await request(limited.getHttpServer()).get(`/c/${token}`);
    await request(limited.getHttpServer()).get(`/c/${token}`).expect(429);
    const redis = limited.get(RedisService).client;
    const keys = await redis.keys('eg:click:rl:v1:tok:*');
    expect(keys.length).toBeGreaterThan(0);
    const ttl = await redis.pttl(keys[0] as string);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(60_000);
  });

  it('readiness checks MySQL (click account) and Redis', async () => {
    await expect(app.get(PrismaService).checkHealth()).resolves.toBeUndefined();
    await expect(app.get(RedisService).checkHealth()).resolves.toBeUndefined();
  });
});

/** A real organization for tenant indicators (FK RESTRICT on threat_indicators). */
async function tiOrganization(label: string): Promise<bigint> {
  if (tiPlanId === undefined) {
    const plan = await fixtures.organizationPlan.create({
      data: {
        code: `it-ti-click-${RUN}`,
        name: 'click-service threat-intel integration',
        defaultLimits: {},
        defaultFeatures: {},
      },
    });
    tiPlanId = plan.id;
  }
  const org = await fixtures.organization.create({
    data: {
      slug: `it-ti-click-${RUN}-${label}`,
      name: `TI click ${label}`,
      planId: tiPlanId,
      dataRegion: 'ap-south-1',
      status: 'active',
    },
  });
  tiOrgs.push(org.id);
  return org.id;
}

/** A feed source of a trust tier (enabled, never scheduled: next run a year ahead). */
async function tiSource(trust: 'high' | 'medium' | 'low'): Promise<{ id: bigint; key: string }> {
  const key = `it-ti-click-${RUN}-${trust}`;
  const row = await fixtures.threatIntelSource.create({
    data: {
      sourceKey: key,
      displayName: key,
      format: 'plain_list',
      url: 'https://feeds.ti-feed.test/lists/plain.txt',
      config: { format: 'plain_list', indicatorType: 'auto' },
      trust,
      removalMode: 'expire_missing',
      enabled: true,
      nextRunAt: new Date(Date.now() + 365 * 86_400_000),
    },
    select: { id: true },
  });
  tiSources.push(row.id);
  return { id: row.id, key };
}

/** A domain indicator written with its generation bump (platform feed row or tenant row). */
async function tiIndicator(
  value: string,
  options: { source?: { id: bigint; key: string }; organizationId?: bigint; confidence?: number },
): Promise<bigint> {
  const tenant = options.organizationId ?? null;
  return fixtures.$transaction(async (tx) => {
    const row = await tx.threatIndicator.create({
      data: {
        organizationId: tenant,
        indicatorType: 'domain',
        value,
        valueSha256: sha256Hex(value),
        source: tenant !== null ? 'tenant' : `feed:${options.source!.key}`,
        sourceId: tenant !== null ? null : options.source!.id,
        severity: 'critical',
        category: 'phishing',
        confidence: options.confidence ?? 100,
        firstSeenAt: new Date(),
        lastSeenAt: new Date(),
        reason: 'step ATP-1 click-service integration test',
      },
      select: { id: true },
    });
    await bumpGeneration(tx, tenant === null ? PLATFORM_SCOPE_KEY : orgScopeKey(tenant));
    feedIds.push(row.id);
    return row.id;
  });
}

describe('threat intelligence at click time (step ATP-1 TI5, TI9)', () => {
  it('a low-trust feed row listed after the scan → suspicious → the tenant click policy (warn)', async () => {
    const lowHost = `ti-low-${RUN}.clean-site.test`;
    const token = await addUrl(20, `http://${lowHost}/x`, { verdict: 'clean' });
    await request(app.getHttpServer()).get(`/c/${token}`).expect(302);
    await tiIndicator(lowHost, { source: await tiSource('low') });
    const res = await request(app.getHttpServer()).get(`/c/${token}`);
    expect(res.status).toBe(200);
    const rows = await events();
    const last = rows.at(-1)!;
    expect(last.decision).toBe('warned');
    expect(last.reasonCodes).toContain('url.feed_suspicious');
    expect(last.reasonCodes).not.toContain('url.feed_malicious');
  });

  it('a high-trust gated feed row blocks; a tenant indicator affects only its organization', async () => {
    const highHost = `ti-high-${RUN}.clean-site.test`;
    const tenantHost = `ti-tenant-${RUN}.clean-site.test`;
    const orgA = await tiOrganization('a');
    const orgB = await tiOrganization('b');
    await tiIndicator(highHost, { source: await tiSource('high'), confidence: 90 });
    const high = await addUrl(21, `http://${highHost}/x`, { verdict: 'clean' });
    await request(app.getHttpServer()).get(`/c/${high}`).expect(403);

    await tiIndicator(tenantHost, { organizationId: orgA });
    const a = await addUrl(
      30,
      `http://${tenantHost}/x`,
      { verdict: 'clean' },
      {
        organizationId: orgA,
        messageId: TI_MESSAGE_A,
      },
    );
    const b = await addUrl(
      31,
      `http://${tenantHost}/x`,
      { verdict: 'clean' },
      {
        organizationId: orgB,
        messageId: TI_MESSAGE_B,
      },
    );
    await request(app.getHttpServer()).get(`/c/${a}`).expect(403);
    await request(app.getHttpServer()).get(`/c/${b}`).expect(302);
    const blocked = await fixtures.urlClickEvent.findFirst({
      where: { messageId: TI_MESSAGE_A, messageReceivedAt: RECEIVED_AT },
      select: { reasonCodes: true },
    });
    expect(blocked?.reasonCodes).toContain('url.tenant_indicator_malicious');
  });

  it('Redis unavailable → the lookup reads MySQL through the gateway_click account', async () => {
    const failing: ClickIntelRedis = {
      mget: () => Promise.reject(new Error('redis down')),
      set: () => Promise.reject(new Error('redis down')),
      hincrby: () => Promise.reject(new Error('redis down')),
      expire: () => Promise.reject(new Error('redis down')),
    };
    const host = `ti-nocache-${RUN}.clean-site.test`;
    const source = await tiSource('medium');
    await tiIndicator(host, { source, confidence: 100 });
    const metrics = new ClickMetrics(new MetricsService({ service: 'click-it-ti' }));
    const intel = createClickIntel({
      config: { ...config, TI_GENERATION_MEMO_MS: 0 },
      prisma: clickClient,
      redis: failing,
      metrics,
    });
    const rows = await intel.feedQuery(
      'domain',
      [sha256Hex(host)],
      null,
      AbortSignal.timeout(5_000),
    );
    expect(rows).toEqual([
      expect.objectContaining({ scope: 'platform', trust: 'medium', sourceKind: 'feed' }),
    ]);
  });
});
