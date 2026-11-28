import { AdvisoryLocks, MetricsService } from '@email-gateway/common';
import { Prisma, PrismaClient } from '@email-gateway/database';
import { createLogger, type Logger } from '@email-gateway/logger';
import { feedSourceName } from '@email-gateway/security-contracts';
import { ThreatIntelCredentialCipher } from '@email-gateway/threat-intel';
import type { DnsBackendFactory } from '@email-gateway/url-security';
import { execFileSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import Redis from 'ioredis';
import { IntelComponents } from '../../src/components';
import { loadIntelWorkerConfig, type IntelWorkerConfig } from '../../src/config';
import { IntelMetrics } from '../../src/metrics/intel-metrics';

/**
 * Harness of the intel-worker integration suites (step ATP-1 §10.3): the real MySQL writer (the
 * worker on its own `gateway_intel` account; fixtures written and removed with the application
 * account, which may create sources), Redis (database 1, so sightings buckets never mix with other
 * suites on database 0) and an in-process copy of the `ti-feed-test` fixture server
 * (infrastructure/ti-feed-test/server.mjs) on 127.0.0.1 with a throwaway test CA (openssl CLI).
 * The worker resolves `feeds.ti-feed.test` / `mirror.ti-feed.test` to 203.0.113.30 through a fake
 * DNS backend and the TEST-ONLY dial map sends that address to the fixture's ports. Nothing
 * reaches the Internet; sources are `it-ti-w3-*`; every row created is removed.
 */

const repoRoot = resolve(__dirname, '../../../..');
export const FIXTURE_IP = '203.0.113.30';
export const SOURCE_PREFIX = 'it-ti-w3-';

interface FixtureModule {
  startTiFeedTest(options: {
    host?: string;
    httpPort?: number;
    httpsPort?: number;
    adminPort?: number | null;
    tls?: { cert: string; key: string };
  }): Promise<{
    ports: { http: number; https: number | null; admin: number | null };
    fixture: FixtureState;
    close(): Promise<void>;
  }>;
}

export interface FixtureEntry {
  value: string;
  type?: 'domain' | 'url' | 'ip' | 'cidr' | 'file_sha256' | 'email';
  severity?: 'low' | 'medium' | 'high' | 'critical';
  confidence?: number;
  category?: string;
  expires?: string;
  tags?: string[];
  revoked?: boolean;
  toIds?: boolean;
}

export interface FixtureRequest {
  method: string;
  scheme: string;
  host: string;
  path: string;
  query: string;
  headerNames: string[];
}

export interface FixtureState {
  applyScenario(doc: Record<string, unknown>): void;
  reset(): void;
  readonly requests: FixtureRequest[];
}

/** A throwaway CA and a leaf for the fixture names (never committed, deleted after reading). */
function generatePki(): { ca: string; cert: string; key: string } {
  const dir = mkdtempSync(join(tmpdir(), 'intel-worker-pki-'));
  const run = (args: string[]) => execFileSync('openssl', args, { stdio: 'ignore' });
  try {
    run([
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-sha256',
      '-days',
      '2',
      '-subj',
      '/CN=intel-worker test CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
      '-keyout',
      join(dir, 'ca.key'),
      '-out',
      join(dir, 'ca.pem'),
    ]);
    run([
      'req',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-sha256',
      '-subj',
      '/CN=feeds.ti-feed.test',
      '-keyout',
      join(dir, 'leaf.key'),
      '-out',
      join(dir, 'leaf.csr'),
    ]);
    writeFileSync(
      join(dir, 'ext.cnf'),
      `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:feeds.ti-feed.test,DNS:mirror.ti-feed.test,IP:${FIXTURE_IP}\n`,
    );
    run([
      'x509',
      '-req',
      '-in',
      join(dir, 'leaf.csr'),
      '-CA',
      join(dir, 'ca.pem'),
      '-CAkey',
      join(dir, 'ca.key'),
      '-CAcreateserial',
      '-days',
      '2',
      '-sha256',
      '-extfile',
      join(dir, 'ext.cnf'),
      '-out',
      join(dir, 'leaf.pem'),
    ]);
    return {
      ca: readFileSync(join(dir, 'ca.pem'), 'utf8'),
      cert: readFileSync(join(dir, 'leaf.pem'), 'utf8'),
      key: readFileSync(join(dir, 'leaf.key'), 'utf8'),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** Fake DNS: the fixture names answer 203.0.113.30, everything else is NXDOMAIN. */
export const fixtureDns: DnsBackendFactory = () => ({
  resolve4: (name: string) =>
    name === 'feeds.ti-feed.test' || name === 'mirror.ti-feed.test'
      ? Promise.resolve([FIXTURE_IP])
      : Promise.reject(Object.assign(new Error('nxdomain'), { code: 'ENOTFOUND' })),
  resolve6: () => Promise.reject(Object.assign(new Error('nodata'), { code: 'ENODATA' })),
  cancel: () => undefined,
});

/** Captured log lines (assertions: a credential never appears). */
export class LogCapture {
  readonly lines: string[] = [];
  write(line: string): void {
    this.lines.push(line);
  }
  get text(): string {
    return this.lines.join('');
  }
}

export interface Harness {
  admin: PrismaClient;
  intel: PrismaClient;
  redis: Redis;
  fixture: FixtureState;
  ports: { http: number; https: number; admin: number };
  caFile: string;
  config: IntelWorkerConfig;
  cipher: ThreatIntelCredentialCipher;
  logs: LogCapture;
  logger: Logger;
  /** Builds components (and their lock connection) with config overrides. */
  components(
    overrides?: Record<string, string>,
  ): Promise<{ components: IntelComponents; metrics: MetricsService; locks: AdvisoryLocks }>;
  close(): Promise<void>;
}

const opened: { locks: AdvisoryLocks[] } = { locks: [] };

export async function startHarness(): Promise<Harness> {
  const databaseUrl = process.env.DATABASE_URL;
  const intelUrl = process.env.INTEL_DATABASE_URL;
  const redisUrl = process.env.REDIS_URL;
  if (!databaseUrl || !intelUrl || !redisUrl)
    throw new Error('DATABASE_URL, INTEL_DATABASE_URL and REDIS_URL are required (.env)');
  const pki = generatePki();
  const pkiDir = mkdtempSync(join(tmpdir(), 'intel-worker-ca-'));
  const caFile = join(pkiDir, 'ca.pem');
  writeFileSync(caFile, pki.ca);
  const module = (await import(
    pathToFileURL(join(repoRoot, 'infrastructure/ti-feed-test/server.mjs')).href
  )) as FixtureModule;
  const server = await module.startTiFeedTest({
    host: '127.0.0.1',
    httpPort: 0,
    httpsPort: 0,
    adminPort: 0,
    tls: { cert: pki.cert, key: pki.key },
  });
  const ports = {
    http: server.ports.http,
    https: server.ports.https ?? 0,
    admin: server.ports.admin ?? 0,
  };
  const admin = new PrismaClient({ datasourceUrl: databaseUrl });
  const intel = new PrismaClient({ datasourceUrl: intelUrl });
  const redisDb1 = redisUrl.replace(/\/\d*$/, '') + '/1';
  const redis = new Redis(redisDb1, { maxRetriesPerRequest: 2 });
  const logs = new LogCapture();
  const logger = createLogger({ service: 'intel-worker-it', level: 'debug', destination: logs });
  const baseEnv = {
    ...process.env,
    APP_ENV: 'ci',
    REDIS_URL: redisDb1,
    TI_ALLOW_HTTP_SOURCES: 'true',
    TI_FETCH_TEST_ALLOW_CIDRS: '203.0.113.0/24',
    TI_FETCH_TEST_DIAL_MAP: `${FIXTURE_IP}:80=127.0.0.1:${ports.http},${FIXTURE_IP}:443=127.0.0.1:${ports.https}`,
    URL_FETCH_CA_FILE: caFile,
    TI_FETCH_CONNECT_TIMEOUT_MS: '3000',
    TI_FETCH_TIMEOUT_MS: '15000',
    TI_RSPAMD_MAP_ENABLED: 'true',
    TI_SYNC_CONCURRENCY: '2',
    TI_PROTECTED_DOMAINS: 'mail-gateway.test',
  };
  const config = loadIntelWorkerConfig(baseEnv);
  return {
    admin,
    intel,
    redis,
    fixture: server.fixture,
    ports,
    caFile,
    config,
    cipher: ThreatIntelCredentialCipher.fromConfig(config),
    logs,
    logger,
    components(overrides = {}) {
      const cfg = loadIntelWorkerConfig({ ...baseEnv, ...overrides });
      const service = new MetricsService({ service: 'intel-worker-it' });
      const locks = new AdvisoryLocks(intelUrl);
      opened.locks.push(locks);
      const components = new IntelComponents({
        config: cfg,
        prisma: intel,
        redis,
        locks,
        metrics: new IntelMetrics(service),
        logger,
        dnsBackendFactory: fixtureDns,
      });
      return Promise.resolve({ components, metrics: service, locks });
    },
    async close() {
      for (const locks of opened.locks.splice(0)) await locks.close().catch(() => undefined);
      await server.close();
      await redis.quit().catch(() => undefined);
      await admin.$disconnect();
      await intel.$disconnect();
      rmSync(pkiDir, { recursive: true, force: true });
    },
  };
}

export interface SourceInput {
  key?: string;
  format: 'plain_list' | 'csv' | 'json' | 'stix_taxii' | 'misp_feed';
  url: string;
  config: unknown;
  trust?: 'high' | 'medium' | 'low';
  defaultConfidence?: number;
  defaultSeverity?: 'low' | 'medium' | 'high' | 'critical';
  defaultCategory?: string | null;
  defaultTtlDays?: number | null;
  removalMode?: 'expire_missing' | 'keep_until_expiry';
  scheduleMinutes?: number;
  enabled?: boolean;
  rspamdExport?: boolean;
  authKind?: 'none' | 'header' | 'basic' | 'bearer';
  authHeaderName?: string | null;
  credential?:
    | { kind: 'header' | 'bearer'; value: string }
    | { kind: 'basic'; username: string; password: string };
  nextRunAt?: Date | null;
}

export interface CreatedSource {
  id: bigint;
  key: string;
  publicId: string;
}

/** Creates a source with the application account (the intel account may not insert sources). */
export async function createSource(h: Harness, input: SourceInput): Promise<CreatedSource> {
  const key = input.key ?? `${SOURCE_PREFIX}${randomBytes(4).toString('hex')}`;
  const publicId = randomUUID();
  const credentialVersion = input.credential ? 1 : 0;
  const ciphertext = input.credential
    ? h.cipher.encryptCredential(input.credential, { sourcePublicId: publicId, credentialVersion })
        .ciphertext
    : null;
  await h.admin.$executeRaw(Prisma.sql`
    INSERT INTO threat_intel_sources (public_id, source_key, display_name, format, url, config,
           auth_kind, auth_header_name, credential_ciphertext, credential_version, credential_set_at,
           trust, default_confidence, default_severity, default_category, default_ttl_days,
           removal_mode, schedule_minutes, enabled, status, rspamd_export, next_run_at, created_at,
           updated_at)
    VALUES (${publicId}, ${key}, ${`Synthetic ${key}`}, ${input.format}, ${input.url},
           CAST(${JSON.stringify(input.config)} AS JSON), ${input.authKind ?? (input.credential ? input.credential.kind : 'none')},
           ${input.authHeaderName ?? null}, ${ciphertext}, ${credentialVersion}, ${ciphertext ? new Date() : null},
           ${input.trust ?? 'high'}, ${input.defaultConfidence ?? 90}, ${input.defaultSeverity ?? 'high'},
           ${input.defaultCategory === undefined ? 'phishing' : input.defaultCategory}, ${input.defaultTtlDays ?? null},
           ${input.removalMode ?? 'expire_missing'}, ${input.scheduleMinutes ?? 60}, ${input.enabled ?? true}, 'active',
           ${input.rspamdExport ?? false}, ${input.nextRunAt === undefined ? null : input.nextRunAt}, NOW(3), NOW(3))`);
  const [row] = await h.admin.$queryRaw<{ id: bigint }[]>(
    Prisma.sql`SELECT id FROM threat_intel_sources WHERE public_id = ${publicId}`,
  );
  if (!row) throw new Error('source not created');
  return { id: BigInt(row.id), key, publicId };
}

export interface IndicatorRow {
  id: bigint;
  indicator_type: string;
  value: string;
  severity: string;
  confidence: number;
  category: string | null;
  expires_at: Date | null;
  last_seen_at: Date;
  listed_at: Date;
  external_id: string | null;
  tags: unknown;
  status: string;
  hit_count: number;
  last_hit_at: Date | null;
  source_id: bigint | null;
}

/** Raw rows: counters (INT UNSIGNED arrive as bigint) become numbers; ids stay bigint. */
export function plain<T extends object>(rows: T[]): T[] {
  return rows.map(
    (row) =>
      Object.fromEntries(
        Object.entries(row).map(([k, v]) => [
          k,
          typeof v === 'bigint' && k !== 'id' && !k.endsWith('_id') && k !== 'bytes_downloaded'
            ? Number(v)
            : v,
        ]),
      ) as T,
  );
}

export async function indicators(h: Harness, source: CreatedSource): Promise<IndicatorRow[]> {
  return plain(
    await h.admin.$queryRaw<IndicatorRow[]>(Prisma.sql`
    SELECT id, indicator_type, value, severity, confidence, category, expires_at, last_seen_at, listed_at,
           external_id, tags, status, hit_count, last_hit_at, source_id
      FROM threat_indicators WHERE source = ${feedSourceName(source.key)} ORDER BY value`),
  );
}

export async function hashes(h: Harness, source: CreatedSource) {
  return plain(
    await h.admin.$queryRaw<
      {
        id: bigint;
        sha256: string;
        confidence: number;
        severity: string;
        expires_at: Date | null;
        source_id: bigint;
      }[]
    >(Prisma.sql`
    SELECT id, sha256, confidence, severity, expires_at, source_id FROM malware_signatures
     WHERE source = ${feedSourceName(source.key)} ORDER BY sha256`),
  );
}

/** The active (unexpired) values of a source. */
export async function activeValues(h: Harness, source: CreatedSource): Promise<string[]> {
  const now = Date.now();
  return (await indicators(h, source))
    .filter((r) => r.expires_at === null || r.expires_at.getTime() > now)
    .map((r) => r.value)
    .sort();
}

export async function sourceRow(h: Harness, source: CreatedSource) {
  const [row] = plain(
    await h.admin.$queryRaw<
      {
        enabled: number;
        status: string;
        sync_cursor: unknown;
        sync_requested_at: Date | null;
        next_run_at: Date | null;
        last_run_id: bigint | null;
        last_success_at: Date | null;
        last_failure_at: Date | null;
        consecutive_failures: number;
        last_error_code: string | null;
        active_indicator_count: number;
        version: number;
      }[]
    >(Prisma.sql`
    SELECT enabled, status, sync_cursor, sync_requested_at, next_run_at, last_run_id, last_success_at,
           last_failure_at, consecutive_failures, last_error_code, active_indicator_count, version
      FROM threat_intel_sources WHERE id = ${source.id}`),
  );
  return row;
}

export async function runs(h: Harness, source: CreatedSource) {
  return plain(
    await h.admin.$queryRaw<
      {
        id: bigint;
        trigger: string;
        status: string;
        error_code: string | null;
        http_status: number | null;
        pages: number;
        bytes_downloaded: bigint;
        entries_total: number;
        entries_accepted: number;
        entries_rejected: number;
        inserted: number;
        updated: number;
        unchanged: number;
        reactivated: number;
        removed: number;
        warnings: unknown;
        rejected_by_reason: unknown;
        finished_at: Date | null;
      }[]
    >(Prisma.sql`
    SELECT id, \`trigger\`, status, error_code, http_status, pages, bytes_downloaded, entries_total,
           entries_accepted, entries_rejected, inserted, updated, unchanged, reactivated, removed,
           warnings, rejected_by_reason, finished_at
      FROM threat_intel_sync_runs WHERE source_id = ${source.id} ORDER BY id`),
  );
}

export async function platformGeneration(h: Harness): Promise<bigint> {
  const [row] = await h.admin.$queryRaw<{ generation: bigint }[]>(
    Prisma.sql`SELECT generation FROM threat_intel_generations WHERE scope_key = 'platform'`,
  );
  return BigInt(row?.generation ?? 0);
}

/** Removes every row of the suite's sources (indicators, hashes, runs by cascade, sources). */
export async function cleanup(h: Harness): Promise<void> {
  const like = `${SOURCE_PREFIX}%`;
  const feedLike = `feed:${SOURCE_PREFIX}%`;
  await h.admin.$executeRaw(
    Prisma.sql`DELETE FROM threat_indicators WHERE source LIKE ${feedLike}`,
  );
  await h.admin.$executeRaw(
    Prisma.sql`DELETE FROM malware_signatures WHERE source LIKE ${feedLike}`,
  );
  await h.admin.$executeRaw(
    Prisma.sql`DELETE FROM threat_intel_sources WHERE source_key LIKE ${like}`,
  );
  const keys = await h.redis.keys('eg:ti:hits:*');
  if (keys.length > 0) await h.redis.del(...keys);
}

export const fixtureUrl = (path: string, scheme: 'http' | 'https' = 'http'): string =>
  `${scheme}://feeds.ti-feed.test${path}`;

export const json = (value: unknown): unknown =>
  typeof value === 'string' ? (JSON.parse(value) as unknown) : value;
