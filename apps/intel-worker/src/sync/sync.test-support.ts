/* eslint-disable @typescript-eslint/require-await -- in-memory fakes of async interfaces */
import { MetricsService } from '@email-gateway/common';
import { createLogger, type Logger } from '@email-gateway/logger';
import { feedSourceName } from '@email-gateway/security-contracts';
import {
  planIntelDiff,
  type FeedHttpClient,
  type NormalizedIndicator,
} from '@email-gateway/threat-intel';
import {
  GuardedGetError,
  type GuardedGetFailure,
  type GuardedGetRequest,
  type GuardedGetResponse,
  type GuardedGetResult,
} from '@email-gateway/url-security';
import { createHash } from 'node:crypto';
import { IntelMetrics } from '../metrics/intel-metrics';
import type {
  MissingIds,
  RunRecord,
  SourceRow,
  SourceRunUpdate,
  SourceState,
  StartRunInput,
  SyncRepository,
  WriteContext,
  WriteCounts,
} from './types';

/**
 * Unit-test support of the intel-worker: an in-memory `SyncRepository` with the semantics of
 * `SqlSyncRepository` (diff upserts through `planIntelDiff`, removal predicates, records), an
 * in-memory feed client with the outcomes of the guarded GET client, metrics and a silent logger.
 * Synthetic values only (`.test` names, documentation addresses, hashes of generated strings).
 */

export const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');
export const silentLogger: Logger = createLogger({ service: 'intel-worker-test', level: 'fatal' });
export const testMetrics = (): IntelMetrics =>
  new IntelMetrics(new MetricsService({ service: 'intel-worker-test' }));

export interface FakeRow {
  id: bigint;
  table: NormalizedIndicator['table'];
  source: string;
  sourceId: bigint;
  indicatorType: string;
  value: string;
  valueSha256: string;
  severity: NormalizedIndicator['severity'];
  confidence: number;
  category: NormalizedIndicator['category'];
  expiresAt: Date | null;
  tags: string[] | null;
  externalId: string | null;
  status: 'active' | 'suppressed';
  lastSeenAt: Date;
  listedAt: Date;
}

export interface FakeRun {
  id: bigint;
  sourceId: bigint;
  trigger: string;
  status: string;
  startedAt: Date;
  record?: RunRecord;
}

export function sourceRow(overrides: Partial<SourceRow> = {}): SourceRow {
  return {
    id: 1n,
    publicId: '0193b2c4-1111-7000-8000-000000000001',
    key: 'it-ti-unit',
    format: 'plain_list',
    url: 'https://feeds.ti-feed.test/lists/plain.txt',
    config: { indicatorType: 'auto' },
    authKind: 'none',
    authHeaderName: null,
    credentialCiphertext: null,
    credentialVersion: 0,
    trust: 'high',
    defaultConfidence: 90,
    defaultSeverity: 'high',
    defaultCategory: 'phishing',
    defaultTtlDays: null,
    removalMode: 'expire_missing',
    scheduleMinutes: 60,
    enabled: true,
    status: 'active',
    syncCursor: null,
    syncRequestedAt: null,
    consecutiveFailures: 0,
    ...overrides,
  };
}

export class FakeRepo implements SyncRepository<object> {
  sources = new Map<string, SourceRow>();
  rows: FakeRow[] = [];
  runs: FakeRun[] = [];
  updates: { sourceId: bigint; update: SourceRunUpdate }[] = [];
  generation = 0;
  transactions = 0;
  private nextId = 1n;
  /** Called by `sourceState` (tests flip the source between batches). */
  onSourceState: ((calls: number) => void) | null = null;
  private stateCalls = 0;

  constructor(...sources: SourceRow[]) {
    for (const s of sources) this.sources.set(String(s.id), s);
  }

  async transaction<T>(fn: (tx: object) => Promise<T>): Promise<T> {
    this.transactions += 1;
    return fn({});
  }

  async loadSource(id: bigint): Promise<SourceRow | null> {
    const s = this.sources.get(String(id));
    return s ? { ...s } : null;
  }

  async sourceState(id: bigint): Promise<SourceState | null> {
    this.stateCalls += 1;
    this.onSourceState?.(this.stateCalls);
    const s = this.sources.get(String(id));
    return s ? { enabled: s.enabled, status: s.status } : null;
  }

  async recoverStaleRuns(sourceId: bigint | null, startedBefore: Date): Promise<number> {
    let n = 0;
    for (const run of this.runs) {
      if (
        run.status === 'running' &&
        run.startedAt < startedBefore &&
        (sourceId === null || run.sourceId === sourceId)
      ) {
        run.status = 'failed';
        n += 1;
      }
    }
    return n;
  }

  async startRun(input: StartRunInput): Promise<bigint> {
    const id = BigInt(this.runs.length + 1);
    this.runs.push({
      id,
      sourceId: input.sourceId,
      trigger: input.trigger,
      status: 'running',
      startedAt: input.startedAt,
    });
    const s = this.sources.get(String(input.sourceId));
    if (
      s &&
      input.clearRequestedAt !== null &&
      s.syncRequestedAt?.getTime() === input.clearRequestedAt.getTime()
    ) {
      s.syncRequestedAt = null;
    }
    return id;
  }

  async writeEntries(
    _tx: object,
    source: SourceRow,
    table: NormalizedIndicator['table'],
    entries: readonly NormalizedIndicator[],
    ctx: WriteContext,
  ): Promise<WriteCounts> {
    const name = feedSourceName(source.key);
    const prepared =
      table === 'malware_signatures'
        ? entries.map((e) => ({ ...e, category: null }))
        : [...entries];
    const existing = this.rows.filter((r) => r.table === table && r.source === name);
    const plan = planIntelDiff({
      entries: prepared,
      existing: existing.map((r) => ({ ...r })),
      trust: source.trust,
      thresholds: ctx.thresholds,
      now: ctx.now,
    });
    for (const e of plan.inserts) {
      this.rows.push({
        id: this.nextId++,
        table,
        source: name,
        sourceId: source.id,
        indicatorType: e.indicatorType,
        value: e.value,
        valueSha256: e.valueSha256,
        severity: e.severity,
        confidence: e.confidence,
        category: e.category,
        expiresAt: e.expiresAt,
        tags: e.tags.length > 0 ? e.tags : null,
        externalId: e.externalId,
        status: 'active',
        lastSeenAt: ctx.runStart,
        listedAt: ctx.now,
      });
    }
    for (const u of plan.updates) {
      const row = this.rows.find((r) => r.id === u.id);
      if (!row) throw new Error('update of a missing row');
      Object.assign(row, {
        severity: u.indicator.severity,
        confidence: u.indicator.confidence,
        category: u.indicator.category,
        expiresAt: u.indicator.expiresAt,
        tags: u.indicator.tags.length > 0 ? u.indicator.tags : null,
        externalId: u.indicator.externalId,
        lastSeenAt: ctx.runStart,
        listedAt: u.relist ? ctx.now : row.listedAt,
      });
    }
    for (const id of plan.unchanged) {
      const row = this.rows.find((r) => r.id === id);
      if (row && row.lastSeenAt < ctx.runStart) row.lastSeenAt = ctx.runStart;
    }
    return plan.counts;
  }

  private activeRows(sourceId: bigint, now: Date): FakeRow[] {
    return this.rows.filter(
      (r) => r.sourceId === sourceId && (r.expiresAt === null || r.expiresAt > now),
    );
  }

  async countRemoval(
    sourceId: bigint,
    runStart: Date,
    now: Date,
  ): Promise<{ active: number; missing: number }> {
    const active = this.activeRows(sourceId, now);
    return { active: active.length, missing: active.filter((r) => r.lastSeenAt < runStart).length };
  }

  async missingIds(
    sourceId: bigint,
    runStart: Date,
    now: Date,
    limit: number,
  ): Promise<MissingIds> {
    const missing = this.activeRows(sourceId, now)
      .filter((r) => r.lastSeenAt < runStart)
      .slice(0, limit);
    return {
      indicators: missing.filter((r) => r.table === 'threat_indicators').map((r) => r.id),
      hashes: missing.filter((r) => r.table === 'malware_signatures').map((r) => r.id),
    };
  }

  async expire(
    _tx: object,
    _sourceId: bigint,
    ids: MissingIds,
    _runStart: Date,
    now: Date,
  ): Promise<number> {
    const all = new Set([...ids.indicators, ...ids.hashes].map(String));
    let n = 0;
    for (const row of this.rows) {
      if (all.has(String(row.id))) {
        row.expiresAt = now;
        n += 1;
      }
    }
    return n;
  }

  async activeCount(_tx: object, sourceId: bigint, now: Date): Promise<number> {
    return this.activeRows(sourceId, now).filter((r) => r.status === 'active').length;
  }

  async bumpPlatformGeneration(): Promise<void> {
    this.generation += 1;
  }

  async finishRun(_tx: object, runId: bigint, record: RunRecord): Promise<void> {
    const run = this.runs.find((r) => r.id === runId);
    if (!run) throw new Error('unknown run');
    run.status = record.status;
    run.record = record;
  }

  async updateSourceAfterRun(
    _tx: object,
    sourceId: bigint,
    update: SourceRunUpdate,
  ): Promise<void> {
    this.updates.push({ sourceId, update });
    const s = this.sources.get(String(sourceId));
    if (!s) return;
    if (update.outcome === 'failure') s.consecutiveFailures = update.consecutiveFailures;
    if (update.outcome === 'success') s.consecutiveFailures = 0;
    if (update.cursor !== undefined) s.syncCursor = update.cursor;
  }

  /** The active value set of a source (assertions). */
  activeValues(sourceId: bigint, now: Date): string[] {
    return this.activeRows(sourceId, now)
      .map((r) => r.value)
      .sort();
  }
}

export interface FakeRoute {
  status?: number;
  headers?: Record<string, string>;
  body?: string;
  failure?: GuardedGetFailure;
}

/** An in-memory feed client with the result shapes of `GuardedGetClient` (no network). */
export class FakeFeedHttp implements FeedHttpClient {
  readonly requests: GuardedGetRequest[] = [];

  constructor(public routes: Record<string, FakeRoute>) {}

  async fetch<T>(
    request: GuardedGetRequest,
    consume: (response: GuardedGetResponse) => Promise<T>,
  ): Promise<GuardedGetResult<T>> {
    this.requests.push(request);
    const base = { latencyMs: 1, redirects: 0 };
    const url = new URL(request.url);
    const route = this.routes[url.href] ?? this.routes[`${url.origin}${url.pathname}`];
    const fail = (outcome: GuardedGetFailure, httpStatus: number | null): GuardedGetResult<T> => ({
      ...base,
      bytes: 0,
      outcome,
      httpStatus,
      blockedReason: outcome === 'blocked' ? 'loopback' : null,
      errorCode: outcome,
    });
    if (!route) return fail('http_status', 404);
    if (route.failure) return fail(route.failure, null);
    const status = route.status ?? 200;
    const headers = Object.fromEntries(
      Object.entries(route.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
    );
    if (headers.etag && request.headers?.['If-None-Match'] === headers.etag) {
      return {
        ...base,
        bytes: 0,
        outcome: 'not_modified',
        httpStatus: 304,
        url: url.href,
        headers,
      };
    }
    if (status === 401 || status === 403) return fail('auth_error', status);
    if (status < 200 || status >= 300) return fail('http_status', status);
    const bytes = Buffer.from(route.body ?? '', 'utf8');
    const cap = request.maxBodyBytes ?? Number.MAX_SAFE_INTEGER;
    const body = (async function* () {
      if (bytes.length > cap) throw new GuardedGetError('too_large', 'body_limit');
      yield bytes;
    })();
    try {
      const value = await consume({
        status,
        headers,
        url: url.href,
        body,
        signal: request.signal ?? new AbortController().signal,
      });
      return {
        ...base,
        bytes: bytes.length,
        outcome: 'succeeded',
        httpStatus: status,
        url: url.href,
        headers,
        value,
      };
    } catch (error) {
      if (error instanceof GuardedGetError)
        return { ...fail(error.outcome, status), bytes: Math.min(bytes.length, cap) };
      throw error;
    }
  }
}
