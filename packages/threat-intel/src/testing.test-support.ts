import type { Prisma } from '@email-gateway/database';
import {
  GuardedGetError,
  type GuardedGetFailure,
  type GuardedGetRequest,
  type GuardedGetResponse,
  type GuardedGetResult,
} from '@email-gateway/url-security';
import { createHash } from 'node:crypto';
import { DEFAULT_FEED_LIMITS, type FeedBatch, type FeedHttpClient, type FeedLimits } from './types';

/**
 * Test support of @email-gateway/threat-intel: an in-memory `FeedHttpClient` with the semantics
 * of url-security's `GuardedGetClient` (outcomes, body cap, 304, consume errors re-thrown), a fake
 * SQL client recording parameterized queries, and a fake Redis. Synthetic content only (`.test`
 * names, documentation addresses, hashes of generated strings).
 */

export const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

export interface FakeRoute {
  status?: number;
  headers?: Record<string, string>;
  /** The body, or its chunks (streamed in order). */
  body?: string | Buffer | Array<string | Buffer>;
  /** A transport failure instead of a response. */
  failure?: GuardedGetFailure;
}

export type RouteHandler = (url: URL, request: GuardedGetRequest) => FakeRoute | undefined;

export class FakeHttp implements FeedHttpClient {
  readonly requests: GuardedGetRequest[] = [];

  constructor(private readonly handler: RouteHandler) {}

  static of(routes: Record<string, FakeRoute>): FakeHttp {
    return new FakeHttp((url) => routes[url.href] ?? routes[`${url.origin}${url.pathname}`]);
  }

  async fetch<T>(
    request: GuardedGetRequest,
    consume: (response: GuardedGetResponse) => Promise<T>,
  ): Promise<GuardedGetResult<T>> {
    this.requests.push(request);
    const base = { latencyMs: 1, bytes: 0, redirects: 0 };
    const url = new URL(request.url);
    const route = this.handler(url, request);
    const fail = (
      outcome: GuardedGetFailure,
      httpStatus: number | null,
      code: string,
    ): GuardedGetResult<T> => ({
      ...base,
      outcome,
      httpStatus,
      blockedReason: outcome === 'blocked' ? 'deny_list' : null,
      errorCode: code,
    });
    if (!route) return fail('http_status', 404, 'http_404');
    if (route.failure) return fail(route.failure, null, route.failure);
    const status = route.status ?? 200;
    const headers = Object.fromEntries(
      Object.entries(route.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
    );
    if (status === 304) {
      return { ...base, outcome: 'not_modified', httpStatus: 304, url: url.href, headers };
    }
    if (status === 401 || status === 403) return fail('auth_error', status, `http_${status}`);
    if (status < 200 || status >= 300) return fail('http_status', status, `http_${status}`);
    const chunks = (Array.isArray(route.body) ? route.body : [route.body ?? '']).map((c) =>
      Buffer.isBuffer(c) ? c : Buffer.from(c, 'utf8'),
    );
    const cap = request.maxBodyBytes ?? Number.MAX_SAFE_INTEGER;
    const progress = { bytes: 0 };
    const body = (async function* () {
      for (const chunk of chunks) {
        if (request.signal?.aborted) throw new GuardedGetError('timeout', 'timeout');
        progress.bytes += chunk.length;
        if (progress.bytes > cap) throw new GuardedGetError('too_large', 'body_limit');
        yield await Promise.resolve(chunk);
      }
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
        outcome: 'succeeded',
        httpStatus: status,
        url: url.href,
        headers,
        value,
        bytes: progress.bytes,
      };
    } catch (error) {
      if (error instanceof GuardedGetError) {
        return { ...fail(error.outcome, status, error.code), bytes: progress.bytes };
      }
      throw error;
    }
  }
}

/** Limits for tests (small batches). */
export const testLimits = (extra: Partial<FeedLimits> = {}): FeedLimits => ({
  ...DEFAULT_FEED_LIMITS,
  batchSize: 3,
  ...extra,
});

/** Collects every batch of an adapter run. */
export async function collect(batches: AsyncIterable<FeedBatch>): Promise<FeedBatch[]> {
  const out: FeedBatch[] = [];
  for await (const batch of batches) out.push(batch);
  return out;
}

/** All entries of the batches. */
export const entriesOf = (batches: readonly FeedBatch[]) => batches.flatMap((b) => b.entries);

/** Summed rejections of the batches. */
export function rejectedOf(batches: readonly FeedBatch[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const batch of batches) {
    for (const [reason, n] of Object.entries(batch.rejected ?? {}))
      out[reason] = (out[reason] ?? 0) + (n ?? 0);
  }
  return out;
}

/** A recorded query: SQL text with `?` placeholders and its values. */
export interface RecordedQuery {
  sql: string;
  values: unknown[];
}

/** A fake Prisma client: `$queryRaw` answers through `answer`, `$executeRaw` records. */
export class FakeSql {
  readonly queries: RecordedQuery[] = [];
  readonly executes: RecordedQuery[] = [];

  constructor(private readonly answer: (query: RecordedQuery) => unknown[] | Error = () => []) {}

  $queryRaw<T = unknown>(query: Prisma.Sql): Promise<T> {
    const recorded = { sql: query.sql.replace(/\s+/g, ' ').trim(), values: query.values };
    this.queries.push(recorded);
    const result = this.answer(recorded);
    return result instanceof Error ? Promise.reject(result) : Promise.resolve(result as T);
  }

  $executeRaw(query: Prisma.Sql): Promise<number> {
    this.executes.push({ sql: query.sql.replace(/\s+/g, ' ').trim(), values: query.values });
    return Promise.resolve(1);
  }
}

/** A fake Redis with the commands the cache and the sightings use. */
export class FakeRedis {
  readonly store = new Map<string, { value: string; ttl: number }>();
  readonly hashes = new Map<string, Map<string, number>>();
  readonly expires = new Map<string, number>();
  failing = false;
  hanging = false;
  calls: string[] = [];

  private gate<T>(name: string, run: () => T): Promise<T> {
    this.calls.push(name);
    if (this.hanging) return new Promise<T>(() => undefined);
    if (this.failing) return Promise.reject(new Error('redis down'));
    return Promise.resolve(run());
  }

  mget(...keys: string[]): Promise<Array<string | null>> {
    return this.gate('mget', () => keys.map((k) => this.store.get(k)?.value ?? null));
  }

  set(key: string, value: string, _mode: 'EX', seconds: number): Promise<'OK'> {
    return this.gate('set', () => {
      this.store.set(key, { value, ttl: seconds });
      return 'OK' as const;
    });
  }

  hincrby(key: string, field: string, increment: number): Promise<number> {
    return this.gate('hincrby', () => {
      const hash = this.hashes.get(key) ?? new Map<string, number>();
      hash.set(field, (hash.get(field) ?? 0) + increment);
      this.hashes.set(key, hash);
      return hash.get(field) as number;
    });
  }

  expire(key: string, seconds: number): Promise<number> {
    return this.gate('expire', () => {
      this.expires.set(key, seconds);
      return 1;
    });
  }

  exists(key: string): Promise<number> {
    return this.gate('exists', () => (this.hashes.has(key) || this.store.has(key) ? 1 : 0));
  }

  rename(key: string, newKey: string): Promise<'OK'> {
    return this.gate('rename', () => {
      const hash = this.hashes.get(key);
      if (!hash) throw new Error('ERR no such key');
      this.hashes.set(newKey, hash);
      this.hashes.delete(key);
      return 'OK' as const;
    });
  }

  hgetall(key: string): Promise<Record<string, string>> {
    return this.gate('hgetall', () =>
      Object.fromEntries(
        [...(this.hashes.get(key) ?? new Map<string, number>())].map(([k, v]) => [k, String(v)]),
      ),
    );
  }

  del(key: string): Promise<number> {
    return this.gate('del', () => {
      const had = this.hashes.delete(key) || this.store.delete(key);
      return had ? 1 : 0;
    });
  }
}
