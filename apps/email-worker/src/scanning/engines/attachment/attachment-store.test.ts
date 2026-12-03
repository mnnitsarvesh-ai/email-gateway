import type { Prisma, PrismaClient } from '@email-gateway/database';
import { DEFAULT_INTEL_THRESHOLDS } from '@email-gateway/security-contracts';
import { IntelRepository } from '@email-gateway/threat-intel';
import { describe, expect, it } from 'vitest';
import {
  InconsistentAttachmentReadError,
  limitMayHideAttachments,
  PrismaAttachmentStore,
} from './attachment-store';

const MESSAGE = 55n;
const ORG = 7n;
const AT = new Date('2026-11-05T10:00:00.123Z');
const SHA_A = 'a'.repeat(64);
const SHA_B = 'b'.repeat(64);

const parseRow = (over: Record<string, unknown> = {}) => ({
  messageId: MESSAGE,
  receivedAt: new Date(AT),
  organizationId: ORG,
  status: 'parsed',
  limitsExceeded: [],
  attachmentCount: 2,
  ...over,
});

const attachmentRow = (partIndex: number, over: Record<string, unknown> = {}) => ({
  id: BigInt(100 + partIndex),
  messageId: MESSAGE,
  receivedAt: new Date(AT),
  organizationId: ORG,
  partIndex,
  filename: 'a.pdf',
  declaredContentType: 'application/pdf',
  sizeBytes: 10,
  sha256: SHA_A,
  objectKey: `org/7/part/2026/11/05/55/${String(partIndex)}.att`,
  flags: '[]',
  ...over,
});

/** The three reads of the store, each returning what the test sets (a wrong read included). */
interface SourceRow {
  id: bigint;
  trust: string;
  enabled: number;
  status: string;
}

/** A `malware_signatures` row as the repository's raw SQL returns it. */
const hashRow = (sha256: string, over: Record<string, unknown> = {}) => ({
  id: 1n,
  sha256,
  source: 'analyst',
  source_id: null,
  severity: 'high',
  confidence: 100,
  family: 'Test',
  expires_at: null,
  status: 'active',
  ...over,
});

function store(results: {
  parse?: unknown;
  attachments?: unknown[];
  hashes?: unknown[];
  sources?: SourceRow[];
}) {
  const calls: Array<{ model: string; args: unknown }> = [];
  const prisma = {
    emailMessageParse: {
      findFirst: (args: unknown) => {
        calls.push({ model: 'parse', args });
        return Promise.resolve(results.parse ?? null);
      },
    },
    emailAttachment: {
      findMany: (args: unknown) => {
        calls.push({ model: 'attachments', args });
        return Promise.resolve(results.attachments ?? []);
      },
    },
  } as unknown as PrismaClient;
  const sql = {
    $queryRaw: <T>(query: Prisma.Sql): Promise<T> => {
      calls.push({ model: 'sql', args: query.sql });
      if (query.sql.includes('FROM threat_intel_sources')) {
        const ids = new Set(query.values.map(String));
        return Promise.resolve((results.sources ?? []).filter((r) => ids.has(String(r.id))) as T);
      }
      return Promise.resolve((results.hashes ?? []) as T);
    },
  };
  const repository = new IntelRepository(sql);
  const now = new Date();
  const intel = {
    hashRows: (sha256s: readonly string[]) => repository.hashRows(sha256s, now),
    thresholds: DEFAULT_INTEL_THRESHOLDS,
  };
  return { store: new PrismaAttachmentStore(prisma, intel), calls };
}

const inconsistent = (read: string, check: string): unknown =>
  expect.objectContaining({ name: 'InconsistentAttachmentReadError', read, check }) as unknown;

describe('PrismaAttachmentStore echo checks (step 4.2 §6, wrong reads after a writer stall)', () => {
  it('only body_size never hides an attachment (A6 E1)', () => {
    expect(limitMayHideAttachments('body_size')).toBe(false);
    for (const limit of [
      'message_size',
      'nesting_depth',
      'part_count',
      'header_count',
      'header_line_length',
      'header_block_size',
      'attachment_count',
      'attachment_size',
      'decoded_ratio',
      'total_decoded_size',
      'parse_timeout',
      'unknown_future_limit',
    ]) {
      expect(limitMayHideAttachments(limit), limit).toBe(true);
    }
  });

  it('returns the parse row with its attachment count when the identity echoes', async () => {
    const { store: s, calls } = store({
      parse: parseRow({ limitsExceeded: '["body_size"]', attachmentCount: 3 }),
    });
    expect(await s.loadParse(MESSAGE, AT, ORG)).toEqual({
      status: 'parsed',
      limitsExceeded: ['body_size'],
      attachmentCount: 3,
    });
    expect(calls[0]!.args).toMatchObject({
      where: { messageId: MESSAGE, receivedAt: AT, organizationId: ORG },
      select: { messageId: true, receivedAt: true, organizationId: true, attachmentCount: true },
    });
    expect(await store({}).store.loadParse(MESSAGE, AT, ORG)).toBeNull();
  });

  it.each([
    ['message', { messageId: 56n }],
    ['organization', { organizationId: 8n }],
    ['received_at', { receivedAt: new Date(AT.getTime() + 1) }],
    ['a row of another shape', { receivedAt: '2026-11-05' }],
  ])('refuses a parse row of another %s', async (_name, over) => {
    const { store: s } = store({ parse: parseRow(over) });
    await expect(s.loadParse(MESSAGE, AT, ORG)).rejects.toEqual(
      inconsistent('parse', 'identity echo'),
    );
  });

  it('returns the attachment rows without the echo columns', async () => {
    const { store: s } = store({ attachments: [attachmentRow(1), attachmentRow(3)] });
    const rows = await s.loadAttachments(MESSAGE, AT, ORG, 101);
    expect(rows.map((r) => r.partIndex)).toEqual([1, 3]);
    expect(rows[0]).toEqual({
      id: 101n,
      partIndex: 1,
      filename: 'a.pdf',
      declaredContentType: 'application/pdf',
      sizeBytes: 10,
      sha256: SHA_A,
      objectKey: 'org/7/part/2026/11/05/55/1.att',
      flags: [],
    });
  });

  it('refuses attachment rows of another message, organization or time, or out of order', async () => {
    for (const over of [
      { messageId: 56n },
      { organizationId: 8n },
      { receivedAt: new Date(AT.getTime() - 1) },
    ]) {
      const { store: s } = store({ attachments: [attachmentRow(1), attachmentRow(2, over)] });
      await expect(s.loadAttachments(MESSAGE, AT, ORG, 101)).rejects.toEqual(
        inconsistent('attachments', 'identity echo'),
      );
    }
    const { store: s } = store({ attachments: [attachmentRow(2), attachmentRow(2)] });
    await expect(s.loadAttachments(MESSAGE, AT, ORG, 101)).rejects.toEqual(
      inconsistent('attachments', 'part order'),
    );
  });

  it('refuses a known-hash result with a hash that was not requested', async () => {
    const ok = store({ hashes: [hashRow(SHA_A)] });
    expect(await ok.store.knownHashes([SHA_A, SHA_B], new Date())).toEqual(
      new Map([
        [
          SHA_A,
          {
            severity: 'high',
            family: 'Test',
            gate: 'malicious',
            confidence: 100,
            sourceKind: 'analyst',
          },
        ],
      ]),
    );
    const wrong = store({ hashes: [hashRow('c'.repeat(64), { family: null })] });
    const refused = wrong.store.knownHashes([SHA_A], new Date());
    await expect(refused).rejects.toBeInstanceOf(InconsistentAttachmentReadError);
    await expect(refused).rejects.toEqual(inconsistent('known_hashes', 'hash echo'));
    expect(await store({}).store.knownHashes([], new Date())).toEqual(new Map());
  });
});

describe('PrismaAttachmentStore known hashes by gate (step ATP-1 TI5, TI7)', () => {
  const sources: SourceRow[] = [
    { id: 1n, trust: 'high', enabled: 1, status: 'active' },
    { id: 2n, trust: 'medium', enabled: 1, status: 'active' },
    { id: 3n, trust: 'high', enabled: 0, status: 'active' },
    { id: 4n, trust: 'high', enabled: 1, status: 'deleting' },
  ];
  const hit = async (rows: unknown[]) =>
    (await store({ hashes: rows, sources }).store.knownHashes([SHA_A], new Date())).get(SHA_A);

  it('analyst (100, authoritative) and sandbox (90, high) rows stay malicious as before', async () => {
    expect(await hit([hashRow(SHA_A)])).toMatchObject({ gate: 'malicious', sourceKind: 'analyst' });
    expect(
      await hit([hashRow(SHA_A, { source: 'sandbox', confidence: 90, family: null })]),
    ).toMatchObject({ gate: 'malicious', confidence: 90, sourceKind: 'sandbox' });
    // Low/medium severity analyst rows are suspicious, as attachment-map/1 had them.
    expect(await hit([hashRow(SHA_A, { severity: 'medium' })])).toMatchObject({
      gate: 'suspicious',
    });
  });

  it('feed rows: high trust is malicious, medium at most suspicious, low confidence informational', async () => {
    const feed = (sourceId: bigint, over: Record<string, unknown> = {}) =>
      hashRow(SHA_A, { source: `feed:s${sourceId}`, source_id: sourceId, confidence: 90, ...over });
    expect(await hit([feed(1n)])).toMatchObject({ gate: 'malicious', sourceKind: 'feed' });
    expect(await hit([feed(2n, { severity: 'critical', confidence: 100 })])).toMatchObject({
      gate: 'suspicious',
      confidence: 70,
    });
    expect(await hit([feed(1n, { confidence: 20 })])).toMatchObject({
      gate: 'informational',
      confidence: 20,
    });
    // Disabled and deleting sources are ignored entirely.
    expect(await hit([feed(3n)])).toBeUndefined();
    expect(await hit([feed(4n)])).toBeUndefined();
    // Best row by gate decides (a medium-trust critical row does not beat a high-trust high row).
    expect(await hit([feed(2n, { severity: 'critical' }), feed(1n)])).toMatchObject({
      gate: 'malicious',
      severity: 'high',
    });
  });
});

describe('first-seen query (step ATP-3 SA5)', () => {
  const seenStore = (rows: unknown[] | Error) => {
    const queries: Prisma.Sql[] = [];
    const prisma = {
      $queryRaw: (sql: Prisma.Sql) => {
        queries.push(sql);
        return rows instanceof Error ? Promise.reject(rows) : Promise.resolve(rows);
      },
    } as unknown as PrismaClient;
    const intel = {
      hashRows: () => Promise.resolve([]),
      thresholds: DEFAULT_INTEL_THRESHOLDS,
    };
    return { store: new PrismaAttachmentStore(prisma, intel), queries };
  };
  const query = {
    organizationId: ORG,
    messageId: MESSAGE,
    sha256s: [SHA_A, SHA_B, SHA_A],
    since: new Date('2026-10-06T10:00:00Z'),
    timeoutMs: 2_000,
  };

  it('runs one bounded, tenant-scoped DISTINCT query and returns the seen hashes', async () => {
    const { store: s, queries } = seenStore([{ sha256: SHA_B }]);
    expect(await s.seenHashes(query)).toEqual(new Set([SHA_B]));
    expect(queries).toHaveLength(1);
    const sql = queries[0]!;
    expect(sql.sql.replace(/\s+/g, ' ')).toMatch(
      /^ SELECT \/\*\+ MAX_EXECUTION_TIME\(2000\) \*\/ DISTINCT sha256 FROM attachment_scan_results WHERE organization_id = \? AND sha256 IN \(\?,\?\) AND received_at >= \? AND message_id <> \?$/,
    );
    expect(sql.values).toEqual([ORG, SHA_A, SHA_B, query.since, MESSAGE]);
  });

  it('asks nothing for no hash, refuses foreign rows and too many hashes, rethrows errors', async () => {
    const empty = seenStore([]);
    expect(await empty.store.seenHashes({ ...query, sha256s: ['not-a-hash'] })).toEqual(new Set());
    expect(empty.queries).toHaveLength(0);
    await expect(
      seenStore([{ sha256: 'c'.repeat(64) }]).store.seenHashes(query),
    ).rejects.toBeInstanceOf(InconsistentAttachmentReadError);
    const many = Array.from({ length: 1_001 }, (_, i) => i.toString(16).padStart(64, '0'));
    await expect(seenStore([]).store.seenHashes({ ...query, sha256s: many })).rejects.toThrow(
      RangeError,
    );
    await expect(seenStore(new Error('timeout')).store.seenHashes(query)).rejects.toThrow(
      'timeout',
    );
  });
});
