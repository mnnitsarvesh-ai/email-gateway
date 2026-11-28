import { createHash } from 'node:crypto';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import type { IntelComponents } from '../src/components';
import {
  activeValues,
  cleanup,
  createSource,
  fixtureUrl,
  hashes,
  indicators,
  json,
  platformGeneration,
  runs,
  sourceRow,
  startHarness,
  type FixtureEntry,
  type Harness,
} from './support/harness';

/**
 * Every feed format end to end against the in-process ti-feed-test fixture (step ATP-1 §10.3):
 * insert, unchanged, update, re-list, removal (snapshot formats) and revocation (STIX, MISP),
 * through the real guarded GET client, the real adapters and the gateway_intel account.
 */

const sha = (text: string) => createHash('sha256').update(text).digest('hex');
const entries = (): FixtureEntry[] => [
  {
    value: 'phish.ti-feed.test',
    type: 'domain',
    severity: 'high',
    confidence: 90,
    category: 'phishing',
  },
  {
    value: 'bad.ti-feed.test',
    type: 'domain',
    severity: 'critical',
    confidence: 85,
    category: 'malware',
  },
  { value: 'http://phish.ti-feed.test/login', type: 'url', severity: 'high', confidence: 90 },
  { value: '192.0.2.10', type: 'ip', severity: 'medium', confidence: 70 },
  { value: '198.51.100.0/24', type: 'cidr', severity: 'medium', confidence: 60 },
  {
    value: sha('ti-feed-test-generated-sample-1'),
    type: 'file_sha256',
    severity: 'high',
    confidence: 90,
  },
  { value: 'collector@bad.ti-feed.test', type: 'email', severity: 'high', confidence: 80 },
];
const INDICATOR_VALUES = [
  '192.0.2.10',
  '198.51.100.0/24',
  'bad.ti-feed.test',
  'collector@bad.ti-feed.test',
  'http://phish.ti-feed.test/login',
  'phish.ti-feed.test',
];

let h: Harness;
let components: IntelComponents;

beforeAll(async () => {
  h = await startHarness();
  await cleanup(h);
  ({ components } = await h.components());
});
afterAll(async () => {
  await cleanup(h);
  await h.close();
});
beforeEach(() => h.fixture.reset());
afterEach(async () => cleanup(h));

/** The snapshot lifecycle shared by the snapshot formats (plain list, CSV, JSON, NDJSON, bundle). */
async function snapshotLifecycle(
  source: Awaited<ReturnType<typeof createSource>>,
  opts: { typed: boolean },
) {
  h.fixture.applyScenario({ entries: entries() });
  const g0 = await platformGeneration(h);
  const first = await components.runner.run(source.id, 'schedule');
  expect(first).toMatchObject({ status: 'succeeded', errorCode: null });
  expect(first?.counts.inserted).toBe(7);
  expect(await activeValues(h, source)).toEqual(INDICATOR_VALUES);
  expect((await hashes(h, source)).map((r) => r.sha256)).toEqual([
    sha('ti-feed-test-generated-sample-1'),
  ]);
  expect(await platformGeneration(h)).toBeGreaterThan(g0);
  const types = Object.fromEntries(
    (await indicators(h, source)).map((r) => [r.value, r.indicator_type]),
  );
  expect(types).toEqual({
    '192.0.2.10': 'ip',
    '198.51.100.0/24': 'cidr',
    'bad.ti-feed.test': 'domain',
    'collector@bad.ti-feed.test': 'email',
    'http://phish.ti-feed.test/login': 'url',
    'phish.ti-feed.test': 'domain',
  });
  const row = await sourceRow(h, source);
  expect(row).toMatchObject({
    consecutive_failures: 0,
    last_error_code: null,
    active_indicator_count: 7,
  });
  expect(row?.last_success_at).not.toBeNull();

  // Unchanged: last_seen_at advances, nothing written (the stored validators are cleared first,
  // so ETag formats answer 200 instead of 304).
  await h.admin
    .$executeRaw`UPDATE threat_intel_sources SET sync_cursor = NULL WHERE id = ${source.id}`;
  const second = await components.runner.run(source.id, 'schedule');
  expect(second?.counts).toMatchObject({ inserted: 0, updated: 0, unchanged: 7, removed: 0 });

  // Update (typed formats carry severity / confidence): confidence of one entry changes.
  if (opts.typed) {
    const changed = entries();
    changed[3] = { ...changed[3]!, confidence: 75 };
    h.fixture.applyScenario({ entries: changed });
    const third = await components.runner.run(source.id, 'schedule');
    expect(third?.counts).toMatchObject({ updated: 1, unchanged: 6 });
    expect((await indicators(h, source)).find((r) => r.value === '192.0.2.10')?.confidence).toBe(
      75,
    );
  }

  // Removal: one entry disappears (1 of 7 ≤ 50 %).
  h.fixture.applyScenario({ entries: entries().filter((e) => e.value !== 'bad.ti-feed.test') });
  const removal = await components.runner.run(source.id, 'schedule');
  expect(removal).toMatchObject({ status: 'succeeded' });
  expect(removal?.counts.removed).toBe(1);
  expect(await activeValues(h, source)).not.toContain('bad.ti-feed.test');

  // Re-list: it comes back (reactivated, listed_at = now).
  const before = (await indicators(h, source)).find((r) => r.value === 'bad.ti-feed.test');
  h.fixture.applyScenario({ entries: entries() });
  const relist = await components.runner.run(source.id, 'schedule');
  expect(relist?.counts.reactivated).toBe(1);
  const after = (await indicators(h, source)).find((r) => r.value === 'bad.ti-feed.test');
  expect(after?.expires_at).toBeNull();
  expect(after?.listed_at.getTime()).toBeGreaterThan(before?.listed_at.getTime() ?? 0);
  const history = await runs(h, source);
  expect(history.every((r) => r.finished_at !== null && r.status === 'succeeded')).toBe(true);
}

describe('snapshot formats', () => {
  it('plain list over HTTPS (test CA): lifecycle, ETag cursor and 304', async () => {
    const source = await createSource(h, {
      format: 'plain_list',
      url: fixtureUrl('/lists/plain.txt', 'https'),
      config: { indicatorType: 'auto' },
    });
    await snapshotLifecycle(source, { typed: false });
    const cursor = json((await sourceRow(h, source))?.sync_cursor) as { etag?: string };
    expect(cursor.etag).toMatch(/^"[0-9a-f]{32}"$/);
    const notModified = await components.runner.run(source.id, 'schedule');
    expect(notModified).toMatchObject({
      status: 'succeeded',
      counts: { inserted: 0, unchanged: 0, removed: 0 },
    });
    expect((await runs(h, source)).at(-1)).toMatchObject({ http_status: 304, entries_total: 0 });
    expect(h.fixture.requests.every((r) => r.scheme === 'https')).toBe(true);
  });

  it('CSV with a header row and column mapping', async () => {
    const source = await createSource(h, {
      format: 'csv',
      url: fixtureUrl('/csv/feed.csv'),
      config: {
        header: true,
        columns: {
          value: 'value',
          type: 'type',
          severity: 'severity',
          confidence: 'confidence',
          category: 'category',
          expires: 'expires',
          externalId: 'id',
          tags: 'tags',
        },
      },
    });
    await snapshotLifecycle(source, { typed: true });
    const phish = (await indicators(h, source)).find((r) => r.value === 'phish.ti-feed.test');
    expect(phish).toMatchObject({ severity: 'high', confidence: 90, category: 'phishing' });
    expect(phish?.external_id).toMatch(/^ti-[0-9a-f]{16}$/);
  });

  it('JSON pages with a same-origin next pointer', async () => {
    const source = await createSource(h, {
      format: 'json',
      url: fixtureUrl('/json/items?page=1'),
      config: {
        itemsPointer: '/items',
        ndjson: false,
        nextPointer: '/next',
        fields: {
          value: '/value',
          type: '/type',
          severity: '/severity',
          confidence: '/confidence',
          category: '/category',
          externalId: '/id',
          tags: '/tags',
        },
      },
    });
    await snapshotLifecycle(source, { typed: true });
    // 7 entries, 2 per page → 4 pages per run.
    expect((await runs(h, source))[0]?.pages).toBe(4);
  });

  it('NDJSON (streamed)', async () => {
    const source = await createSource(h, {
      format: 'json',
      url: fixtureUrl('/json/items.ndjson'),
      config: {
        itemsPointer: '',
        ndjson: true,
        fields: {
          value: '/value',
          type: '/type',
          severity: '/severity',
          confidence: '/confidence',
        },
      },
    });
    await snapshotLifecycle(source, { typed: true });
  });

  it('STIX 2.1 bundle (snapshot) with revocation', async () => {
    const source = await createSource(h, {
      format: 'stix_taxii',
      url: fixtureUrl('/stix/bundle.json'),
      config: { mode: 'bundle' },
      removalMode: 'expire_missing',
    });
    await snapshotLifecycle(source, { typed: true });
    const revoked = entries().map((e) =>
      e.value === 'phish.ti-feed.test' ? { ...e, revoked: true } : e,
    );
    h.fixture.applyScenario({ entries: revoked });
    const run = await components.runner.run(source.id, 'schedule');
    expect(run?.status).toBe('succeeded');
    expect(await activeValues(h, source)).not.toContain('phish.ti-feed.test');
    const row = (await indicators(h, source)).find((r) => r.value === 'phish.ti-feed.test');
    expect(row?.external_id).toMatch(/^indicator--/);
  });
});

describe('delta formats', () => {
  it('TAXII 2.1: pagination, added_after cursor, revocation; nothing removed by absence', async () => {
    const source = await createSource(h, {
      format: 'stix_taxii',
      url: fixtureUrl('/taxii2/api/collections/it-ti-collection/objects/'),
      config: { mode: 'taxii', pageLimit: 3 },
      removalMode: 'keep_until_expiry',
    });
    h.fixture.applyScenario({ entries: entries() });
    const first = await components.runner.run(source.id, 'schedule');
    expect(first).toMatchObject({ status: 'succeeded', counts: { inserted: 7 } });
    expect((await runs(h, source))[0]?.pages).toBe(3);
    const cursor = json((await sourceRow(h, source))?.sync_cursor) as { addedAfter?: string };
    expect(cursor.addedAfter).toMatch(/^2026-/);
    // Same scenario: the cursor filters every object out.
    const second = await components.runner.run(source.id, 'schedule');
    expect(second).toMatchObject({ status: 'succeeded', counts: { inserted: 0, unchanged: 0 } });
    expect(h.fixture.requests.at(-1)?.query).toContain('added_after=');
    // A new scenario version re-publishes: one revoked, one dropped (kept: delta semantics).
    h.fixture.applyScenario({
      entries: entries()
        .filter((e) => e.value !== '192.0.2.10')
        .map((e) => (e.value === 'bad.ti-feed.test' ? { ...e, revoked: true } : e)),
    });
    const third = await components.runner.run(source.id, 'schedule');
    expect(third?.status).toBe('succeeded');
    const active = await activeValues(h, source);
    expect(active).toContain('192.0.2.10');
    expect(active).not.toContain('bad.ti-feed.test');
    expect(third?.counts.removed).toBe(0);
  });

  it('MISP feed: manifest + events, deleted attribute, non-IDS skipped, timestamp cursor', async () => {
    const source = await createSource(h, {
      format: 'misp_feed',
      url: fixtureUrl('/misp/manifest.json'),
      config: { includeNonIds: false },
      removalMode: 'keep_until_expiry',
    });
    const withNonIds = [
      ...entries(),
      { value: 'non-ids.ti-feed.test', type: 'domain' as const, toIds: false },
    ];
    h.fixture.applyScenario({ entries: withNonIds });
    const first = await components.runner.run(source.id, 'schedule');
    expect(first).toMatchObject({ status: 'succeeded', counts: { inserted: 7 } });
    const run = (await runs(h, source))[0];
    expect(json(run?.rejected_by_reason)).toEqual({ not_ids: 1 });
    expect(run?.pages).toBe(4); // manifest + 3 events of 3 attributes
    const cursor = json((await sourceRow(h, source))?.sync_cursor) as { mispTimestamp?: number };
    expect(cursor.mispTimestamp).toBeGreaterThan(0);
    const phish = (await indicators(h, source)).find((r) => r.value === 'phish.ti-feed.test');
    expect(phish?.severity).toBe('high'); // threat_level_id 1
    expect(json(phish?.tags)).toEqual(['tlp:green']);
    // No new events: nothing fetched beyond the manifest.
    const second = await components.runner.run(source.id, 'schedule');
    expect(second?.counts).toMatchObject({ inserted: 0, unchanged: 0 });
    // A deleted attribute expires its row.
    h.fixture.applyScenario({
      entries: withNonIds.map((e) =>
        e.value === 'phish.ti-feed.test' ? { ...e, revoked: true } : e,
      ),
    });
    await components.runner.run(source.id, 'schedule');
    expect(await activeValues(h, source)).not.toContain('phish.ti-feed.test');
  });
});
