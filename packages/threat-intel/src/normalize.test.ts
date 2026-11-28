import { describe, expect, it } from 'vitest';
import { planIntelDiff, type ExistingIntelRow } from './diff';
import {
  detectIndicatorType,
  isProtectedHost,
  normalizeFeedEntry,
  normalizeTags,
  RunNormalizer,
  type NormalizeContext,
  type NormalizedIndicator,
} from './normalize';
import { sha256 } from './testing.test-support';

const NOW = new Date('2026-11-28T12:00:00.000Z');
const DAY = 86_400_000;
const ctx = (extra: Partial<NormalizeContext> = {}): NormalizeContext => ({
  protectedDomains: ['click.gateway.test', 'portal.gateway.test'],
  now: NOW,
  defaults: { severity: 'medium', confidence: 60, category: 'phishing', ttlDays: null },
  ...extra,
});
const ok = (
  value: string,
  typeHint?: Parameters<typeof normalizeFeedEntry>[0]['typeHint'],
  extra = {},
) => {
  const outcome = normalizeFeedEntry({ value, typeHint, ...extra }, ctx());
  if (!outcome.ok) throw new Error(`rejected ${value}: ${outcome.reason}`);
  return outcome.indicator;
};
const reason = (
  value: string,
  typeHint?: Parameters<typeof normalizeFeedEntry>[0]['typeHint'],
  c = ctx(),
) => {
  const outcome = normalizeFeedEntry({ value, typeHint }, c);
  return outcome.ok ? 'accepted' : outcome.reason;
};

describe('detectIndicatorType (auto)', () => {
  it.each([
    [sha256('generated-sample-3'), 'file_sha256'],
    ['d'.repeat(32), 'unsupported_hash'],
    ['e'.repeat(40), 'unsupported_hash'],
    ['http://phish.ti-feed.test/x', 'url'],
    ['HXXP://odd.ti-feed.test/', 'url'],
    ['x@bad.ti-feed.test', 'email'],
    ['198.51.100.7', 'ip'],
    ['2001:db8::7', 'ip'],
    ['198.51.100.0/24', 'cidr'],
    ['2001:db8::/48', 'cidr'],
    ['bad.ti-feed.test', 'domain'],
  ])('%s → %s', (value, type) => {
    expect(detectIndicatorType(value)).toBe(type);
  });
});

describe('normalizeFeedEntry (TI1)', () => {
  it('normalizes every type to its stored form and hashes the normalized value', () => {
    expect(ok('HTTP://Phish.TI-Feed.test:80/login#frag')).toMatchObject({
      table: 'threat_indicators',
      indicatorType: 'url',
      value: 'http://phish.ti-feed.test/login',
      valueSha256: sha256('http://phish.ti-feed.test/login'),
    });
    expect(ok('*.Bad.TI-Feed.test.', 'domain')).toMatchObject({
      indicatorType: 'domain',
      value: 'bad.ti-feed.test',
    });
    expect(ok('xn--bcher-kva.ti-feed.test')).toMatchObject({ value: 'xn--bcher-kva.ti-feed.test' });
    expect(ok('bücher.ti-feed.test', 'domain')).toMatchObject({
      value: 'xn--bcher-kva.ti-feed.test',
    });
    expect(ok('2001:DB8:0::7')).toMatchObject({ indicatorType: 'ip', value: '2001:db8::7' });
    expect(ok('198.51.100.77/24')).toMatchObject({
      indicatorType: 'cidr',
      value: '198.51.100.0/24',
    });
    expect(ok('198.51.100.77/32', 'cidr')).toMatchObject({
      indicatorType: 'ip',
      value: '198.51.100.77',
    });
    const hash = sha256('generated-sample-4').toUpperCase();
    expect(ok(hash)).toMatchObject({
      table: 'malware_signatures',
      indicatorType: 'file_sha256',
      value: hash.toLowerCase(),
      valueSha256: sha256(hash.toLowerCase()),
    });
    expect(ok('mailto:Sender@Bad.TI-Feed.test')).toMatchObject({
      indicatorType: 'email',
      value: 'sender@bad.ti-feed.test',
    });
  });

  it('applies entry values, else source defaults; clamps confidence; respects maxConfidence', () => {
    const plain = ok('bad.ti-feed.test');
    expect(plain).toMatchObject({
      severity: 'medium',
      confidence: 60,
      category: 'phishing',
      expiresAt: null,
      ttlMs: null,
      revoked: false,
    });
    expect(
      ok('bad.ti-feed.test', 'domain', { severity: 'critical', confidence: 130, category: 'c2' }),
    ).toMatchObject({
      severity: 'critical',
      confidence: 100,
      category: 'c2',
    });
    expect(ok('bad.ti-feed.test', 'domain', { confidence: -4 }).confidence).toBe(0);
    expect(ok('bad.ti-feed.test', 'domain', { confidence: 90, maxConfidence: 30 }).confidence).toBe(
      30,
    );
    expect(ok('bad.ti-feed.test', 'domain', { maxConfidence: 30 }).confidence).toBe(30);
  });

  it('expiry: entry, else now + ttlDays (sliding), refuses already expired; revoked expires now', () => {
    const expires = new Date(NOW.getTime() + 5 * DAY);
    expect(ok('bad.ti-feed.test', 'domain', { expires }).expiresAt).toEqual(expires);
    const ttl = normalizeFeedEntry(
      { value: 'bad.ti-feed.test' },
      ctx({ defaults: { severity: 'low', confidence: 50, category: null, ttlDays: 7 } }),
    );
    expect(ttl.ok && ttl.indicator.expiresAt?.getTime()).toBe(NOW.getTime() + 7 * DAY);
    expect(ttl.ok && ttl.indicator.ttlMs).toBe(7 * DAY);
    expect(
      normalizeFeedEntry(
        { value: 'bad.ti-feed.test', expires: new Date(NOW.getTime() - 1) },
        ctx(),
      ),
    ).toEqual({
      ok: false,
      reason: 'expired',
    });
    const revoked = ok('bad.ti-feed.test', 'domain', {
      revoked: true,
      expires: new Date(NOW.getTime() - DAY),
    });
    expect(revoked).toMatchObject({ revoked: true, expiresAt: NOW });
  });

  it('rejects with the TI_REJECT_REASONS', () => {
    expect(reason('')).toBe('invalid_value');
    expect(reason(`http://x.test/${'a'.repeat(2100)}`)).toBe('too_long');
    expect(reason(`http://x.test/${'a'.repeat(2040)}`)).toBe('too_long');
    expect(reason('d'.repeat(32))).toBe('unsupported_hash');
    expect(reason('e'.repeat(40), 'file_sha256')).toBe('unsupported_hash');
    expect(reason('zz', 'file_sha256')).toBe('invalid_value');
    expect(reason('co.uk', 'domain')).toBe('public_suffix');
    expect(reason('github.io', 'domain')).toBe('public_suffix');
    expect(reason('localhost', 'domain')).toBe('invalid_value');
    expect(reason('10.0.0.0/8')).toBe('unsupported_type');
    expect(reason('2001:db8::/33')).toBe('unsupported_type');
    expect(reason('not an ip', 'ip')).toBe('invalid_value');
    expect(reason('ftp://files.ti-feed.test/x')).toBe('invalid_value');
    expect(reason('a b@bad.ti-feed.test', 'email')).toBe('invalid_value');
    expect(reason('x@co.uk', 'email')).toBe('invalid_value');
    expect(reason('bad.ti-feed.test', 'domain', ctx({ allowedTypes: ['url', 'ip'] }))).toBe(
      'unsupported_type',
    );
    expect(
      reason(
        sha256('generated-sample-5'),
        'auto',
        ctx({ allowedTypes: ['url', 'domain', 'ip', 'cidr'] }),
      ),
    ).toBe('unsupported_type');
  });

  it('never lists protected domains, their subdomains or their parents', () => {
    expect(isProtectedHost('click.gateway.test', ['click.gateway.test'])).toBe(true);
    expect(isProtectedHost('a.click.gateway.test', ['click.gateway.test'])).toBe(true);
    expect(isProtectedHost('gateway.test', ['click.gateway.test'])).toBe(true);
    expect(isProtectedHost('other.test', ['click.gateway.test'])).toBe(false);
    for (const value of ['click.gateway.test', 'x.portal.gateway.test', 'gateway.test']) {
      expect(reason(value, 'domain'), value).toBe('protected_value');
    }
    expect(reason('https://click.gateway.test/r/abc')).toBe('protected_value');
    expect(reason('ops@portal.gateway.test')).toBe('protected_value');
    expect(reason('https://198.51.100.1/x')).toBe('accepted');
  });

  it('normalizes tags (pattern, lower case, no reserved prefix, unique, ≤ 20) and external ids', () => {
    expect(
      normalizeTags(['TLP:Green', 'tlp:green', 'campaign:x', 'bad tag', 'family:emotet-like']),
    ).toEqual(['tlp:green', 'family:emotet-like']);
    expect(normalizeTags(Array.from({ length: 30 }, (_, i) => `t${i}`))).toHaveLength(20);
    expect(ok('bad.ti-feed.test', 'domain', { externalId: 'x'.repeat(129) }).externalId).toBeNull();
    expect(ok('bad.ti-feed.test', 'domain', { externalId: 'indicator--1' }).externalId).toBe(
      'indicator--1',
    );
  });

  it('RunNormalizer reports a repeated value of the run as duplicate', () => {
    const run = new RunNormalizer(ctx());
    expect(run.normalize({ value: 'bad.ti-feed.test' }).ok).toBe(true);
    expect(run.normalize({ value: 'BAD.ti-feed.test.' })).toEqual({
      ok: false,
      reason: 'duplicate',
    });
    expect(run.normalize({ value: 'http://bad.ti-feed.test/' }).ok).toBe(true);
  });
});

describe('planIntelDiff (TI3, TI14)', () => {
  const entry = (value: string, extra: Partial<NormalizedIndicator> = {}): NormalizedIndicator => ({
    ...ok(value, 'domain'),
    ...extra,
  });
  const row = (value: string, extra: Partial<ExistingIntelRow> = {}): ExistingIntelRow => ({
    id: BigInt(value.length),
    indicatorType: 'domain',
    valueSha256: sha256(value),
    severity: 'medium',
    confidence: 60,
    category: 'phishing',
    expiresAt: null,
    tags: [],
    externalId: null,
    status: 'active',
    ...extra,
  });

  it('classifies insert, unchanged, update and reactivate', () => {
    const plan = planIntelDiff({
      entries: [
        entry('new.ti-feed.test'),
        entry('same.ti-feed.test'),
        entry('changed.ti-feed.test', { severity: 'high' }),
        entry('back.ti-feed.test'),
      ],
      existing: [
        row('same.ti-feed.test', { id: 2n }),
        row('changed.ti-feed.test', { id: 3n }),
        row('back.ti-feed.test', { id: 4n, expiresAt: new Date(NOW.getTime() - DAY) }),
      ],
      trust: 'low',
      now: NOW,
    });
    expect(plan.inserts.map((i) => i.value)).toEqual(['new.ti-feed.test']);
    expect(plan.unchanged).toEqual([2n]);
    expect(plan.updates.map((u) => [u.id, u.relist, u.reactivated])).toEqual([
      [3n, false, false],
      [4n, true, true],
    ]);
    expect(plan.counts).toEqual({ inserted: 1, updated: 1, unchanged: 1, reactivated: 1 });
  });

  it('re-lists a row whose gate result rises (TI14) and detects every changed field', () => {
    const rising = planIntelDiff({
      entries: [entry('x.ti-feed.test', { severity: 'critical', confidence: 90 })],
      existing: [row('x.ti-feed.test', { severity: 'critical', confidence: 70 })],
      trust: 'high',
      now: NOW,
    });
    expect(rising.updates[0]).toMatchObject({ relist: true, reactivated: false });
    const lowering = planIntelDiff({
      entries: [entry('x.ti-feed.test', { severity: 'critical', confidence: 70 })],
      existing: [row('x.ti-feed.test', { severity: 'critical', confidence: 90 })],
      trust: 'high',
      now: NOW,
    });
    expect(lowering.updates[0]).toMatchObject({ relist: false });
    for (const change of [
      { category: 'c2' as const },
      { tags: ['tlp:red'] },
      { externalId: 'ref-2' },
      { expiresAt: new Date(NOW.getTime() + DAY) },
    ]) {
      const plan = planIntelDiff({
        entries: [entry('x.ti-feed.test', change)],
        existing: [row('x.ti-feed.test')],
        trust: 'low',
        now: NOW,
      });
      expect(plan.updates, JSON.stringify(change)).toHaveLength(1);
    }
    const tagOrder = planIntelDiff({
      entries: [entry('x.ti-feed.test', { tags: ['b', 'a'] })],
      existing: [row('x.ti-feed.test', { tags: ['a', 'b'] })],
      trust: 'low',
      now: NOW,
    });
    expect(tagOrder.unchanged).toHaveLength(1);
  });

  it('handles revocations: expire an active row, ignore inactive or unknown rows', () => {
    const plan = planIntelDiff({
      entries: [
        entry('live.ti-feed.test', { revoked: true, expiresAt: NOW }),
        entry('dead.ti-feed.test', { revoked: true, expiresAt: NOW }),
        entry('unknown.ti-feed.test', { revoked: true, expiresAt: NOW }),
      ],
      existing: [
        row('live.ti-feed.test', { id: 1n }),
        row('dead.ti-feed.test', { id: 2n, expiresAt: new Date(NOW.getTime() - DAY) }),
      ],
      trust: 'low',
      now: NOW,
    });
    expect(plan.updates.map((u) => [u.id, u.indicator.expiresAt])).toEqual([[1n, NOW]]);
    expect(plan.unchanged).toEqual([2n]);
    expect(plan.skipped).toBe(1);
    expect(plan.inserts).toEqual([]);
  });

  it('keeps a fresh sliding TTL expiry (no churn) and refreshes it below half the TTL', () => {
    const ttlMs = 10 * DAY;
    const next = entry('x.ti-feed.test', { expiresAt: new Date(NOW.getTime() + ttlMs), ttlMs });
    const fresh = planIntelDiff({
      entries: [next],
      existing: [row('x.ti-feed.test', { expiresAt: new Date(NOW.getTime() + 8 * DAY) })],
      trust: 'low',
      now: NOW,
    });
    expect(fresh.unchanged).toHaveLength(1);
    const old = planIntelDiff({
      entries: [next],
      existing: [row('x.ti-feed.test', { expiresAt: new Date(NOW.getTime() + 2 * DAY) })],
      trust: 'low',
      now: NOW,
    });
    expect(old.updates[0]?.indicator.expiresAt).toEqual(new Date(NOW.getTime() + ttlMs));
    const freshButChanged = planIntelDiff({
      entries: [{ ...next, severity: 'high' }],
      existing: [row('x.ti-feed.test', { expiresAt: new Date(NOW.getTime() + 8 * DAY) })],
      trust: 'low',
      now: NOW,
    });
    expect(freshButChanged.updates[0]?.indicator.expiresAt).toEqual(
      new Date(NOW.getTime() + 8 * DAY),
    );
  });

  it('is idempotent: replaying the same batch over its result changes nothing', () => {
    const entries = [entry('a.ti-feed.test'), entry('b.ti-feed.test', { severity: 'high' })];
    const first = planIntelDiff({ entries, existing: [], trust: 'low', now: NOW });
    const written: ExistingIntelRow[] = first.inserts.map((i, n) => ({
      id: BigInt(n + 1),
      indicatorType: i.indicatorType,
      valueSha256: i.valueSha256,
      severity: i.severity,
      confidence: i.confidence,
      category: i.category,
      expiresAt: i.expiresAt,
      tags: i.tags,
      externalId: i.externalId,
      status: 'active',
    }));
    const replay = planIntelDiff({ entries, existing: written, trust: 'low', now: NOW });
    expect(replay.counts).toEqual({ inserted: 0, updated: 0, unchanged: 2, reactivated: 0 });
  });
});
