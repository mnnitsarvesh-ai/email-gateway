import { describe, expect, it } from 'vitest';
import { systemScope } from '../../../auth-contracts/tenant-scope';
import { InconsistentReadError } from '../../../http/listing/echo-check';
import {
  branchesOf,
  type CandidateFilter,
  candidateRowOf,
  candidateSql,
  codesOf,
} from './false-positive-candidates.repository';

const scope = systemScope(7n);
const from = new Date('2026-11-27T10:00:00.000Z');
const to = new Date('2026-12-04T10:00:00.000Z');
const filter = (over: Partial<CandidateFilter> = {}): CandidateFilter => ({
  from,
  to,
  review: 'pending',
  take: 51,
  ...over,
});
const flat = (sql: { sql: string }) => sql.sql.replace(/\s+/g, ' ');

describe('candidateSql.list (step ATP-9 M4)', () => {
  it('is a UNION ALL of three organization-first, window-bounded, limited branches', () => {
    const sql = candidateSql.list(scope, filter())!;
    const text = flat(sql);
    expect(text.match(/UNION ALL/g)).toHaveLength(2);
    expect(text).toContain(
      'FROM bec_feedback f FORCE INDEX (bec_feedback_organization_id_created_at_idx)',
    );
    expect(text).toContain(
      'FROM quarantine_release_logs l FORCE INDEX (quarantine_release_logs_organization_id_created_at_idx) STRAIGHT_JOIN quarantine_messages q',
    );
    expect(text).toContain(
      'FROM url_click_events c FORCE INDEX (url_click_events_organization_id_clicked_at_idx)',
    );
    for (const where of [
      'WHERE f.organization_id = ? AND f.created_at >= ? AND f.created_at < ?',
      'WHERE l.organization_id = ? AND l.created_at >= ? AND l.created_at < ?',
      'WHERE c.organization_id = ? AND c.clicked_at >= ? AND c.clicked_at < ?',
    ]) {
      expect(text).toContain(where);
    }
    // The signal predicates of M3.
    expect(text).toContain("f.kind = 'false_positive'");
    expect(text).toContain("l.status IN ('dispatched', 'delivered')");
    expect(text).toContain("q.origin = 'policy'");
    expect(text).toContain("c.decision = 'continued'");
    expect(text).toContain('NOT EXISTS (SELECT 1 FROM quarantine_release_logs e');
    // One BEC candidate per flagged scan (its first false-positive feedback).
    expect(text).toContain(
      "NOT EXISTS (SELECT 1 FROM bec_feedback ef WHERE ef.scan_id = f.scan_id AND ef.kind = 'false_positive'",
    );
    // Pending: no stored review; each branch and the union are limited by `take`.
    expect(text.match(/AND r\.id IS NULL/g)).toHaveLength(3);
    expect(text.match(/LIMIT \?/g)).toHaveLength(4);
    expect(text).toMatch(/ORDER BY occurredAt DESC, source DESC, sourceId DESC LIMIT \?$/);
    // Every value is bound; the organization comes from the scope.
    expect(sql.values.filter((v) => v === 7n)).toHaveLength(7);
    expect(sql.values.at(-1)).toBe(51);
    expect(text).not.toContain('2026-');
  });

  it('applies the review filter', () => {
    expect(flat(candidateSql.list(scope, filter({ review: 'reviewed' }))!)).toContain(
      'AND r.id IS NOT NULL',
    );
    const all = flat(candidateSql.list(scope, filter({ review: 'all' }))!);
    expect(all).not.toContain('r.id IS NULL');
    expect(all).not.toContain('r.id IS NOT NULL');
  });

  it('narrows the branches by source and detector', () => {
    expect(branchesOf({})).toEqual(['bec_feedback', 'quarantine_release', 'url_warn_continue']);
    expect(branchesOf({ source: 'bec_feedback' })).toEqual(['bec_feedback']);
    expect(branchesOf({ detector: 'bec' })).toEqual(['bec_feedback', 'quarantine_release']);
    expect(branchesOf({ detector: 'url' })).toEqual(['quarantine_release', 'url_warn_continue']);
    expect(branchesOf({ detector: 'rspamd' })).toEqual(['quarantine_release']);
    expect(branchesOf({ source: 'url_warn_continue', detector: 'bec' })).toEqual([]);
    expect(
      candidateSql.list(scope, filter({ source: 'url_warn_continue', detector: 'bec' })),
    ).toBeNull();
    const rspamd = candidateSql.list(scope, filter({ detector: 'rspamd' }))!;
    expect(flat(rspamd)).not.toContain('UNION ALL');
    expect(flat(rspamd)).toContain('AND q.primary_engine = ?');
    expect(rspamd.values).toContain('rspamd');
  });

  it('keyset: per branch, after the cursor in (occurredAt desc, source desc, sourceId desc)', () => {
    const after = {
      at: new Date('2026-12-01T00:00:00.000Z'),
      source: 'quarantine_release' as const,
      sourceId: '01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f',
    };
    const text = flat(candidateSql.list(scope, filter({ after, review: 'all' }))!);
    // bec_feedback < quarantine_release: rows at the same instant still follow.
    expect(text).toContain('AND f.created_at <= ?');
    // Same source: strictly older, or the same instant with a smaller id.
    expect(text).toContain('AND (l.created_at < ? OR (l.created_at = ? AND q.public_id < ?))');
    // url_warn_continue > quarantine_release: strictly older only.
    expect(text).toContain('AND c.clicked_at < ?');
  });

  it('refuses a non-positive take', () => {
    expect(() => candidateSql.list(scope, filter({ take: 0 }))).toThrow('take');
  });
});

describe('candidateSql.one', () => {
  it('reads one event by public id of the organization, only when it is a signal', () => {
    const id = '01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f';
    const bec = candidateSql.one(scope, 'bec_feedback', id);
    expect(flat(bec)).toContain(
      "WHERE f.public_id = ? AND f.organization_id = ? AND f.kind = 'false_positive' AND NOT EXISTS (SELECT 1 FROM bec_feedback ef WHERE ef.scan_id = f.scan_id",
    );
    const release = flat(candidateSql.one(scope, 'quarantine_release', id));
    expect(release).toContain("q.public_id = ? AND q.organization_id = ? AND q.origin = 'policy'");
    expect(release).toContain("l.status IN ('dispatched', 'delivered')");
    expect(release).toContain('ORDER BY l.created_at ASC, l.id ASC LIMIT 1');
    const click = flat(candidateSql.one(scope, 'url_warn_continue', id));
    expect(click).toContain("c.organization_id = ? AND c.decision = 'continued'");
    expect(bec.values).toEqual(expect.arrayContaining([id, 7n]));
  });

  it('becRules: organization first, (id, received_at) pairs (never a row-constructor IN)', () => {
    const at = new Date('2026-12-03T23:00:00.000Z');
    const sql = candidateSql.becRules(scope, [
      { id: 5n, receivedAt: at },
      { id: 6n, receivedAt: at },
    ]);
    expect(flat(sql)).toContain(
      'WHERE organization_id = ? AND ((id = ? AND received_at = ?) OR (id = ? AND received_at = ?))',
    );
    expect(sql.values).toEqual([7n, 5n, at, 6n, at]);
    expect(() => candidateSql.becRules(scope, [])).toThrow();
  });
});

describe('candidateRowOf and codesOf', () => {
  const raw = {
    organizationId: 7n,
    source: 'quarantine_release',
    sourceId: '01937A6E-4C2A-7B1E-9F00-5D1C2B3A4E5F',
    occurredAt: new Date('2026-12-02T10:00:00.000Z'),
    detector: 'rspamd',
    messageId: 11n,
    messageReceivedAt: new Date('2026-12-02T09:59:00.000Z'),
    reasonCodes: '["policy.disposition.quarantine","policy.disposition.quarantine"]',
    releaseMode: 'operator',
    releaseStatus: 'delivered',
    clickVerdict: null,
    becResultId: null,
    reviewVerdict: null,
    reviewNote: null,
    reviewedByUserId: null,
    reviewedAt: null,
  };

  it('validates a row and normalizes ids and codes', () => {
    expect(candidateRowOf(scope, raw)).toEqual({
      source: 'quarantine_release',
      sourceId: '01937a6e-4c2a-7b1e-9f00-5d1c2b3a4e5f',
      occurredAt: raw.occurredAt,
      detector: 'rspamd',
      messageId: 11n,
      messageReceivedAt: raw.messageReceivedAt,
      reasonCodes: ['policy.disposition.quarantine'],
      releaseMode: 'operator',
      releaseStatus: 'delivered',
      clickVerdict: null,
      becResultId: null,
      review: null,
    });
    expect(
      candidateRowOf(scope, {
        ...raw,
        reviewVerdict: 'inconclusive',
        reviewNote: 'n',
        reviewedByUserId: 3n,
        reviewedAt: raw.occurredAt,
      }).review,
    ).toEqual({
      verdict: 'inconclusive',
      note: 'n',
      reviewedByUserId: 3n,
      reviewedAt: raw.occurredAt,
    });
  });

  it('refuses another organization, unknown enums and a refused release status (D15)', () => {
    expect(() => candidateRowOf(scope, { ...raw, organizationId: 8n })).toThrow(
      InconsistentReadError,
    );
    expect(() => candidateRowOf(scope, { ...raw, source: 'other' })).toThrow(InconsistentReadError);
    expect(() => candidateRowOf(scope, { ...raw, detector: 'x' })).toThrow(InconsistentReadError);
    expect(() => candidateRowOf(scope, { ...raw, releaseStatus: 'refused' })).toThrow(
      InconsistentReadError,
    );
    expect(() => candidateRowOf(scope, { ...raw, reviewVerdict: 'maybe' })).toThrow(
      InconsistentReadError,
    );
  });

  it('codesOf keeps at most max distinct short string codes', () => {
    expect(codesOf(['a', 'a', 3, '', 'b', 'x'.repeat(65), 'c'], 2)).toEqual(['a', 'b']);
    expect(codesOf('not json', 16)).toEqual([]);
    expect(codesOf(null, 16)).toEqual([]);
    expect(codesOf({ a: 1 }, 16)).toEqual([]);
  });
});
