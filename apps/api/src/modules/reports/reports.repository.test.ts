import { describe, expect, it } from 'vitest';
import { systemScope } from '../../auth-contracts/tenant-scope';
import { FP_TOP_CODES, reportSql } from './reports.repository';

const scope = systemScope(7n);
const range = {
  from: new Date('2026-11-27T10:00:00.000Z'),
  to: new Date('2026-12-04T10:00:00.000Z'),
};
const flat = (sql: { sql: string }) => sql.sql.replace(/\s+/g, ' ');

describe('false-positive report SQL (step ATP-9 M3)', () => {
  const statements = {
    fpBecSignals: reportSql.fpBecSignals(scope, range, 5_000),
    fpBecBase: reportSql.fpBecBase(scope, range, 5_000),
    fpReleaseSignals: reportSql.fpReleaseSignals(scope, range, 5_000),
    fpReleaseBase: reportSql.fpReleaseBase(scope, range, 5_000),
    fpClicks: reportSql.fpClicks(scope, range, 5_000),
    fpReviews: reportSql.fpReviews(scope, range, 5_000),
    fpTopConfirmedCodes: reportSql.fpTopConfirmedCodes(scope, range, 5_000),
  };

  it('every statement is organization first, time-bounded, timed out and fully bound', () => {
    for (const [name, sql] of Object.entries(statements)) {
      const text = flat(sql);
      expect(text, name).toContain('/*+ MAX_EXECUTION_TIME(5000) */');
      expect(text, name).toMatch(/WHERE (\w+\.)?organization_id = \?/);
      expect(text, name).toMatch(/>= \? AND (\w+\.)?\w+_at < \?/);
      expect(sql.values[0] === 7n || sql.values.includes(7n), name).toBe(true);
      expect(sql.values, name).toContain(range.from);
      expect(sql.values, name).toContain(range.to);
      expect(text, name).not.toContain('2026-');
    }
  });

  it('uses the organization indexes of §1 and migration 55 (no new index on partitioned tables)', () => {
    const index = (name: keyof typeof statements) =>
      /FORCE INDEX \((\w+)\)/.exec(flat(statements[name]))?.[1];
    expect(index('fpBecSignals')).toBe('bec_feedback_organization_id_created_at_idx');
    expect(index('fpBecBase')).toBe('bec_scan_results_organization_id_received_at_idx');
    expect(index('fpReleaseSignals')).toBe(
      'quarantine_release_logs_organization_id_created_at_idx',
    );
    expect(index('fpReleaseBase')).toBe(
      'quarantine_messages_organization_id_quarantined_at_id_idx',
    );
    expect(index('fpClicks')).toBe('url_click_events_organization_id_clicked_at_idx');
    expect(index('fpReviews')).toBe(
      'false_positive_reviews_organization_id_verdict_reviewed_at_idx',
    );
    expect(index('fpTopConfirmedCodes')).toBe(
      'false_positive_reviews_organization_id_verdict_reviewed_at_idx',
    );
    expect(flat(statements.fpReleaseSignals)).toContain('STRAIGHT_JOIN quarantine_messages q');
  });

  it('counts the M3 signal and base definitions', () => {
    expect(flat(statements.fpBecSignals)).toContain("f.kind = 'false_positive'");
    // One signal per flagged result: the scan's first false-positive feedback only.
    expect(flat(statements.fpBecSignals)).toContain(
      "NOT EXISTS (SELECT 1 FROM bec_feedback ef WHERE ef.scan_id = f.scan_id AND ef.kind = 'false_positive'",
    );
    expect(flat(statements.fpBecBase)).toContain("verdict IN ('suspicious', 'malicious')");
    const release = flat(statements.fpReleaseSignals);
    expect(release).toContain("l.status IN ('dispatched', 'delivered')");
    expect(release).toContain("q.origin = 'policy'");
    expect(release).toContain('NOT EXISTS (SELECT 1 FROM quarantine_release_logs e');
    expect(release).toContain('GROUP BY l.organization_id, q.primary_engine');
    expect(flat(statements.fpReleaseBase)).toContain("origin = 'policy'");
    expect(flat(statements.fpClicks)).toContain("c.decision IN ('warned', 'continued')");
    expect(flat(statements.fpTopConfirmedCodes)).toContain(
      "r.verdict = 'confirmed_false_positive'",
    );
    expect(flat(statements.fpTopConfirmedCodes)).toMatch(/ORDER BY n DESC, code ASC LIMIT \?$/);
    expect(statements.fpTopConfirmedCodes.values.at(-1)).toBe(FP_TOP_CODES);
    // Reviewed counts come from the review's unique key.
    for (const name of ['fpBecSignals', 'fpReleaseSignals', 'fpClicks'] as const) {
      expect(flat(statements[name]), name).toContain('LEFT JOIN false_positive_reviews r');
    }
  });

  it('refuses an invalid timeout', () => {
    expect(() => reportSql.fpReviews(scope, range, 0)).toThrow('MAX_EXECUTION_TIME');
  });
});
