import { describe, expect, it } from 'vitest';
import {
  type ExistingPartition,
  PartitionPlanError,
  addPeriods,
  formatBound,
  parseBound,
  parsePartitionName,
  partitionName,
  planPartitionChanges,
  retentionCutoff,
} from './planner';
import { PARTITION_REGISTRY, type PartitionSpec } from './registry';

const opts = { aheadMonths: 3, aheadDays: 7 };
const pmax: ExistingPartition = { name: 'pmax', description: 'MAXVALUE' };
const spec = (table: string): PartitionSpec => {
  const found = PARTITION_REGISTRY.find((s) => s.table === table);
  if (!found) throw new Error(table);
  return found;
};
const monthly = (...names: string[]): ExistingPartition[] => [
  ...names.map((name) => {
    const start = parsePartitionName(name, 'month')!;
    return { name, description: `'${formatBound(addPeriods(start, 'month', 1))}'` };
  }),
  pmax,
];
const daily = (...names: string[]): ExistingPartition[] => [
  ...names.map((name) => {
    const start = parsePartitionName(name, 'day')!;
    return { name, description: `'${formatBound(addPeriods(start, 'day', 1))}'` };
  }),
  pmax,
];
const utc = (iso: string) => new Date(iso);

describe('registry', () => {
  it('lists the 45 partitioned tables (D3, steps 2.3, 3.1, 4.1, 4.2, 4.3, 4.4, 4.5, 5.1, 6.2, 8.1, 8.4, 8.6, API-1, ATP-2 and ATP-5) with their retention', () => {
    expect(PARTITION_REGISTRY).toHaveLength(45);
    expect(new Set(PARTITION_REGISTRY.map((s) => s.table)).size).toBe(45);
    const byTable = Object.fromEntries(PARTITION_REGISTRY.map((s) => [s.table, s]));
    // Step ATP-5 (§3, C10): fingerprints and campaign members live as long as email_scans.
    for (const table of ['message_fingerprints', 'campaign_members']) {
      expect(byTable[table], table).toMatchObject({
        column: 'received_at',
        granularity: 'month',
        retention: 6,
        drop: true,
        tier: 'core',
      });
      expect(byTable[table]!.guard).toBeUndefined();
    }
    // Step API-1 (§3.2): the per-mailbox copy records live as long as email_messages (core).
    expect(byTable.api_message_copies).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.api_message_copies!.guard).toBeUndefined();
    // Step 8.6 (§3.2): journal intake messages live as long as email_messages (core); the
    // merged copies of an archive record are compliance data, never dropped.
    expect(byTable.journal_intake_messages).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.journal_intake_messages!.guard).toBeUndefined();
    expect(byTable.archive_record_sources).toMatchObject({
      column: 'archive_received_at',
      granularity: 'month',
      retention: null,
      drop: false,
      tier: 'compliance',
    });
    // Step 8.4 (§3.3, D22): the four account takeover tables, monthly, dropped after retention.
    expect(
      Object.fromEntries(
        [
          'ato_auth_events',
          'ato_account_activity_daily',
          'ato_risk_signals',
          'ato_risk_scores',
        ].map((table) => {
          const spec = byTable[table]!;
          return [table, [spec.column, spec.granularity, spec.retention, spec.drop, spec.tier]];
        }),
      ),
    ).toEqual({
      ato_auth_events: ['occurred_at', 'month', 3, true, 'detail'],
      ato_account_activity_daily: ['day_start', 'month', 6, true, 'core'],
      ato_risk_signals: ['detected_at', 'month', 13, true, 'core'],
      ato_risk_scores: ['computed_at', 'month', 13, true, 'core'],
    });
    for (const table of ['ato_auth_events', 'ato_risk_signals']) {
      expect(byTable[table]!.guard, table).toBeUndefined();
    }
    expect(byTable.email_messages).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
    });
    expect(byTable.scan_engine_results).toMatchObject({ retention: 3 });
    expect(byTable.bounce_events).toMatchObject({ column: 'occurred_at', retention: 6 });
    expect(byTable.webhook_deliveries).toMatchObject({ column: 'event_occurred_at', retention: 2 });
    expect(byTable.email_archives).toMatchObject({ retention: null, drop: false });
    // Step 8.1: capture intents are operational (4 months, longer than the 30-day maximum intent
    // age and the 100-day bound of a wait in quarantine); the disposal log is compliance data
    // and never dropped.
    expect(byTable.archive_capture_intents).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 4,
      drop: true,
      tier: 'operational',
    });
    expect(byTable.archive_capture_intents!.retention! * 28).toBeGreaterThan(100);
    expect(byTable.archive_capture_intents!.guard).toBeUndefined();
    expect(byTable.archive_disposals).toMatchObject({
      column: 'requested_at',
      granularity: 'month',
      retention: null,
      drop: false,
      tier: 'compliance',
    });
    expect(byTable.email_archives).toMatchObject({ tier: 'compliance' });
    // Step 2.3 delivery tables.
    expect(byTable.delivery_reinjections).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.delivery_status_events).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 3,
      drop: true,
      tier: 'detail',
    });
    // Step 3.1 parse stage table.
    expect(byTable.email_message_parses).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    // Step 4.1 authentication results (same retention as email_scans).
    expect(byTable.email_auth_results).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.email_auth_results!.retention).toBe(byTable.email_scans!.retention);
    // Step 4.2 per-attachment results and sandbox submissions (same retention as email_scans).
    for (const table of ['attachment_scan_results', 'sandbox_submissions']) {
      expect(byTable[table], table).toMatchObject({
        column: 'received_at',
        granularity: 'month',
        retention: 6,
        drop: true,
        tier: 'core',
      });
      expect(byTable[table]!.retention).toBe(byTable.email_scans!.retention);
      expect(byTable[table]!.guard).toBeUndefined();
    }
    // Step 4.3 URL tables (6 months, core); clicks are partitioned by the click instant.
    for (const table of [
      'message_urls',
      'url_scan_results',
      'url_rewrites',
      'url_dynamic_inspections',
      // Step ATP-2 (QR10): QR findings of a url round.
      'qr_code_findings',
    ]) {
      expect(byTable[table], table).toMatchObject({
        column: 'received_at',
        granularity: 'month',
        retention: 6,
        drop: true,
        tier: 'core',
      });
      expect(byTable[table]!.guard).toBeUndefined();
    }
    expect(byTable.url_click_events).toMatchObject({
      column: 'clicked_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.url_click_events!.guard).toBeUndefined();
    // Step 4.4 BEC results (same retention as email_scans).
    expect(byTable.bec_scan_results).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.bec_scan_results!.retention).toBe(byTable.email_scans!.retention);
    expect(byTable.bec_scan_results!.guard).toBeUndefined();
    // Step 4.5: the DLP result lives as long as the scan rounds; evidence metadata one month
    // longer than the maximum tenant evidence retention (180 days) allows to expire.
    expect(byTable.dlp_scan_results).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.dlp_scan_results!.retention).toBe(byTable.email_scans!.retention);
    expect(byTable.dlp_evidence).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 7,
      drop: true,
      tier: 'core',
    });
    expect(byTable.dlp_evidence!.retention! * 30).toBeGreaterThan(180);
    expect(byTable.dlp_evidence!.guard).toBeUndefined();
    // Step 5.1: the risk scores of a round live as long as the scan rounds.
    expect(byTable.message_risk_scores).toMatchObject({
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    expect(byTable.message_risk_scores!.retention).toBe(byTable.email_scans!.retention);
    expect(byTable.message_risk_scores!.guard).toBeUndefined();
    // Step 6.2: stored webhook events and delivery attempts live as long as the deliveries.
    expect(byTable.webhook_events).toMatchObject({
      column: 'occurred_at',
      granularity: 'month',
      retention: 2,
      drop: true,
      tier: 'operational',
    });
    expect(byTable.webhook_delivery_attempts).toMatchObject({
      column: 'attempted_at',
      granularity: 'month',
      retention: 2,
      drop: true,
      tier: 'operational',
    });
    for (const table of ['webhook_events', 'webhook_delivery_attempts']) {
      expect(byTable[table]!.retention).toBe(byTable.webhook_deliveries!.retention);
      expect(byTable[table]!.guard).toBeUndefined();
    }
    expect(byTable.audit_logs).toMatchObject({
      column: 'created_at',
      retention: null,
      drop: false,
    });
    expect(byTable.message_outbox).toMatchObject({
      column: 'created_at',
      granularity: 'day',
      retention: 7,
      guard: { kind: 'no-null-rows', column: 'published_at' },
    });
  });
});

describe('partition names and bounds', () => {
  it('formats and parses monthly and daily names in UTC', () => {
    expect(partitionName(utc('2026-12-01T00:00:00Z'), 'month')).toBe('p202612');
    expect(partitionName(utc('2028-02-29T00:00:00Z'), 'day')).toBe('p20280229');
    expect(parsePartitionName('p202612', 'month')).toEqual(utc('2026-12-01T00:00:00Z'));
    expect(parsePartitionName('p20280229', 'day')).toEqual(utc('2028-02-29T00:00:00Z'));
  });

  it('rejects malformed or impossible names', () => {
    expect(parsePartitionName('p202613', 'month')).toBeNull();
    expect(parsePartitionName('p20270229', 'day')).toBeNull(); // 2027 is not a leap year
    expect(parsePartitionName('p20261101', 'month')).toBeNull();
    expect(parsePartitionName('p202611', 'day')).toBeNull();
    expect(parsePartitionName('pmax', 'month')).toBeNull();
    expect(parsePartitionName('x202611', 'month')).toBeNull();
  });

  it('parses PARTITION_DESCRIPTION values', () => {
    expect(parseBound('MAXVALUE')).toBe('MAXVALUE');
    expect(parseBound("'2026-12-01 00:00:00'")).toEqual(utc('2026-12-01T00:00:00Z'));
    expect(parseBound("'2026-12-01 00:00:00.000'")).toEqual(utc('2026-12-01T00:00:00Z'));
    expect(parseBound('739000')).toBeNull();
  });
});

describe('planPartitionChanges', () => {
  it('bootstraps from pmax only: current month plus 3 ahead', () => {
    const actions = planPartitionChanges(
      spec('email_messages'),
      [pmax],
      utc('2026-11-15T10:00:00Z'),
      opts,
    );
    expect(actions).toEqual([
      {
        kind: 'split-pmax',
        partitions: [
          { name: 'p202611', lessThan: '2026-12-01 00:00:00' },
          { name: 'p202612', lessThan: '2027-01-01 00:00:00' },
          { name: 'p202701', lessThan: '2027-02-01 00:00:00' },
          { name: 'p202702', lessThan: '2027-03-01 00:00:00' },
        ],
      },
    ]);
  });

  it('bootstraps from --bootstrap-from and never drops on the bootstrap run', () => {
    const actions = planPartitionChanges(
      spec('email_events'),
      [pmax],
      utc('2026-11-15T00:00:00Z'),
      {
        ...opts,
        bootstrapFrom: utc('2026-07-20T00:00:00Z'),
      },
    );
    expect(actions).toHaveLength(1);
    const split = actions[0]!;
    expect(split.kind).toBe('split-pmax');
    if (split.kind === 'split-pmax') {
      expect(split.partitions.map((p) => p.name)).toEqual([
        'p202607',
        'p202608',
        'p202609',
        'p202610',
        'p202611',
        'p202612',
        'p202701',
        'p202702',
      ]);
    }
  });

  it('rejects a bootstrap date in the future', () => {
    expect(() =>
      planPartitionChanges(spec('email_messages'), [pmax], utc('2026-11-15T00:00:00Z'), {
        ...opts,
        bootstrapFrom: utc('2027-01-01T00:00:00Z'),
      }),
    ).toThrow(PartitionPlanError);
  });

  it('is a no-op when enough partitions exist', () => {
    const existing = monthly('p202611', 'p202612', 'p202701', 'p202702');
    expect(
      planPartitionChanges(spec('email_messages'), existing, utc('2026-11-30T23:59:59.999Z'), opts),
    ).toEqual([]);
  });

  it('extends across the December → January rollover', () => {
    const existing = monthly('p202610', 'p202611', 'p202612', 'p202701');
    const actions = planPartitionChanges(
      spec('email_messages'),
      existing,
      utc('2026-12-01T00:00:00Z'),
      opts,
    );
    expect(actions).toEqual([
      {
        kind: 'split-pmax',
        partitions: [
          { name: 'p202702', lessThan: '2027-03-01 00:00:00' },
          { name: 'p202703', lessThan: '2027-04-01 00:00:00' },
        ],
      },
    ]);
    const yearEnd = planPartitionChanges(
      spec('email_messages'),
      monthly('p202609', 'p202610', 'p202611', 'p202612'),
      utc('2026-10-01T00:00:00Z'),
      opts,
    );
    expect(yearEnd).toEqual([
      { kind: 'split-pmax', partitions: [{ name: 'p202701', lessThan: '2027-02-01 00:00:00' }] },
    ]);
  });

  it('plans daily partitions across a leap day (UTC boundaries)', () => {
    const actions = planPartitionChanges(
      spec('message_outbox'),
      [pmax],
      utc('2028-02-27T23:30:00Z'),
      opts,
    );
    expect(actions).toEqual([
      {
        kind: 'split-pmax',
        partitions: [
          { name: 'p20280227', lessThan: '2028-02-28 00:00:00' },
          { name: 'p20280228', lessThan: '2028-02-29 00:00:00' },
          { name: 'p20280229', lessThan: '2028-03-01 00:00:00' },
          { name: 'p20280301', lessThan: '2028-03-02 00:00:00' },
          { name: 'p20280302', lessThan: '2028-03-03 00:00:00' },
          { name: 'p20280303', lessThan: '2028-03-04 00:00:00' },
          { name: 'p20280304', lessThan: '2028-03-05 00:00:00' },
          { name: 'p20280305', lessThan: '2028-03-06 00:00:00' },
        ],
      },
    ]);
  });

  it('drops a monthly partition exactly when its upper bound reaches the cutoff', () => {
    // 6 months at 2027-06-xx: cutoff 2026-12-01, so p202611 (< 2026-12-01) goes, p202612 stays.
    const existing = monthly(
      'p202611',
      'p202612',
      'p202701',
      'p202702',
      'p202703',
      'p202704',
      'p202705',
      'p202706',
      'p202707',
      'p202708',
      'p202709',
    );
    expect(retentionCutoff(spec('email_messages'), utc('2027-06-30T23:59:59Z'))).toEqual(
      utc('2026-12-01T00:00:00Z'),
    );
    expect(
      planPartitionChanges(spec('email_messages'), existing, utc('2027-06-01T00:00:00Z'), opts),
    ).toEqual([{ kind: 'drop', partitions: ['p202611'] }]);
    // One millisecond earlier it is still May: cutoff 2026-11-01, nothing expires.
    expect(
      planPartitionChanges(spec('email_messages'), existing, utc('2027-05-31T23:59:59.999Z'), opts),
    ).toEqual([]);
  });

  it('drops a daily partition exactly at today − N days', () => {
    const existing = daily(
      'p20261101',
      'p20261102',
      'p20261103',
      'p20261104',
      'p20261105',
      'p20261106',
      'p20261107',
      'p20261108',
      'p20261109',
      'p20261110',
      'p20261111',
      'p20261112',
      'p20261113',
      'p20261114',
      'p20261115',
      'p20261116',
    );
    // today 2026-11-09: cutoff 2026-11-02; p20261101 (< 11-02) is expired.
    expect(
      planPartitionChanges(spec('message_outbox'), existing, utc('2026-11-09T00:00:00Z'), opts),
    ).toEqual([{ kind: 'drop', partitions: ['p20261101'] }]);
    expect(
      planPartitionChanges(spec('message_outbox'), existing, utc('2026-11-08T23:59:59Z'), opts),
    ).toEqual([]);
  });

  it('never drops tables marked drop: false', () => {
    const existing = monthly('p202001', 'p202002', 'p202611', 'p202612', 'p202701', 'p202702');
    for (const table of ['audit_logs', 'email_archives']) {
      const actions = planPartitionChanges(
        spec(table),
        existing,
        utc('2026-11-15T00:00:00Z'),
        opts,
      );
      expect(
        actions.filter((a) => a.kind === 'drop'),
        table,
      ).toEqual([]);
    }
    const custom: PartitionSpec = { ...spec('email_messages'), drop: false };
    expect(planPartitionChanges(custom, existing, utc('2026-11-15T00:00:00Z'), opts)).toEqual([]);
  });

  it('refuses tables that break the naming convention', () => {
    const now = utc('2026-11-15T00:00:00Z');
    expect(() =>
      planPartitionChanges(
        spec('email_messages'),
        [{ name: 'p0', description: "'2026-12-01 00:00:00'" }, pmax],
        now,
        opts,
      ),
    ).toThrow(/unexpected partition name/);
    expect(() =>
      planPartitionChanges(
        spec('email_messages'),
        [{ name: 'p202611', description: "'2026-11-15 00:00:00'" }, pmax],
        now,
        opts,
      ),
    ).toThrow(/expected '2026-12-01 00:00:00'/);
    expect(() =>
      planPartitionChanges(spec('email_messages'), monthly('p202611').slice(0, 1), now, opts),
    ).toThrow(/no pmax/);
    expect(() =>
      planPartitionChanges(spec('message_outbox'), monthly('p202611'), now, opts),
    ).toThrow(PartitionPlanError);
  });
});
