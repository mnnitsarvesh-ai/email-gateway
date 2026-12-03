import {
  PARTITION_REGISTRY,
  PrismaClient,
  type PartitionSpec,
  type SqlClient,
  createMaintenanceClientUrl,
  parsePartitionName,
  periodStart,
  runPartitionMaintenance,
} from '@email-gateway/database';
import { createConnection, type RowDataPacket } from 'mysql2/promise';
import { afterAll, describe, expect, it } from 'vitest';
import { stack } from './support/env';

/**
 * Partition maintenance (D3) against the dev schema, as the migrator account: after an apply,
 * every registered table has partitions ahead of today plus pmax, and a second apply is a
 * no-op. Retention purges are left to the CLI and unit tests so this suite never deletes dev
 * data, except the api_idempotency_keys purge, which runs at a date in the year 2000 against
 * rows of a test-only organization id (the registry purge is answered "no messages"). A scratch
 * table checks exact names, splits and drops at fixed dates.
 */
// One connection, as in the CLI: the advisory lock and lock_wait_timeout are per-connection.
const prisma = new PrismaClient({
  datasourceUrl: createMaintenanceClientUrl(stack.migrationDatabaseUrl()),
});
const silent = { info: () => {}, warn: () => {}, error: () => {} };
const PROBE = 'it_partition_probe';

afterAll(async () => {
  await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS \`${PROBE}\``);
  await prisma.$disconnect();
});

async function partitionNames(table: string): Promise<string[]> {
  const rows = await prisma.$queryRawUnsafe<{ name: string }[]>(
    `SELECT PARTITION_NAME AS name FROM information_schema.PARTITIONS
      WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND PARTITION_NAME IS NOT NULL
      ORDER BY PARTITION_ORDINAL_POSITION`,
    table,
  );
  return rows.map((r) => r.name);
}

describe('partition maintenance', () => {
  it('manages the 45 partitioned tables, including the step 2.3, 3.1, 4.1, 4.2, 4.3, 4.4, 4.5, 5.1, 5.2, 6.2, 8.1, 8.4, 8.6, API-1, ATP-2 and ATP-5 tables (none added by 5.3, API-2, API-3, API-4 or ATP-1)', () => {
    // Step 4.6 §3 adds sandbox_analyses and sandbox_artifacts unpartitioned; step 5.1 §3 adds
    // message_risk_scores (partitioned) and the unpartitioned risk_scoring_profiles and
    // risk_scoring_profile_versions.
    expect(PARTITION_REGISTRY).toHaveLength(45);
    // Step API-1 §3.2: the per-mailbox API-mode copy records (core, 6 months like
    // email_messages); the five other API-mode tables are unpartitioned. Step API-2 §3.1 adds
    // api_remediation_policies and api_remediation_actions unpartitioned (registry unchanged).
    // Step API-3 §3.1 adds five unpartitioned tables (registry unchanged): clawbacks and reports
    // are low-volume operator / analyst work items with foreign keys, unique keys and a
    // 400-day row retention, not time-series data.
    for (const table of [
      'api_clawbacks',
      'api_clawback_targets',
      'api_user_reports',
      'api_mode_org_settings',
      'api_mode_cursors',
      // Step API-4 §3.2: one row per domain (scope and onboarding state), unpartitioned.
      'api_mode_domain_settings',
      // Step ATP-1 §3.1: feed sources, their sync runs (90-day row retention by the
      // intel-worker) and the cache generations, all unpartitioned platform tables.
      'threat_intel_sources',
      'threat_intel_sync_runs',
      'threat_intel_generations',
    ]) {
      expect(
        PARTITION_REGISTRY.map((s) => s.table),
        table,
      ).not.toContain(table);
    }
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain('api_remediation_actions');
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain('api_remediation_policies');
    expect(PARTITION_REGISTRY.find((s) => s.table === 'api_message_copies')).toEqual({
      table: 'api_message_copies',
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    for (const table of [
      'api_mode_connections',
      'api_mailboxes',
      'api_mailbox_addresses',
      'api_copy_dedupe_keys',
      'api_mode_counters',
    ]) {
      expect(
        PARTITION_REGISTRY.map((s) => s.table),
        table,
      ).not.toContain(table);
    }
    // Step 8.6 §3.2: journal intake messages (core, 6 months like email_messages) and the merged
    // copies of archive records (compliance, never dropped, like email_archives).
    expect(PARTITION_REGISTRY.find((s) => s.table === 'journal_intake_messages')).toMatchObject({
      column: 'received_at',
      retention: 6,
      tier: 'core',
    });
    expect(PARTITION_REGISTRY.find((s) => s.table === 'archive_record_sources')).toMatchObject({
      column: 'archive_received_at',
      retention: null,
      drop: false,
      tier: 'compliance',
    });
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toEqual(
      expect.arrayContaining(['risk_scoring_profiles']),
    );
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toEqual(
      expect.arrayContaining(['risk_scoring_profile_versions']),
    );
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toEqual(
      expect.arrayContaining(['sandbox_analyses']),
    );
    expect(PARTITION_REGISTRY.map((s) => s.table)).not.toEqual(
      expect.arrayContaining(['sandbox_artifacts']),
    );
    expect(PARTITION_REGISTRY.map((s) => s.table)).toEqual(
      expect.arrayContaining([
        'delivery_reinjections',
        'delivery_status_events',
        'email_message_parses',
        'email_auth_results',
        'attachment_scan_results',
        'sandbox_submissions',
        'message_urls',
        'url_scan_results',
        'url_rewrites',
        'url_dynamic_inspections',
        'url_click_events',
        // Step ATP-2 §3.1 (QR10).
        'qr_code_findings',
        'bec_scan_results',
        'dlp_scan_results',
        'dlp_evidence',
        'message_risk_scores',
        // Step 8.4 §3.2 (D22).
        'ato_account_activity_daily',
        'ato_auth_events',
        'ato_risk_signals',
        'ato_risk_scores',
      ]),
    );
    // Step 5.2 §3 (P16): the policy decision record lives as long as the scan rounds (was 3
    // months, detail); policy_settings and the tenant directory tables are unpartitioned.
    expect(PARTITION_REGISTRY.find((s) => s.table === 'policy_execution_logs')).toEqual({
      table: 'policy_execution_logs',
      column: 'received_at',
      granularity: 'month',
      retention: 6,
      drop: true,
      tier: 'core',
    });
    for (const table of ['policy_settings', 'tenant_departments', 'tenant_department_members']) {
      expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain(table);
    }
    // Step 5.3 §3: the quarantine store is unpartitioned (entries are purged by the quarantine
    // sweeper's row retention, Q19.6); the registry is unchanged (31 tables).
    for (const table of [
      'quarantine_messages',
      'quarantine_actions',
      'quarantine_release_logs',
      'quarantine_approval_requests',
      'quarantine_download_grants',
      'quarantine_settings',
      'quarantine_user_preferences',
      'quarantine_object_purges',
      'quarantine_digest_runs',
      'quarantine_digests',
    ]) {
      expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain(table);
    }
    // Step 6.2 §3: stored webhook events and delivery attempts are partitioned like the
    // deliveries (2 months, operational); the replay, settings, preference and alert-window
    // tables are unpartitioned (row purges by the webhook-worker maintenance, W13).
    for (const [table, column] of [
      ['webhook_events', 'occurred_at'],
      ['webhook_delivery_attempts', 'attempted_at'],
    ] as const) {
      expect(PARTITION_REGISTRY.find((s) => s.table === table)).toEqual({
        table,
        column,
        granularity: 'month',
        retention: 2,
        drop: true,
        tier: 'operational',
      });
    }
    for (const table of [
      'webhook_replays',
      'notification_settings',
      'notification_user_preferences',
      'notification_alert_windows',
    ]) {
      expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain(table);
    }
    // Step 8.1 §3: capture intents are operational (4 months: a wait in quarantine is bounded by
    // 100 days, review fix of the closing round), the disposal log is compliance
    // data partitioned by the request instant and never dropped (like email_archives); the nine
    // other archive and eDiscovery tables are unpartitioned.
    expect(PARTITION_REGISTRY.find((s) => s.table === 'archive_capture_intents')).toEqual({
      table: 'archive_capture_intents',
      column: 'received_at',
      granularity: 'month',
      retention: 4,
      drop: true,
      tier: 'operational',
    });
    for (const table of ['archive_disposals', 'email_archives']) {
      expect(PARTITION_REGISTRY.find((s) => s.table === table)).toMatchObject({
        granularity: 'month',
        retention: null,
        drop: false,
        tier: 'compliance',
      });
    }
    expect(PARTITION_REGISTRY.find((s) => s.table === 'archive_disposals')?.column).toBe(
      'requested_at',
    );
    for (const table of [
      'archive_encryption_keys',
      'archive_index_queue',
      'archive_index_checks',
      'archive_download_grants',
      'ediscovery_cases',
      'ediscovery_custodians',
      'ediscovery_searches',
      'ediscovery_search_hits',
      'ediscovery_exports',
    ]) {
      expect(PARTITION_REGISTRY.map((s) => s.table)).not.toContain(table);
    }
  });

  it('creates partitions ahead for every registered table, and a second apply is a no-op', async () => {
    const now = new Date();
    const first = await runPartitionMaintenance({
      client: prisma,
      logger: silent,
      mode: 'apply',
      now,
      purge: false,
    });
    expect(first.errors).toEqual([]);
    expect(first.ok).toBe(true);

    for (const spec of PARTITION_REGISTRY) {
      const names = await partitionNames(spec.table);
      expect(names.at(-1), spec.table).toBe('pmax');
      const current = periodStart(now, spec.granularity);
      const future = names
        .map((n) => parsePartitionName(n, spec.granularity))
        .filter((d): d is Date => d !== null && d.getTime() > current.getTime());
      expect(future.length, spec.table).toBeGreaterThanOrEqual(
        spec.granularity === 'month' ? 3 : 7,
      );
      expect(names, spec.table).toContain(
        spec.granularity === 'month'
          ? `p${current.getUTCFullYear()}${String(current.getUTCMonth() + 1).padStart(2, '0')}`
          : `p${current.toISOString().slice(0, 10).replaceAll('-', '')}`,
      );
    }

    const second = await runPartitionMaintenance({
      client: prisma,
      logger: silent,
      mode: 'apply',
      now,
      purge: false,
    });
    expect(second).toMatchObject({ ok: true, actions: [], statements: [] });
  });

  it('splits and drops a scratch table at fixed dates', async () => {
    await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS \`${PROBE}\``);
    await prisma.$executeRawUnsafe(
      `CREATE TABLE \`${PROBE}\` (
         id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
         created_at DATETIME(3) NOT NULL,
         PRIMARY KEY (id, created_at)
       ) PARTITION BY RANGE COLUMNS(created_at) (PARTITION pmax VALUES LESS THAN (MAXVALUE))`,
    );
    const spec: PartitionSpec = {
      table: PROBE,
      column: 'created_at',
      granularity: 'month',
      retention: 2,
      drop: true,
      tier: 'operational',
    };
    const run = (now: string, bootstrapFrom?: Date) =>
      runPartitionMaintenance({
        client: prisma,
        logger: silent,
        mode: 'apply',
        now: new Date(now),
        specs: [spec],
        plan: bootstrapFrom ? { bootstrapFrom } : {},
        purge: false,
      });

    // A stray row in pmax is copied by the split (warned, not fatal).
    await prisma.$executeRawUnsafe(
      `INSERT INTO \`${PROBE}\` (created_at) VALUES ('2025-12-20 10:00:00.000')`,
    );
    const bootstrap = await run('2026-03-15T12:00:00Z', new Date('2026-01-01T00:00:00Z'));
    expect(bootstrap.ok).toBe(true);
    expect(await partitionNames(PROBE)).toEqual([
      'p202601',
      'p202602',
      'p202603',
      'p202604',
      'p202605',
      'p202606',
      'pmax',
    ]);
    const [stray] = await prisma.$queryRawUnsafe<{ n: bigint }[]>(
      `SELECT COUNT(*) AS n FROM \`${PROBE}\` PARTITION (p202601)`,
    );
    expect(Number(stray?.n)).toBe(1);

    // Two months later: cutoff 2026-03-01 drops January and February; two more months ahead.
    const later = await run('2026-05-10T00:00:00Z');
    expect(later.ok).toBe(true);
    expect(await partitionNames(PROBE)).toEqual([
      'p202603',
      'p202604',
      'p202605',
      'p202606',
      'p202607',
      'p202608',
      'pmax',
    ]);
    expect((await run('2026-05-31T23:59:59Z')).actions).toEqual([]);
  });

  it('skips a run while another session holds the per-schema maintenance lock', async () => {
    const other = await createConnection(stack.migrationDatabaseUrl());
    try {
      const [[held]] = await other.query<RowDataPacket[]>(
        "SELECT GET_LOCK(LEFT(CONCAT('partition_maintenance:', DATABASE()), 64), 0) AS acquired",
      );
      expect(Number(held?.acquired)).toBe(1);
      const result = await runPartitionMaintenance({
        client: prisma,
        logger: silent,
        mode: 'apply',
        purge: false,
      });
      expect(result).toMatchObject({ ok: true, skippedLockHeld: true, actions: [] });
    } finally {
      await other.end();
    }
    // Released on disconnect (asynchronously, once the server ends the session): wait for it,
    // then the next run takes the lock again.
    const deadline = Date.now() + 5_000;
    for (;;) {
      const [free] = await prisma.$queryRawUnsafe<{ free: bigint | number | null }[]>(
        "SELECT IS_FREE_LOCK(LEFT(CONCAT('partition_maintenance:', DATABASE()), 64)) AS free",
      );
      if (Number(free?.free) === 1) break;
      if (Date.now() > deadline) throw new Error('maintenance lock not released after disconnect');
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    const after = await runPartitionMaintenance({
      client: prisma,
      logger: silent,
      mode: 'apply',
      purge: false,
    });
    expect(after.skippedLockHeld).toBe(false);
  });

  it('purges api idempotency keys one grace day after expiry (step 3.3 L11)', async () => {
    // A test-only organization id: no foreign key on the table, so no organization row is needed.
    const org = 9_000_000_000_000_000_001n;
    const insert = (key: string, expiresAt: string) =>
      prisma.$executeRawUnsafe(
        `INSERT INTO \`api_idempotency_keys\`
           (organization_id, idempotency_key, operation, principal, request_sha256, resource_id,
            status_code, response, expires_at)
         VALUES (?, ?, 'message.rescan', 'user:it', REPEAT('a', 64), 'it', 202, JSON_OBJECT(), ?)`,
        org,
        key,
        expiresAt,
      );
    await prisma.$executeRawUnsafe(
      'DELETE FROM `api_idempotency_keys` WHERE organization_id = ?',
      org,
    );
    try {
      await insert('it-expired', '2000-01-01 00:00:00.000');
      await insert('it-in-grace', '2000-01-09 12:00:00.000');
      // Case-sensitive key (utf8mb4_bin): a key differing only in case is a different row.
      await insert('IT-EXPIRED', '2000-01-01 00:00:00.000');
      // Only the purge under test may delete anything: the registry purge sees "no messages".
      const client: SqlClient = {
        $queryRawUnsafe: <T>(sql: string, ...values: unknown[]) =>
          sql.includes('MIN(`id`) AS minId FROM `email_messages`')
            ? Promise.resolve([{ minId: null }] as T)
            : prisma.$queryRawUnsafe<T>(sql, ...values),
        $executeRawUnsafe: (sql: string, ...values: unknown[]) =>
          prisma.$executeRawUnsafe(sql, ...values),
      };
      const result = await runPartitionMaintenance({
        client,
        logger: silent,
        mode: 'apply',
        now: new Date('2000-01-10T00:00:00Z'),
        specs: [],
      });
      expect(result.errors).toEqual([]);
      expect(result.purged).toContainEqual({
        table: 'api_idempotency_keys',
        rows: 2,
        batches: 1,
        capped: false,
      });
      const left = await prisma.$queryRawUnsafe<{ k: string }[]>(
        'SELECT idempotency_key AS k FROM `api_idempotency_keys` WHERE organization_id = ?',
        org,
      );
      expect(left.map((r) => r.k)).toEqual(['it-in-grace']);
    } finally {
      await prisma.$executeRawUnsafe(
        'DELETE FROM `api_idempotency_keys` WHERE organization_id = ?',
        org,
      );
    }
  });

  it('gives up partition DDL after lock_wait_timeout instead of stalling the table', async () => {
    const table = `${PROBE}_mdl`;
    await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS \`${table}\``);
    await prisma.$executeRawUnsafe(
      `CREATE TABLE \`${table}\` (
         id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
         created_at DATETIME(3) NOT NULL,
         PRIMARY KEY (id, created_at)
       ) PARTITION BY RANGE COLUMNS(created_at) (PARTITION pmax VALUES LESS THAN (MAXVALUE))`,
    );
    const spec: PartitionSpec = {
      table,
      column: 'created_at',
      granularity: 'month',
      retention: null,
      drop: false,
      tier: 'operational',
    };
    // An open transaction that has read the table holds a shared metadata lock until it ends.
    const holder = await createConnection(stack.migrationDatabaseUrl());
    try {
      await holder.query('START TRANSACTION');
      await holder.query(`SELECT COUNT(*) FROM \`${table}\``);
      const started = Date.now();
      const blocked = await runPartitionMaintenance({
        client: prisma,
        logger: silent,
        mode: 'apply',
        specs: [spec],
        purge: false,
        lockWaitTimeoutSeconds: 1,
      });
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(blocked.ok).toBe(false);
      expect(blocked.errors).toEqual([
        { table, message: expect.stringMatching(/lock wait timeout/i) as unknown },
      ]);
      await holder.query('ROLLBACK');

      // Retried on the next run once the transaction has ended.
      const retried = await runPartitionMaintenance({
        client: prisma,
        logger: silent,
        mode: 'apply',
        specs: [spec],
        purge: false,
        lockWaitTimeoutSeconds: 1,
      });
      expect(retried.ok).toBe(true);
      expect((await partitionNames(table)).length).toBeGreaterThan(1);
    } finally {
      await holder.end();
      await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS \`${table}\``);
    }
  });
});
