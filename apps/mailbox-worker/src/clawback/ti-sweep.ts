import { withTransactionDefaults } from '@email-gateway/common';
import { Prisma, type PrismaClient } from '@email-gateway/database';
import type { Logger } from '@email-gateway/logger';
import {
  clawbackSignalKey,
  ORG_SETTINGS_DEFAULTS,
  signalFacts,
  signatureGatedEligible,
  tiGatedEligible,
  type ClawbackCriteria,
  type ClawbackIntelGate,
  type ClawbackSignalFacts,
  type ClawbackTiTable,
  type ThreatCategory,
  type ThreatIndicatorType,
  type ThreatSeverity,
} from '@email-gateway/mailbox-api';
import {
  DEFAULT_INTEL_THRESHOLDS,
  evaluateIntelGate,
  TI_SOURCE_ANALYST,
  TI_SOURCE_SANDBOX,
  trustOfSourceKind,
  type IntelThresholds,
  type TiTrustTier,
} from '@email-gateway/security-contracts';
import { loadOrgApiModeState } from '../domain/api-mode-state';
import { OrgSettingsMemo } from '../domain/org-settings';
import type { MailboxMetrics } from '../metrics/mailbox-metrics';
import { big, TX_MAX_WAIT_MS, TX_TIMEOUT_MS } from '../shared/db';
import { automaticCriteria, automaticWindow, insertAutomaticClawback } from './clawback-rows';
import { searchCopies } from './search';

/** Leader lock of the TI sweep (C2.2; the health role's GET_LOCK pattern). */
export const TI_SWEEP_LOCK = 'eg:mailbox:clawback-ti';
const DAY_MS = 86_400_000;
const HEX64 = /^[0-9a-f]{64}$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

/**
 * The sweep keyset (step ATP-1 TI14: `(listed_at, id)`). Stored in `api_mode_cursors.position`
 * as `{ createdAt, id }` — the JSON key name of step API-3 is kept, so positions written before
 * ATP-1 stay valid (`listed_at` was backfilled from `created_at`).
 */
export interface SweepCursor {
  listedAt: Date;
  id: bigint;
}

/** Indicator types a clawback can act on (pre-filter of the sweep; C2.2, TI14). */
const SWEPT_INDICATOR_TYPES = ['url', 'domain', 'file_sha256', 'email'] as const;
const SWEPT_SEVERITIES = ['high', 'critical'] as const;

export interface TiSweepDeps {
  prisma: PrismaClient;
  metrics: MailboxMetrics | null;
  logger: Logger;
  now: () => Date;
  config: {
    batch: number;
    maxTargets: number;
    /** TI_MALICIOUS_MIN_CONFIDENCE / TI_SUSPICIOUS_MIN_CONFIDENCE (default 80 / 40). */
    thresholds?: IntelThresholds;
  };
  /** Cursor name prefix (integration suites run beside a live worker); '' in production. */
  cursorPrefix?: string;
  /** TEST SEAM: only these organizations get clawbacks. */
  organizationIds?: readonly bigint[];
}

export interface TiSweepReport {
  indicators: number;
  signatures: number;
  created: number;
}

/** One swept row as a signal (indicator or signature). */
interface SweptSignal {
  table: ClawbackTiTable;
  rowId: bigint;
  /** null = platform row (every API-active organization). */
  organizationId: bigint | null;
  /** `listed_at`: the keyset position and the signal time. */
  listedAt: Date;
  keys: ClawbackCriteria['keys'] | null;
  eligible: (minConfidence: number, now: Date) => boolean;
  facts: ClawbackSignalFacts;
  kind: 'threat_indicator' | 'malware_signature';
}

/** The criteria keys of an indicator (C2.2, C4.1): URL hash, domain, file hash, sender. */
export function indicatorKeys(
  type: ThreatIndicatorType,
  value: string,
  valueSha256: string,
): ClawbackCriteria['keys'] | null {
  const v = value.trim().toLowerCase();
  switch (type) {
    case 'url':
      return HEX64.test(valueSha256) ? { urlSha256: [valueSha256] } : null;
    case 'domain':
      return DOMAIN.test(v) ? { urlDomains: [v], senderDomains: [v] } : null;
    case 'file_sha256':
      return HEX64.test(v) ? { attachmentSha256: [v] } : null;
    case 'email': {
      const at = v.lastIndexOf('@');
      return at > 0 && DOMAIN.test(v.slice(at + 1)) && !/\s/.test(v) ? { senders: [v] } : null;
    }
    default:
      return null;
  }
}

/**
 * The threat-intelligence sweep of the `clawback` role leader (step API-3 C2.2; step ATP-1
 * TI14): every `API_MODE_CLAWBACK_TI_INTERVAL_SECONDS`, `threat_indicators` and
 * `malware_signatures` listed after the stored cursor (`api_mode_cursors`, `(listed_at, id)`
 * keyset over the `(listed_at, id)` indexes, batch `API_MODE_CLAWBACK_TI_BATCH`; the first run
 * starts at the default lookback). A re-listed row (expired/removed and active again,
 * unsuppressed, or its gate rose: `listed_at = now`) is swept again; the signal key (C2.5, per
 * table and row id) keeps that idempotent.
 *
 * Window and pre-filter (the documented choice): one statement per batch reads the keyset
 * window (`ORDER BY listed_at, id LIMIT batch` on the index, as a derived table) and LEFT JOINs
 * the row through the SQL pre-filter `status = 'active' AND severity IN ('high','critical')`
 * (indicators also `indicator_type IN ('url','domain','file_sha256','email')`) and its source
 * (`trust, enabled, status`). Rows outside the pre-filter come back as window positions only:
 * the cursor advances over the whole window, never past an unread row and never stuck behind a
 * long run of ineligible rows, and no `ip` / `cidr` row ever reaches `signalFacts`.
 *
 * Eligibility: tenant rows keep `tiEligible` (organization `ti_min_confidence`); platform rows
 * additionally need `evaluateIntelGate(…) === 'malicious'` with the trust of their source
 * (analyst → authoritative, sandbox → high, feed → its source's trust; a disabled, deleting or
 * missing source → ineligible); signatures need the gate `malicious` too. Eligible rows —
 * platform rows fanned out to every API-active organization, organization rows to their own —
 * get an inline search (index lookups, existence only) per organization; a clawback
 * (`trigger = threat_intel`, `INSERT IGNORE`) is created only when at least one copy matches and
 * the organization's automatic clawback is not `off`. The cursor advances after each batch. The
 * tenant of a platform indicator comes from the worker's fan-out, never a client.
 */
export class TiSweep {
  private readonly txPrisma: PrismaClient;

  constructor(private readonly deps: TiSweepDeps) {
    this.txPrisma = withTransactionDefaults(deps.prisma, {
      timeoutMs: TX_TIMEOUT_MS,
      maxWaitMs: TX_MAX_WAIT_MS,
    });
  }

  cursorName(table: ClawbackTiTable): string {
    return `${this.deps.cursorPrefix ?? ''}ti:${table}`.slice(0, 64);
  }

  async runOnce(): Promise<TiSweepReport> {
    const report: TiSweepReport = { indicators: 0, signatures: 0, created: 0 };
    const settings = new OrgSettingsMemo();
    const orgs = await this.activeOrganizations();
    for (const table of ['threat_indicators', 'malware_signatures'] as const) {
      for (let pass = 0; pass < 50; pass++) {
        const cursor = await this.cursor(table);
        const window =
          table === 'threat_indicators'
            ? await this.indicators(cursor)
            : await this.signatures(cursor);
        if (window === null) break;
        const { rows: signals, last, count } = window;
        for (const row of signals) {
          if (table === 'threat_indicators') report.indicators += 1;
          else report.signatures += 1;
          const targets =
            row.organizationId === null ? orgs : orgs.filter((o) => o === row.organizationId);
          // A failure leaves the cursor before this batch: the batch is replayed next run and
          // the signal key makes the replay create nothing twice.
          for (const organizationId of targets) {
            if (await this.signalFor(row, organizationId, settings)) report.created += 1;
          }
        }
        await this.storeCursor(table, last);
        if (count < this.deps.config.batch) break;
      }
    }
    if (report.created > 0) {
      this.deps.logger.info({ ...report }, 'threat-intelligence sweep created clawbacks');
    }
    return report;
  }

  /** Organizations with an API connection whose API mode is active (D1), test seam applied. */
  private async activeOrganizations(): Promise<bigint[]> {
    const rows = await this.deps.prisma.apiModeConnection.findMany({
      where: this.deps.organizationIds
        ? { organizationId: { in: [...this.deps.organizationIds] } }
        : {},
      select: { organizationId: true },
      distinct: ['organizationId'],
      orderBy: { organizationId: 'asc' },
    });
    const out: bigint[] = [];
    for (const { organizationId } of rows) {
      const state = await loadOrgApiModeState(this.deps.prisma, organizationId);
      if (state?.active) out.push(organizationId);
    }
    return out;
  }

  private async cursor(table: ClawbackTiTable): Promise<SweepCursor> {
    const row = await this.deps.prisma.apiModeCursor.findUnique({
      where: { name: this.cursorName(table) },
      select: { position: true },
    });
    // `createdAt` is the stored JSON key of step API-3; since ATP-1 it holds `listed_at`.
    const position = row?.position as { createdAt?: unknown; id?: unknown } | null | undefined;
    if (
      position &&
      typeof position.createdAt === 'string' &&
      typeof position.id === 'string' &&
      /^[0-9]{1,20}$/.test(position.id) &&
      !Number.isNaN(Date.parse(position.createdAt))
    ) {
      return { listedAt: new Date(position.createdAt), id: BigInt(position.id) };
    }
    // First run: never older than the (default) lookback.
    const start = this.deps.now().getTime() - ORG_SETTINGS_DEFAULTS.clawbackLookbackDays * DAY_MS;
    return { listedAt: new Date(start), id: 0n };
  }

  private async storeCursor(table: ClawbackTiTable, cursor: SweepCursor): Promise<void> {
    const position = JSON.stringify({
      createdAt: cursor.listedAt.toISOString(),
      id: cursor.id.toString(),
    });
    const now = this.deps.now();
    await this.deps.prisma.$executeRaw`
      INSERT INTO api_mode_cursors (name, position, updated_at)
      VALUES (${this.cursorName(table)}, ${position}, ${now})
      ON DUPLICATE KEY UPDATE position = VALUES(position), updated_at = VALUES(updated_at)`;
  }

  private get thresholds(): IntelThresholds {
    return this.deps.config.thresholds ?? DEFAULT_INTEL_THRESHOLDS;
  }

  /**
   * The platform gate of a row (TI5) with the trust of its source; null when the source is
   * disabled, deleting or missing (the row is ineligible).
   */
  private platformGate(row: {
    source: string;
    source_id: bigint | number | null;
    src_trust: string | null;
    src_enabled: boolean | number | bigint | null;
    src_status: string | null;
    severity: ThreatSeverity;
    confidence: number;
  }): ClawbackIntelGate | null {
    let trust: TiTrustTier;
    if (row.source_id !== null) {
      if (row.src_trust === null || !Number(row.src_enabled) || row.src_status !== 'active') {
        return null;
      }
      trust = trustOfSourceKind('feed', row.src_trust as TiTrustTier) as TiTrustTier;
    } else if (row.source === TI_SOURCE_ANALYST) trust = 'authoritative';
    else if (row.source === TI_SOURCE_SANDBOX) trust = 'high';
    // A legacy platform source string without a source row: lowest trust (never malicious).
    else trust = 'low';
    return evaluateIntelGate(
      { scope: 'platform', severity: row.severity, confidence: row.confidence, trust },
      this.thresholds,
    ).gate;
  }

  /**
   * One keyset window of `threat_indicators` (see the class comment): every window position,
   * the pre-filtered rows with their source. Null when the window is empty.
   */
  private async indicators(
    cursor: SweepCursor,
  ): Promise<{ rows: SweptSignal[]; last: SweepCursor; count: number } | null> {
    const window = await this.deps.prisma.$queryRaw<
      Array<{
        wid: bigint | number;
        wlisted: Date;
        id: bigint | number | null;
        organization_id: bigint | number | null;
        indicator_type: ThreatIndicatorType | null;
        value: string | null;
        value_sha256: string | null;
        severity: ThreatSeverity | null;
        confidence: number | null;
        category: ThreatCategory | null;
        expires_at: Date | null;
        source: string | null;
        source_id: bigint | number | null;
        src_trust: string | null;
        src_enabled: boolean | number | bigint | null;
        src_status: string | null;
      }>
    >`
      SELECT w.id AS wid, w.listed_at AS wlisted,
             t.id, t.organization_id, t.indicator_type, t.value, t.value_sha256, t.severity,
             t.confidence, t.category, t.expires_at, t.source, t.source_id,
             s.trust AS src_trust, s.enabled AS src_enabled, s.status AS src_status
      FROM (
        SELECT id, listed_at FROM threat_indicators
        WHERE listed_at > ${cursor.listedAt}
           OR (listed_at = ${cursor.listedAt} AND id > ${cursor.id})
        ORDER BY listed_at, id
        LIMIT ${this.deps.config.batch}
      ) w
      LEFT JOIN threat_indicators t
        ON t.id = w.id
       AND t.status = 'active'
       AND t.severity IN (${Prisma.join(SWEPT_SEVERITIES)})
       AND t.indicator_type IN (${Prisma.join(SWEPT_INDICATOR_TYPES)})
      LEFT JOIN threat_intel_sources s ON s.id = t.source_id
      ORDER BY w.listed_at, w.id`;
    if (window.length === 0) return null;
    const lastRow = window[window.length - 1]!;
    const rows: SweptSignal[] = [];
    for (const r of window) {
      if (r.id === null || big(r.id) !== big(r.wid)) continue;
      const type = r.indicator_type as ThreatIndicatorType;
      // Never facts or keys for network indicators (the pre-filter already excludes them).
      if (type === 'ip' || type === 'cidr') continue;
      const severity = r.severity as ThreatSeverity;
      const confidence = Number(r.confidence);
      const tenant = r.organization_id !== null;
      const gate = tenant
        ? null
        : this.platformGate({
            source: r.source ?? '',
            source_id: r.source_id,
            src_trust: r.src_trust,
            src_enabled: r.src_enabled,
            src_status: r.src_status,
            severity,
            confidence,
          });
      const facts = signalFacts({
        kind: 'threat_indicator',
        indicatorType: type,
        severity,
        confidence,
        category: r.category,
      });
      const expiresAt = r.expires_at;
      rows.push({
        table: 'threat_indicators',
        rowId: big(r.id),
        organizationId: tenant ? big(r.organization_id!) : null,
        listedAt: r.wlisted,
        keys: indicatorKeys(type, r.value ?? '', r.value_sha256 ?? ''),
        eligible: (minConfidence: number, now: Date) =>
          tiGatedEligible(
            {
              indicatorType: type,
              severity,
              confidence,
              expiresAt,
              scope: tenant ? 'tenant' : 'platform',
              gate,
            },
            minConfidence,
            now,
          ),
        facts,
        kind: 'threat_indicator',
      });
    }
    return {
      rows,
      last: { listedAt: lastRow.wlisted, id: big(lastRow.wid) },
      count: window.length,
    };
  }

  /** One keyset window of `malware_signatures` (platform-wide; gate `malicious` required). */
  private async signatures(
    cursor: SweepCursor,
  ): Promise<{ rows: SweptSignal[]; last: SweepCursor; count: number } | null> {
    const window = await this.deps.prisma.$queryRaw<
      Array<{
        wid: bigint | number;
        wlisted: Date;
        id: bigint | number | null;
        sha256: string | null;
        severity: ThreatSeverity | null;
        confidence: number | null;
        expires_at: Date | null;
        source: string | null;
        source_id: bigint | number | null;
        src_trust: string | null;
        src_enabled: boolean | number | bigint | null;
        src_status: string | null;
      }>
    >`
      SELECT w.id AS wid, w.listed_at AS wlisted,
             m.id, m.sha256, m.severity, m.confidence, m.expires_at, m.source, m.source_id,
             s.trust AS src_trust, s.enabled AS src_enabled, s.status AS src_status
      FROM (
        SELECT id, listed_at FROM malware_signatures
        WHERE listed_at > ${cursor.listedAt}
           OR (listed_at = ${cursor.listedAt} AND id > ${cursor.id})
        ORDER BY listed_at, id
        LIMIT ${this.deps.config.batch}
      ) w
      LEFT JOIN malware_signatures m
        ON m.id = w.id
       AND m.status = 'active'
       AND m.severity IN (${Prisma.join(SWEPT_SEVERITIES)})
      LEFT JOIN threat_intel_sources s ON s.id = m.source_id
      ORDER BY w.listed_at, w.id`;
    if (window.length === 0) return null;
    const lastRow = window[window.length - 1]!;
    const rows: SweptSignal[] = [];
    for (const r of window) {
      if (r.id === null || big(r.id) !== big(r.wid)) continue;
      const severity = r.severity as ThreatSeverity;
      const gate = this.platformGate({
        source: r.source ?? '',
        source_id: r.source_id,
        src_trust: r.src_trust,
        src_enabled: r.src_enabled,
        src_status: r.src_status,
        severity,
        confidence: Number(r.confidence),
      });
      const expiresAt = r.expires_at;
      rows.push({
        table: 'malware_signatures',
        rowId: big(r.id),
        organizationId: null,
        listedAt: r.wlisted,
        keys: indicatorKeys('file_sha256', r.sha256 ?? '', ''),
        eligible: (_minConfidence: number, now: Date) =>
          signatureGatedEligible({ severity, expiresAt, gate }, now),
        facts: signalFacts({ kind: 'malware_signature', severity }),
        kind: 'malware_signature',
      });
    }
    return {
      rows,
      last: { listedAt: lastRow.wlisted, id: big(lastRow.wid) },
      count: window.length,
    };
  }

  /** One (signal, organization): eligibility, inline existence search, clawback. */
  private async signalFor(
    row: SweptSignal,
    organizationId: bigint,
    memo: OrgSettingsMemo,
  ): Promise<boolean> {
    if (row.keys === null) return false;
    const settings = await memo.get(this.deps.prisma, organizationId);
    if (settings.autoClawback === 'off') return false;
    const now = this.deps.now();
    if (!row.eligible(settings.tiMinConfidence, now)) return false;
    const criteria = automaticCriteria({
      window: automaticWindow(now, settings.clawbackLookbackDays, now),
      keys: row.keys,
    });
    if (criteria === null) return false;
    const found = await searchCopies(this.deps.prisma, organizationId, criteria, {
      maxTargets: this.deps.config.maxTargets,
      firstOnly: true,
    });
    if (found.kind !== 'ok' || found.copies.length === 0) return false;
    const signalAt = row.listedAt;
    const created = await this.txPrisma.$transaction((tx) =>
      insertAutomaticClawback(tx, {
        organizationId,
        trigger: 'threat_intel',
        signalKey: clawbackSignalKey(organizationId, {
          source: 'ti',
          table: row.table,
          rowId: row.rowId,
        }),
        signal: {
          v: 1,
          kind: row.kind,
          refs:
            row.table === 'threat_indicators'
              ? { indicatorId: row.rowId.toString() }
              : { signatureId: row.rowId.toString() },
          facts: row.facts,
          signalAt: signalAt.toISOString(),
        },
        criteria,
        facts: row.facts,
        signalAt,
        now,
      }),
    );
    if (created) this.deps.metrics?.clawback('threat_intel', 'created');
    return created;
  }
}
