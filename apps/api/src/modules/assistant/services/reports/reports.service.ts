import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import {
  atoRangeFor,
  REPORT_OMIT_REASONS,
  REPORT_RANGES,
  REPORT_SECTIONS,
  type ReportOmitReason,
  type ReportRange,
  type ReportSection,
} from '@email-gateway/assistant';
import type { UserPrincipal } from '../../../../auth-contracts/principal';
import type { TenantScope } from '../../../../auth-contracts/tenant-scope';
import { API_CONFIG } from '../../../../api-config.token';
import {
  type AssistantConfig,
  REPORT_VIEW_DELIVERIES,
  reportPdfEnabled,
} from '../../assistant.constants';
import { assistantReportNotFound } from '../../assistant.errors';
import type { ReportResultView, ReportView } from '../../dto/assistant.schemas';
import {
  type DeliveryRow,
  ReportDeliveriesRepository,
} from '../../repositories/report-deliveries.repository';
import { type ReportJobRow, ReportJobsRepository } from '../../repositories/report-jobs.repository';
import {
  type ReportObjectRow,
  ReportsRepository,
  type ReportWithRefs,
} from '../../repositories/reports.repository';
import {
  deleteReportObjects,
  isReportKeyOf,
  ReportObjectError,
  ReportObjectStore,
} from './report-object-store';
import { assertNotOverride } from '../../assistant-own-organization.guard';

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value);

const SECTION_SET: ReadonlySet<string> = new Set(REPORT_SECTIONS);
const REASON_SET: ReadonlySet<string> = new Set(REPORT_OMIT_REASONS);

/** The stored `sections` JSON → included sections and omissions (unknown values dropped). */
export function sectionsOf(value: unknown): {
  included: ReportSection[];
  omitted: Array<{ section: ReportSection; reason: ReportOmitReason; code: string | null }>;
  atoRange: ReportRange | null;
} {
  const v = isRecord(value) ? value : {};
  const included = (Array.isArray(v.included) ? v.included : []).filter(
    (s): s is ReportSection => typeof s === 'string' && SECTION_SET.has(s),
  );
  const omitted = (Array.isArray(v.omitted) ? v.omitted : []).flatMap((o) =>
    isRecord(o) &&
    typeof o.section === 'string' &&
    SECTION_SET.has(o.section) &&
    typeof o.reason === 'string' &&
    REASON_SET.has(o.reason)
      ? [
          {
            section: o.section as ReportSection,
            reason: o.reason as ReportOmitReason,
            code: typeof o.code === 'string' ? o.code : null,
          },
        ]
      : [],
  );
  const atoRange =
    typeof v.atoRange === 'string' && (REPORT_RANGES as readonly string[]).includes(v.atoRange)
      ? (v.atoRange as ReportRange)
      : null;
  return { included, omitted, atoRange };
}

/** The stored `figures` JSON → `{ label, value }[]` (at most 8). */
export function figuresOf(value: unknown): Array<{ label: string; value: string }> {
  return (Array.isArray(value) ? value : [])
    .flatMap((f) =>
      isRecord(f) && typeof f.label === 'string' && typeof f.value === 'string'
        ? [{ label: f.label, value: f.value }]
        : [],
    )
    .slice(0, 8);
}

/**
 * Row → `ReportView` (§4.1; public ids only, ISO instants, deliveries newest first; step AI-6 D5:
 * the background job of an asynchronous report; step AI-7b D6: `pdf.available` = the PDF is
 * switched on and the report is `available`).
 */
export function reportView(
  row: ReportWithRefs,
  deliveries: readonly DeliveryRow[],
  job: Pick<ReportJobRow, 'status' | 'attempts' | 'errorCode' | 'expiresAt'> | null = null,
  pdfEnabled = false,
): ReportView {
  const sections = sectionsOf(row.sections);
  return {
    id: row.publicId,
    conversationId: row.conversationPublicId,
    executionId: row.executionPublicId,
    status: row.status,
    title: row.title,
    period: {
      from: row.periodFrom.toISOString(),
      to: row.periodTo.toISOString(),
      granularity: row.granularity,
      atoRange: sections.atoRange ?? atoRangeFor(row.periodTo.getTime() - row.periodFrom.getTime()),
    },
    sections: sections.included,
    omitted: sections.omitted,
    figures: figuresOf(row.figures),
    sizeBytes: row.sizeBytes,
    sha256: row.sha256,
    templateVersion: row.templateVersion,
    createdAt: row.createdAt.toISOString(),
    deliveries: deliveries.slice(0, REPORT_VIEW_DELIVERIES).map((d) => ({
      id: d.publicId,
      to: d.recipientAddress,
      recipientKind: d.recipientKind,
      status: d.status,
      errorCode: d.errorCode,
      requestedAt: d.requestedAt.toISOString(),
      sentAt: d.sentAt === null ? null : d.sentAt.toISOString(),
    })),
    job:
      job === null
        ? null
        : {
            status: job.status,
            attempts: job.attempts,
            errorCode: job.errorCode,
            expiresAt: job.expiresAt.toISOString(),
          },
    pdf: { available: pdfEnabled && row.status === 'available' },
  };
}

/**
 * The reports of the assistant as their owner sees them (step AI-R §4.1, D6, D7): `GET
 * /assistant/reports/{reportId}` (owner only — organization of the scope and the user, never
 * under a platform override (step AI-7a D1) — else `404 assistant_report_not_found`; the HTML from object storage only while
 * the report is `available`, inside JSON, never as `text/html`) and the deletion of report
 * objects after a content purge (retention job and the conversation delete route). Logs carry
 * ids and codes only, never keys or HTML.
 */
@Injectable()
export class ReportsService {
  private readonly logger = new Logger(ReportsService.name);

  constructor(
    private readonly reports: ReportsRepository,
    private readonly deliveries: ReportDeliveriesRepository,
    private readonly store: ReportObjectStore,
    @Optional() private readonly jobs?: ReportJobsRepository,
    @Optional()
    @Inject(API_CONFIG)
    private readonly config?: Pick<
      AssistantConfig,
      'ASSISTANT_REPORT_PDF_ENABLED' | 'REPORT_RENDER_URL'
    >,
  ) {}

  now(): Date {
    return new Date();
  }

  async get(
    principal: UserPrincipal,
    scope: TenantScope,
    reportId: string,
  ): Promise<ReportResultView> {
    // Step AI-7a D1 (defence in depth; the route guard refuses first).
    assertNotOverride(principal);
    const owner = { scope, userId: principal.userId };
    const row = await this.reports.findOwned(owner, null, reportId);
    if (!row) throw assistantReportNotFound();
    const deliveries = await this.deliveries.listForReport(
      scope.organizationId,
      row.id,
      REPORT_VIEW_DELIVERIES,
    );
    const job = this.jobs ? await this.jobs.forReport(scope.organizationId, row.id) : null;
    const pdf = this.config !== undefined && reportPdfEnabled(this.config);
    return { report: reportView(row, deliveries, job, pdf), html: await this.htmlOf(row) };
  }

  /** The stored HTML of an available report; null otherwise or when the object is unreadable. */
  private async htmlOf(row: ReportWithRefs): Promise<string | null> {
    if (row.status !== 'available' || row.objectKey === null || row.sha256 === null) return null;
    try {
      const bytes = await this.store.get(
        row.organizationId,
        row.objectKey,
        Math.max(row.sizeBytes ?? 0, 1),
        row.sha256,
      );
      return bytes.toString('utf8');
    } catch (error) {
      if (!(error instanceof ReportObjectError)) throw error;
      this.logger.warn({
        message: 'Assistant report object unreadable',
        reportId: row.publicId,
        code: error.why,
      });
      return null;
    }
  }

  /**
   * Deletes one purged report's objects — the derived PDF first, then the HTML (step AI-7b D5) —
   * (a missing object counts as deleted; a key outside the
   * organization's prefix is never requested and only cleared) and stamps the row. False when
   * the store failed (the row stays for the next run).
   */
  async deleteObject(row: ReportObjectRow, now: Date = this.now()): Promise<boolean> {
    try {
      if (row.objectKey !== null && isReportKeyOf(row.objectKey, row.organizationId)) {
        // Step AI-7b D5 (I35): the derived PDF key first, then the HTML (every version).
        await deleteReportObjects(this.store, row.organizationId, row.objectKey);
      }
    } catch (error) {
      this.logger.warn({
        message: 'Assistant report object delete failed',
        reportRowId: row.id.toString(),
        code: (error as { name?: unknown }).name ?? 'error',
      });
      return false;
    }
    return this.reports.markObjectDeleted(row.organizationId, row.id, now);
  }

  /** D7: the objects of one conversation's purged reports right after `DELETE` (best effort). */
  async deleteConversationObjects(organizationId: bigint, conversationId: bigint): Promise<number> {
    let deleted = 0;
    try {
      for (const row of await this.reports.objectsOfConversation(organizationId, conversationId)) {
        if (await this.deleteObject(row)) deleted += 1;
      }
    } catch (error) {
      this.logger.warn({
        message: 'Assistant report objects of a deleted conversation left to the retention job',
        code: (error as { name?: unknown }).name ?? 'error',
      });
    }
    return deleted;
  }
}
