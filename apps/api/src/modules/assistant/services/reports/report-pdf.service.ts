import { Inject, Injectable, Logger } from '@nestjs/common';
import { getRequestId } from '@email-gateway/logger';
import { API_CONFIG } from '../../../../api-config.token';
import { AuditService } from '../../../../audit/audit.service';
import type { UserPrincipal } from '../../../../auth-contracts/principal';
import type { TenantScope } from '../../../../auth-contracts/tenant-scope';
import { CodedHttpException } from '../../../../http/coded-exception';
import { assertNotOverride } from '../../assistant-own-organization.guard';
import {
  ASSISTANT_AUDIT,
  type AssistantConfig,
  AUDIT_RESOURCE,
  REPORT_PDF_BUSY_RETRY_SECONDS,
  REPORT_PDF_RENDERS_PER_PROCESS,
  REPORT_PDF_UNAVAILABLE_RETRY_SECONDS,
  REPORT_RENDER_CONTRACT,
  reportPdfEnabled,
} from '../../assistant.constants';
import {
  ASSISTANT_ERROR_CODES as C,
  assistantReportNotFound,
  assistantReportNotReady,
  assistantReportPdfBusy,
  assistantReportPdfDisabled,
  assistantReportPdfUnavailable,
  assistantReportPurged,
} from '../../assistant.errors';
import { ReportsRepository, type ReportWithRefs } from '../../repositories/reports.repository';
import { AssistantMetrics, type ReportPdfOutcome } from '../assistant-metrics';
import {
  ReportObjectError,
  ReportObjectStore,
  reportPdfKey,
  sha256Hex,
} from './report-object-store';
import { ReportRenderClient, reportPdfHeader } from './report-render.client';

/** The PDF of a report as the route sends it. */
export interface ReportPdfFile {
  bytes: Buffer;
  /** `security-report-<UTC YYYY-MM-DD of the generation>.pdf`. */
  filename: string;
  sizeBytes: number;
}

/** A PDF ready to serve: cached or just rendered. */
interface PdfResult {
  bytes: Buffer;
  pages: number;
  cached: boolean;
}

/** A report that is `available` with its stored object (narrowed). */
type AvailableReport = ReportWithRefs & { objectKey: string; sha256: string };

const PDF_MAGIC = '%PDF-';
const SHA256_HEX = /^[0-9a-f]{64}$/;

/** The download file name of a report generated at `createdAt` (UTC date). */
export function reportPdfFileName(createdAt: Date): string {
  return `security-report-${createdAt.toISOString().slice(0, 10)}.pdf`;
}

/** The metric outcome of a refusal (null: not counted, e.g. 404/403). */
function outcomeOf(error: unknown): ReportPdfOutcome | null {
  if (!(error instanceof CodedHttpException)) return null;
  switch (error.code) {
    case C.reportPdfDisabled:
      return 'disabled';
    case C.reportNotReady:
      return 'not_ready';
    case C.reportPurged:
      return 'purged';
    case C.reportPdfBusy:
      return 'busy';
    case C.reportPdfUnavailable:
      return 'unavailable';
    case C.reportPdfTooLarge:
      return 'too_large';
    default:
      return null;
  }
}

/**
 * `GET /assistant/reports/{reportId}/pdf` (step AI-7b D2, D3, I32–I35; ADR-0112): the PDF of the
 * caller's own report, rendered lazily from the byte-identical stored HTML by the isolated
 * `report-renderer` and cached next to the HTML at the derived key. Order (D3): never under a
 * platform override; `503 assistant_report_pdf_disabled` when switched off; the owner's row
 * (`404 assistant_report_not_found`); `410 assistant_report_purged` / `409
 * assistant_report_not_ready`; a cache hit (metadata `source-sha256` = the row's SHA-256,
 * `renderer` = `report-render/1`, the bytes hash to `pdf-sha256`, `%PDF-`, size bound) or a render
 * (single flight per report in this process, at most REPORT_PDF_RENDERS_PER_PROCESS at once:
 * `503 assistant_report_pdf_busy`), the put, and the re-check of the row on the writer (a report
 * purged or changed meanwhile loses its new PDF: every version deleted, `410`/`409`); then the
 * `assistant.report_pdf_downloaded` audit, committed before the bytes are returned. Logs carry
 * ids and codes only, never keys, titles or content.
 */
@Injectable()
export class ReportPdfService {
  private readonly logger = new Logger(ReportPdfService.name);
  /** In-flight renders of this process by report row id and source SHA-256 (single flight). */
  private readonly inflight = new Map<string, Promise<PdfResult>>();

  constructor(
    @Inject(API_CONFIG) private readonly config: AssistantConfig,
    private readonly reports: ReportsRepository,
    private readonly store: ReportObjectStore,
    private readonly client: ReportRenderClient,
    private readonly audit: AuditService,
    private readonly metrics: AssistantMetrics,
  ) {}

  /** Renders running in this process (tests, diagnostics). */
  get rendersInFlight(): number {
    return this.inflight.size;
  }

  async download(
    principal: UserPrincipal,
    scope: TenantScope,
    reportId: string,
    sourceIp: string | null = null,
  ): Promise<ReportPdfFile> {
    try {
      const file = await this.produce(principal, scope, reportId, sourceIp);
      return file;
    } catch (error) {
      const outcome = outcomeOf(error);
      if (outcome !== null) this.metrics.reportPdfRequests.inc({ outcome });
      throw error;
    }
  }

  private async produce(
    principal: UserPrincipal,
    scope: TenantScope,
    reportId: string,
    sourceIp: string | null,
  ): Promise<ReportPdfFile> {
    // 1. Step AI-7a D1 (defence in depth; the class guard refuses first).
    assertNotOverride(principal);
    // 2. Switched off (no renderer URL or the platform switch).
    if (!reportPdfEnabled(this.config)) throw assistantReportPdfDisabled();
    // 3. The owner's row (same rule as the JSON route).
    const row = await this.reports.findOwned({ scope, userId: principal.userId }, null, reportId);
    if (!row) throw assistantReportNotFound();
    // 4. Its state.
    if (row.status === 'purged') throw assistantReportPurged();
    if (row.status !== 'available' || row.objectKey === null || row.sha256 === null) {
      throw assistantReportNotReady();
    }
    const report = row as AvailableReport;
    let pdfKey: string;
    try {
      pdfKey = reportPdfKey(report.objectKey);
    } catch {
      this.logger.warn({
        message: 'Assistant report PDF key not derivable',
        reportId: report.publicId,
        code: 'foreign_key',
      });
      throw assistantReportPdfUnavailable(REPORT_PDF_UNAVAILABLE_RETRY_SECONDS);
    }
    // 5. Cache or render.
    const result = (await this.cached(report, pdfKey)) ?? (await this.renderShared(report, pdfKey));
    // 6. Audit, committed before the bytes leave.
    await this.audit.record({
      organizationId: scope.organizationId,
      actor: this.audit.actorFrom(principal),
      action: ASSISTANT_AUDIT.reportPdfDownloaded,
      resourceType: AUDIT_RESOURCE.report,
      resourceId: report.publicId,
      sourceIp,
      metadata: {
        cached: result.cached,
        sizeBytes: result.bytes.length,
        pageCount: result.pages,
        renderer: REPORT_RENDER_CONTRACT,
        templateVersion: report.templateVersion,
      },
    });
    this.metrics.reportPdfRequests.inc({ outcome: result.cached ? 'cached' : 'rendered' });
    return {
      bytes: result.bytes,
      filename: reportPdfFileName(report.createdAt),
      sizeBytes: result.bytes.length,
    };
  }

  /** D2 cache hit rules; anything else (missing, older renderer, mismatch, S3 error) is a miss. */
  private async cached(report: AvailableReport, pdfKey: string): Promise<PdfResult | null> {
    let stored: Awaited<ReturnType<ReportObjectStore['getPdf']>>;
    try {
      stored = await this.store.getPdf(
        report.organizationId,
        pdfKey,
        this.config.ASSISTANT_REPORT_PDF_MAX_BYTES,
      );
    } catch (error) {
      this.logger.warn({
        message: 'Assistant report PDF cache unreadable',
        reportId: report.publicId,
        code: error instanceof ReportObjectError ? error.why : errorName(error),
      });
      return null;
    }
    if (stored === null) return null;
    const meta = stored.metadata;
    const pages = /^[1-9]\d{0,5}$/.test(meta.pages ?? '') ? Number(meta.pages) : 0;
    const pdfSha = meta['pdf-sha256'] ?? '';
    const hit =
      meta['source-sha256'] === report.sha256.toLowerCase() &&
      meta.renderer === REPORT_RENDER_CONTRACT &&
      SHA256_HEX.test(pdfSha) &&
      sha256Hex(stored.bytes) === pdfSha &&
      stored.bytes.length <= this.config.ASSISTANT_REPORT_PDF_MAX_BYTES &&
      stored.bytes.subarray(0, PDF_MAGIC.length).toString('latin1') === PDF_MAGIC &&
      pages >= 1;
    return hit ? { bytes: stored.bytes, pages, cached: true } : null;
  }

  /** Single flight per report and source in this process, capped per process (D2). */
  private renderShared(report: AvailableReport, pdfKey: string): Promise<PdfResult> {
    const key = `${report.id.toString()}:${report.sha256}`;
    const running = this.inflight.get(key);
    if (running) return running;
    if (this.inflight.size >= REPORT_PDF_RENDERS_PER_PROCESS) {
      this.logger.warn({
        message: 'Assistant report PDF refused: process render cap',
        reportId: report.publicId,
        code: 'process_cap',
      });
      return Promise.reject(assistantReportPdfBusy(REPORT_PDF_BUSY_RETRY_SECONDS));
    }
    const promise = this.render(report, pdfKey).finally(() => {
      this.inflight.delete(key);
    });
    this.inflight.set(key, promise);
    return promise;
  }

  private async render(report: AvailableReport, pdfKey: string): Promise<PdfResult> {
    // The byte-identical source (I32): the stored object, SHA-256 checked against the row.
    let html: Buffer;
    try {
      html = await this.store.get(
        report.organizationId,
        report.objectKey,
        Math.max(report.sizeBytes ?? 0, 1),
        report.sha256,
      );
    } catch (error) {
      this.logger.warn({
        message: 'Assistant report object unreadable for the PDF',
        reportId: report.publicId,
        code: error instanceof ReportObjectError ? error.why : errorName(error),
      });
      throw assistantReportPdfUnavailable(REPORT_PDF_UNAVAILABLE_RETRY_SECONDS);
    }
    const sourceSha256 = report.sha256.toLowerCase();
    const started = process.hrtime.bigint();
    let rendered: Awaited<ReturnType<ReportRenderClient['render']>>;
    try {
      rendered = await this.client.render({
        requestId: getRequestId(),
        html,
        sourceSha256,
        header: reportPdfHeader(report),
      });
    } finally {
      this.metrics.reportPdfRenderSeconds.observe(Number(process.hrtime.bigint() - started) / 1e9);
    }
    const pdfSha256 = sha256Hex(rendered.bytes);
    try {
      await this.store.putPdf(report.organizationId, pdfKey, rendered.bytes, {
        sourceSha256,
        pdfSha256,
        renderer: rendered.renderer,
        pages: rendered.pages,
      });
    } catch (error) {
      // Served anyway; the next download renders again.
      this.logger.warn({
        message: 'Assistant report PDF not cached',
        reportId: report.publicId,
        code: error instanceof ReportObjectError ? error.why : errorName(error),
      });
    }
    // I35: the report may have been purged (or regenerated) during the render.
    const now = await this.reports.objectState(report.organizationId, report.id);
    if (
      now === null ||
      now.status !== 'available' ||
      now.objectKey !== report.objectKey ||
      now.sha256 !== report.sha256
    ) {
      try {
        await this.store.delete(report.organizationId, pdfKey);
      } catch (error) {
        this.logger.warn({
          message: 'Assistant report PDF of a purged report not deleted',
          reportId: report.publicId,
          code: error instanceof ReportObjectError ? error.why : errorName(error),
        });
      }
      throw now === null || now.status === 'purged'
        ? assistantReportPurged()
        : assistantReportNotReady();
    }
    return { bytes: rendered.bytes, pages: rendered.pages, cached: false };
  }
}

function errorName(error: unknown): string {
  const name = (error as { name?: unknown } | null)?.name;
  return typeof name === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(name) ? name : 'error';
}
