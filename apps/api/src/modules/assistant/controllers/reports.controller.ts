import { Controller, Get, Header, Param, Res, StreamableFile, UseGuards } from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiOkResponse,
  ApiOperation,
  ApiParam,
  ApiProduces,
  ApiTags,
} from '@nestjs/swagger';
import type { Response } from 'express';
import {
  CurrentPrincipal,
  CurrentScope,
  RequirePermissions,
  UserOnly,
} from '../../../auth-contracts/decorators';
import type { Principal } from '../../../auth-contracts/principal';
import type { TenantScope } from '../../../auth-contracts/tenant-scope';
import { ApiCodedError } from '../../../http/coded-exception';
import { ACCESS_TOKEN_SCHEME } from '../../../http/openapi';
import { RateClass } from '../../../rate-limit/rate-class.decorator';
import { Client } from '../../auth/client-context.decorator';
import type { ClientContext } from '../../auth/services/session.service';
import { ZodValidationPipe } from '../../../validation/zod-validation.pipe';
import {
  ApiAssistantChatForbidden,
  ApiAssistantResponse,
  ApiAssistantUnavailable,
  USER_ONLY_RULE,
} from '../api-docs';
import { ASSISTANT_PERMISSIONS as P } from '../assistant.constants';
import { ASSISTANT_ERROR_CODES as C } from '../assistant.errors';
import {
  ASSISTANT_EXAMPLES as X,
  PublicIdSchema,
  ReportResultSchema,
  type ReportResultView,
} from '../dto/assistant.schemas';
import { ReportPdfService } from '../services/reports/report-pdf.service';
import { ReportsService } from '../services/reports/reports.service';
import { userOf } from './assistant.controller';
import { AssistantOwnOrganizationGuard } from '../assistant-own-organization.guard';

const publicId = new ZodValidationPipe(PublicIdSchema);

/**
 * The reports of the assistant (step AI-R §4.1, D6; ADR-0095; step AI-7b D3: the PDF). Translation
 * only: ownership and the object read live in `ReportsService`, the PDF in `ReportPdfService`. Tagged `assistant`, so the registry classifies the
 * route `not_applicable` (the model never calls it).
 */
@ApiTags('assistant')
@ApiBearerAuth(ACCESS_TOKEN_SCHEME)
@UserOnly()
@UseGuards(AssistantOwnOrganizationGuard)
@Controller({ path: 'assistant/reports', version: '1' })
export class AssistantReportsController {
  constructor(
    private readonly reports: ReportsService,
    private readonly pdfs: ReportPdfService,
  ) {}

  @Get(':reportId')
  @RequirePermissions(P.use)
  @Header('Cache-Control', 'no-store')
  @ApiParam({ name: 'reportId', description: 'Report public id (UUID)', format: 'uuid' })
  @ApiOperation({
    summary: 'Get an assistant report',
    description:
      'One of your own security reports generated in chat (`report_generate`): its metadata ' +
      '(`assistant-report-view/1`: status, period, sections, omitted sections with their ' +
      'reasons, summary figures, size, SHA-256, template version) with its emails (newest ' +
      'first, at most 20; the address is null after the content purge) and, while the report ' +
      'is `available`, the stored HTML. The HTML is a self-contained, inert document (no ' +
      'script, no link, no external resource) and is served only inside this JSON: show it in ' +
      'a sandboxed iframe (`srcdoc`, `sandbox=""`). `html` is null for `pending`, `failed` and ' +
      '`purged` reports (purged with the conversation content: still `200`, so the card can ' +
      'show the state). A report belongs to the user and organization that generated it; any ' +
      'other report answers `404 assistant_report_not_found`. Not available during a platform ' +
      'override (`403 assistant_own_organization_only`). ' +
      '`Cache-Control: no-store`.' +
      USER_ONLY_RULE,
  })
  @ApiAssistantResponse(200, ReportResultSchema, X.report, 'The report and its HTML')
  @ApiCodedError(404, 'Unknown report, or one of another user or organization', [C.reportNotFound])
  @ApiAssistantChatForbidden()
  @ApiAssistantUnavailable()
  get(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('reportId', publicId) reportId: string,
  ): Promise<ReportResultView> {
    return this.reports.get(userOf(principal), scope, reportId);
  }

  @Get(':reportId/pdf')
  @RequirePermissions(P.use)
  @RateClass('expensive')
  @Header('Cache-Control', 'no-store')
  @ApiParam({ name: 'reportId', description: 'Report public id (UUID)', format: 'uuid' })
  @ApiOperation({
    summary: 'Download an assistant report as PDF',
    description:
      'The PDF of one of your own security reports (step AI-7b, ADR-0112): the same access as ' +
      '`GET /assistant/reports/{reportId}` (your own report in your own organization only; any ' +
      'other report answers `404 assistant_report_not_found`; not available during a platform ' +
      'override, `403 assistant_own_organization_only`). The PDF is rendered lazily on the ' +
      'first download from the byte-identical stored report HTML (SHA-256 verified) by an ' +
      'isolated renderer (JavaScript off, no network) and cached next to it; later downloads ' +
      'serve the cached PDF while it matches the report. A4 with the report title and period ' +
      'in the header and the generation time and page numbers in the footer. `purged` reports ' +
      'answer `410 assistant_report_purged`; `pending`, `queued` and `failed` reports `409 ' +
      'assistant_report_not_ready`. When the PDF is not offered on this platform: `503 ' +
      'assistant_report_pdf_disabled` (the report view says `pdf.available: false`). The ' +
      'renderer busy (`503 assistant_report_pdf_busy`) or unreachable (`503 ' +
      'assistant_report_pdf_unavailable`) answers with `Retry-After`; a report beyond the PDF ' +
      'caps answers `413 assistant_report_pdf_too_large` (download the HTML instead). Every ' +
      'download is audited (`assistant.report_pdf_downloaded`, committed before the bytes are ' +
      'sent). Answered with `Content-Type: application/pdf`, `Content-Disposition: attachment; ' +
      'filename="security-report-<YYYY-MM-DD>.pdf"` (UTC date of generation), `Cache-Control: ' +
      'no-store`, `X-Content-Type-Options: nosniff` and `Content-Security-Policy: sandbox; ' +
      "default-src 'none'`. Rate class `expensive`." +
      USER_ONLY_RULE,
  })
  @ApiProduces('application/pdf')
  @ApiOkResponse({
    description: 'The report PDF',
    schema: { type: 'string', format: 'binary' },
    headers: {
      'Content-Disposition': {
        description: '`attachment; filename="security-report-<YYYY-MM-DD>.pdf"`',
        schema: { type: 'string' },
      },
      'Cache-Control': {
        description: '`no-store`',
        schema: { type: 'string', enum: ['no-store'] },
      },
    },
  })
  @ApiCodedError(404, 'Unknown report, or one of another user or organization', [C.reportNotFound])
  @ApiCodedError(409, 'The report is not ready (pending, queued or failed)', [C.reportNotReady])
  @ApiCodedError(410, 'The report was purged with the conversation content', [C.reportPurged])
  @ApiCodedError(413, 'The report exceeds the PDF size or page caps', [C.reportPdfTooLarge])
  @ApiAssistantChatForbidden()
  @ApiAssistantUnavailable(
    [C.reportPdfDisabled, C.reportPdfBusy, C.reportPdfUnavailable],
    'the PDF is not offered on this platform (`assistant_report_pdf_disabled`), the renderer ' +
      'is busy (`assistant_report_pdf_busy`, `Retry-After`) or cannot produce the PDF now ' +
      '(`assistant_report_pdf_unavailable`, `Retry-After`)',
  )
  async pdf(
    @CurrentPrincipal() principal: Principal,
    @CurrentScope() scope: TenantScope,
    @Param('reportId', publicId) reportId: string,
    @Client() client: ClientContext,
    @Res({ passthrough: true }) res: Response,
  ): Promise<StreamableFile> {
    const file = await this.pdfs.download(userOf(principal), scope, reportId, client.ip);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'");
    return new StreamableFile(file.bytes, {
      type: 'application/pdf',
      disposition: `attachment; filename="${file.filename}"`,
      length: file.sizeBytes,
    });
  }
}
