import { Injectable } from '@nestjs/common';
import { type Counter, type Gauge, type Histogram, MetricsService } from '@email-gateway/common';

/** Seconds; a turn runs up to ASSISTANT_TURN_DEADLINE_MS (≤ 300 s). */
const TURN_BUCKETS = [0.5, 1, 2.5, 5, 10, 20, 30, 60, 90, 120, 300];
/** Seconds; one loopback tool call (≤ ASSISTANT_TOOL_TIMEOUT_MS). */
const TOOL_BUCKETS = [0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 15, 60];
/** Seconds from a proposal to the user's decision (≤ ASSISTANT_CONFIRMATION_TTL_SECONDS). */
const CONFIRMATION_BUCKETS = [1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 900];
/** Bytes of a rendered report (≤ ASSISTANT_REPORT_MAX_HTML_BYTES ≤ 2 MiB). */
const REPORT_BYTE_BUCKETS = [
  8192, 16_384, 32_768, 65_536, 131_072, 262_144, 524_288, 1_048_576, 2_097_152,
];

/** Seconds of one model call (≤ ASSISTANT_TIMEOUT_MS). */
const LLM_BUCKETS = [0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120];
/** Seconds from a queued report job to its end (≤ ASSISTANT_REPORT_JOB_TTL_SECONDS ≤ 2 h). */
const REPORT_JOB_BUCKETS = [1, 2.5, 5, 10, 20, 30, 60, 120, 300, 600, 1800, 3600, 7200];

/** Seconds of one renderer call (≤ REPORT_RENDER_TIMEOUT_MS ≤ 120 s; step AI-7b §4.4). */
const REPORT_PDF_RENDER_BUCKETS = [0.25, 0.5, 1, 2, 3, 5, 8, 13, 20, 35, 60, 120];

/** Outcomes of `api_assistant_report_pdf_requests_total` (step AI-7b §4.4). */
export type ReportPdfOutcome =
  | 'cached'
  | 'rendered'
  | 'disabled'
  | 'not_ready'
  | 'purged'
  | 'busy'
  | 'unavailable'
  | 'too_large';

/** Outcomes of `assistant_report_jobs_total` (step AI-6 D8). */
export type ReportJobOutcome =
  'queued' | 'succeeded' | 'failed' | 'expired' | 'cancelled' | 'retried';
/** Outcomes of `assistant_tenant_key_validations_total` (step AI-6 D7). */
export type TenantKeyValidationOutcome = 'valid' | 'rejected' | 'unverified';

/** Outcomes of `assistant_reports_total` (step AI-R D11). */
export type ReportOutcome = 'generated' | 'failed' | 'denied';
/** Outcomes of `assistant_report_sources_total` (step AI-R D11). */
export type ReportSourceMetricOutcome = 'ok' | 'omitted_permission' | 'unavailable' | 'unexpected';
/** Outcomes of `assistant_report_emails_total` (step AI-R D11). */
export type ReportEmailOutcome = 'queued' | 'refused_recipient' | 'limit' | 'failed';

/** Outcomes of `assistant_confirmations_total` (step AI-2 D11). */
export type ConfirmationOutcome =
  | 'proposed'
  | 'executed'
  | 'failed'
  | 'cancelled'
  | 'expired'
  | 'refused_session'
  | 'refused_token'
  | 'refused_digest'
  | 'refused_state'
  /** Step AI-3 D10: a proposal guard refused the change at confirm. */
  | 'refused_guard'
  | 'reauth_required'
  | 'reauth_failed'
  | 'outcome_unknown';

/**
 * The assistant series of design D11 on the api registry (`GET /metrics`). Labels are provider,
 * model, outcome, module, access, decision, kind, reason, budget scope and (reports) a registry
 * tool name only: never an
 * organization, user, conversation, tool argument or text.
 */
@Injectable()
export class AssistantMetrics {
  readonly turns: Counter<'provider' | 'model' | 'outcome'>;
  readonly turnSeconds: Histogram;
  readonly llmTokens: Counter<'provider' | 'model' | 'kind'>;
  readonly llmErrors: Counter<'provider' | 'reason'>;
  readonly toolCalls: Counter<'module' | 'access' | 'decision' | 'outcome'>;
  readonly toolSeconds: Histogram<'module'>;
  readonly budgetRefusals: Counter<'scope'>;
  readonly activeTurns: Gauge;
  readonly confirmations: Counter<'risk' | 'outcome'>;
  readonly confirmationSeconds: Histogram;
  readonly reports: Counter<'outcome'>;
  readonly reportBytes: Histogram;
  readonly reportSources: Counter<'tool' | 'outcome'>;
  readonly reportEmails: Counter<'outcome'>;
  // Step AI-6 D8.
  readonly llmRequests: Counter<'provider' | 'role' | 'outcome'>;
  readonly llmSeconds: Histogram<'provider' | 'role'>;
  readonly providerSwitches: Counter<'from' | 'to' | 'reason'>;
  readonly providerFallbackActive: Gauge;
  readonly providerBreakerOpen: Gauge<'provider' | 'role'>;
  readonly tenantKeyValidations: Counter<'outcome'>;
  readonly pseudonyms: Counter<'kind'>;
  readonly reportJobs: Counter<'outcome'>;
  readonly reportJobSeconds: Histogram;
  // Step AI-7b §4.4.
  readonly reportPdfRequests: Counter<'outcome'>;
  readonly reportPdfRenderSeconds: Histogram;

  constructor(metrics: MetricsService) {
    this.turns = metrics.counter(
      'assistant_turns_total',
      'Assistant turns by provider, model and outcome (completed, failed, cancelled, refused)',
      ['provider', 'model', 'outcome'],
    );
    this.turnSeconds = metrics.histogram(
      'assistant_turn_seconds',
      'Duration of assistant turns',
      [],
      TURN_BUCKETS,
    );
    this.llmTokens = metrics.counter(
      'assistant_llm_tokens_total',
      'LLM tokens by provider, model and kind (input, output, cache_read, cache_write)',
      ['provider', 'model', 'kind'],
    );
    this.llmErrors = metrics.counter(
      'assistant_llm_errors_total',
      'LLM provider call failures by provider and reason code',
      ['provider', 'reason'],
    );
    this.toolCalls = metrics.counter(
      'assistant_tool_calls_total',
      'Assistant tool calls by module, access, executor decision (allowed, denied_*, incl. ' +
        'denied_guard) and outcome',
      ['module', 'access', 'decision', 'outcome'],
    );
    this.toolSeconds = metrics.histogram(
      'assistant_tool_seconds',
      'Duration of assistant loopback tool calls by module',
      ['module'],
      TOOL_BUCKETS,
    );
    this.budgetRefusals = metrics.counter(
      'assistant_budget_refusals_total',
      'Turns refused at start by budget scope (tenant, platform, user = the per-minute window, ' +
        'user_tokens = the per-user daily budget, concurrency)',
      ['scope'],
    );
    this.activeTurns = metrics.gauge(
      'assistant_active_turns',
      'Assistant turns running in this api process',
    );
    this.confirmations = metrics.counter(
      'assistant_confirmations_total',
      'Assistant write confirmations by risk and outcome (proposed, executed, failed, cancelled, ' +
        'expired, refused_*, reauth_required, reauth_failed, outcome_unknown)',
      ['risk', 'outcome'],
    );
    this.confirmationSeconds = metrics.histogram(
      'assistant_confirmation_seconds',
      'Time from an assistant write proposal to the user’s decision',
      [],
      CONFIRMATION_BUCKETS,
    );
    // Step AI-R D11 (no organization or user labels; `tool` is a fixed registry name).
    this.reports = metrics.counter(
      'assistant_reports_total',
      'Assistant report generations by outcome (generated, failed, denied)',
      ['outcome'],
    );
    this.reportBytes = metrics.histogram(
      'assistant_report_bytes',
      'Size of generated assistant reports in bytes',
      [],
      REPORT_BYTE_BUCKETS,
    );
    this.reportSources = metrics.counter(
      'assistant_report_sources_total',
      'Source reads of assistant reports by tool and outcome (ok, omitted_permission, ' +
        'unavailable, unexpected)',
      ['tool', 'outcome'],
    );
    this.reportEmails = metrics.counter(
      'assistant_report_emails_total',
      'Assistant report emails by outcome (queued, refused_recipient, limit, failed)',
      ['outcome'],
    );
    // Step AI-6 D8 (no organization or user labels; `role` = primary, fallback or tenant).
    this.llmRequests = metrics.counter(
      'assistant_llm_requests_total',
      'Model calls by provider, candidate role (primary, fallback, tenant) and outcome (ok or ' +
        'the failure reason code)',
      ['provider', 'role', 'outcome'],
    );
    this.llmSeconds = metrics.histogram(
      'assistant_llm_seconds',
      'Duration of one model call by provider and candidate role',
      ['provider', 'role'],
      LLM_BUCKETS,
    );
    this.providerSwitches = metrics.counter(
      'assistant_provider_switches_total',
      'Provider candidate switches by from/to role and reason (breaker_open at turn start, the ' +
        'failure reason of a same-turn switch, tenant_key_invalid)',
      ['from', 'to', 'reason'],
    );
    this.providerFallbackActive = metrics.gauge(
      'assistant_provider_fallback_active',
      '1 when the last turn start of this process selected the platform secondary provider ' +
        'because the primary was unhealthy',
    );
    this.providerBreakerOpen = metrics.gauge(
      'assistant_provider_breaker_open',
      'Breaker state of the platform provider candidates (1 open) by provider and role, ' +
        'refreshed at turn start and by GET /assistant/status',
      ['provider', 'role'],
    );
    this.tenantKeyValidations = metrics.counter(
      'assistant_tenant_key_validations_total',
      'Probes of organization provider keys by outcome (valid, rejected, unverified)',
      ['outcome'],
    );
    this.pseudonyms = metrics.counter(
      'assistant_pseudonyms_total',
      'New pseudonym mappings by kind (email, ip, domain, name) and values over the ' +
        'per-conversation cap (overflow)',
      ['kind'],
    );
    this.reportJobs = metrics.counter(
      'assistant_report_jobs_total',
      'Background report jobs by outcome (queued, succeeded, failed, expired, cancelled, retried)',
      ['outcome'],
    );
    this.reportJobSeconds = metrics.histogram(
      'assistant_report_job_seconds',
      'Time from a queued report job to its end',
      [],
      REPORT_JOB_BUCKETS,
    );
    // Step AI-7b §4.4 (no organization or user labels).
    this.reportPdfRequests = metrics.counter(
      'api_assistant_report_pdf_requests_total',
      'Assistant report PDF downloads by outcome (cached, rendered, disabled, not_ready, purged, ' +
        'busy, unavailable, too_large)',
      ['outcome'],
    );
    this.reportPdfRenderSeconds = metrics.histogram(
      'api_assistant_report_pdf_render_seconds',
      'Duration of report-renderer calls of the api',
      [],
      REPORT_PDF_RENDER_BUCKETS,
    );
  }
}
