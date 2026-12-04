import {
  attachmentResultSchema,
  AUTH_OUTCOMES,
  BEC_MAX_AI_ASSESSMENTS,
  BEC_MAX_AI_SHADOW_ASSESSMENTS,
  BEC_MAX_EVIDENCE_ITEMS,
  BEC_MAX_FEEDBACK_REFS,
  BEC_MAX_RULES,
  becAiAssessmentViewSchema,
  becAiShadowAssessmentViewSchema,
  becAccountRiskSchema,
  BEC_BRAND_SOURCES,
  becFeedbackRefSchema,
  becInputsSchema,
  becRuleEntrySchema,
  becRuleEvidenceSchema,
  becVerdictSchema,
  CLICK_DECISIONS,
  dlpResultViewSchema,
  DMARC_POLICIES,
  ARTIFACT_CONTENT_TYPES,
  ARTIFACT_KINDS,
  REWRITE_SKIP_REASONS,
  SANDBOX_BACKENDS,
  SANDBOX_ISOLATION_CLASSES,
  SANDBOX_MAX_REASON_CODES,
  SANDBOX_SKIP_REASONS,
  SANDBOX_VERDICTS,
  SCAN_VERDICTS,
  sandboxReportViewSchema,
  QR_LIMIT_CODES,
  qrEvidenceSchema,
  qrFindingViewSchema,
  urlResultSchema,
  htmlStructureEvidenceSchema,
  urlDocumentsEvidenceSchema,
  urlDownloadsEvidenceSchema,
} from '@email-gateway/security-contracts';
import { policyEvaluationViewSchema } from '@email-gateway/policy-dsl';
import { riskScoreViewSchema } from '@email-gateway/risk-scoring';
import { z } from 'zod';

/**
 * Shapes of `GET /messages/{messageId}/scans` (step 4.1 S16, docs/plan/steps/09-rspamd.md):
 * one entry per scan round (`email_scans`), newest round first, with the engine results
 * (`scan_engine_results`: the final row as the result, every row as an attempt), the
 * authentication results (`email_auth_results`) and the engine's symbols (`evidence.signals`).
 * Scores, codes, symbol names, bounded symbol options and authentication outcomes only: never
 * message content. Step 4.2 A16: the `attachment` engine entry also lists its per-attachment
 * results (`attachment_scan_results`; hashes, sizes, type ids, signature and rule names, counts
 * and codes, never file content or archive entry names). Step 4.3 U16: the `url` engine entry also
 * lists its per-URL results (`message_urls` + `url_scan_results`, the latest dynamic inspection,
 * a click summary from `url_click_events`) and the round's rewrite (`url_rewrites`); normalized
 * URLs, hosts, codes and counts, never page content, anchor text or titles. Step 4.4 B15: the
 * `bec` engine entry carries its explainable verdict (`bec_scan_results`: versions, scores,
 * thresholds, input states, fired rules with structured evidence, AI assessments, feedback
 * references); never body text, span text, excerpts, response hashes, AI durations or history
 * hashes. Step 4.5 D20: the `dlp` engine entry carries its masked result (versions, verdict,
 * action, coverage detail, category aggregates, findings with masked samples, the policy match
 * with public ids, the evidence state) for callers holding `dlp:read`, else `dlp: null`; never
 * raw values, context text, offsets, dictionary terms, pattern text or durations. Step 4.6 X18:
 * each attachment's `sandbox` submission carries its outcome, and the asynchronous `sandbox`
 * engine entry lists its submissions with the bounded analysis report (findings, indicator host
 * names and IPs, process image basenames, dropped-file hashes, limits, artifact metadata) — never
 * sample or artifact content, file names, paths, URLs, analysis ids, analysis timings or whether
 * an earlier analysis was reused (cross-tenant signal, 4.2 A16). No artifact download. Step 5.1
 * R15: each round lists its stored risk scores (`message_risk_scores`, revision 0 = the round,
 * revision 1 = with the late sandbox result): score, level, verdict, recommended action, hard
 * blocks, contributions, groups, engine evidence, trust, explanation and every version, with
 * profile public ids only (never internal ids). A recommendation, not an enforced decision.
 */

/** Rounds per page (S16: at most 20). */
export const MAX_SCAN_PAGE_LIMIT = 20;
export const DEFAULT_SCAN_PAGE_LIMIT = 10;

export const MessageScansQuerySchema = z.strictObject({
  limit: z.coerce.number().int().min(1).max(MAX_SCAN_PAGE_LIMIT).default(DEFAULT_SCAN_PAGE_LIMIT),
  cursor: z.string().min(1).max(64).optional(),
});
export type MessageScansQuery = z.output<typeof MessageScansQuerySchema>;

const IsoDate = z.iso.datetime();

export const ScanVerdictSchema = z.enum(SCAN_VERDICTS);
/** `scan_engine_results.outcome`: the seven verdicts plus `skipped`. */
export const EngineOutcomeSchema = z.enum([...SCAN_VERDICTS, 'skipped']);
export const AuthOutcomeSchema = z.enum(AUTH_OUTCOMES);

export const ScanSymbolSchema = z.object({
  name: z.string(),
  score: z.number(),
  options: z
    .array(z.string())
    .describe(
      'At most 5 options of at most 200 characters (may contain URLs). Since step 7.2 the local ' +
        'part of every address inside an option is masked (`f***@example.com`) for every caller; ' +
        'never revealed',
    ),
});
export type ScanSymbol = z.output<typeof ScanSymbolSchema>;

export const ScanAttemptSchema = z.object({
  attempt: z.number().int().min(1),
  outcome: EngineOutcomeSchema,
  errorCode: z
    .string()
    .nullable()
    .describe('Failure code of a timeout/error attempt (e.g. eml_unavailable)'),
  durationMs: z
    .number()
    .int()
    .min(0)
    .nullable()
    .describe(
      'Attempt duration; null for the `attachment` and `url` engines (it would reveal cache hits)',
    ),
  at: IsoDate.describe(
    'When the attempt completed (whole seconds for the `attachment` and `url` engines)',
  ),
});
export type ScanAttempt = z.output<typeof ScanAttemptSchema>;

/** Status of a sandbox submission (step 4.2 A11; `skipped` since step 4.6 X13). */
export const SandboxSubmissionStatusSchema = z.enum([
  'pending',
  'submitted',
  'completed',
  'failed',
  'expired',
  'skipped',
]);

const SandboxVerdictSchema = z.enum(SANDBOX_VERDICTS);
const SandboxIsolationSchema = z
  .enum(SANDBOX_ISOLATION_CLASSES)
  .describe(
    'What isolated the sample: none (nothing ran), process (static analyzer child), container ' +
      '(hardened shared-kernel container — NOT a VM boundary; local/CI only), vm',
  );
const SandboxReasonCodes = z
  .array(z.string())
  .max(SANDBOX_MAX_REASON_CODES)
  .describe('`sandbox.*` reason codes of the submission (sandbox-map/1)');
const SecondDate = IsoDate.describe('Whole seconds');

/**
 * The outcome of one attachment's sandbox submission (step 4.6 X18). `executed` / `isolation`
 * come from the analysis that completed the submission and are null until then. No analysis id,
 * timing or reuse flag (cross-tenant signal).
 */
export const AttachmentSandboxViewSchema = z.object({
  submissionId: z.string().describe('sandbox_submissions id (decimal)'),
  status: SandboxSubmissionStatusSchema,
  skipReason: z
    .enum(SANDBOX_SKIP_REASONS)
    .nullable()
    .describe(
      'Why a `skipped` submission was not analysed (tenant not opted in, plan, type, size)',
    ),
  verdict: SandboxVerdictSchema.nullable().describe(
    'Sandbox verdict; never `clean` unless a VM-isolated run proved it (not possible in this ' +
      'release). Informational: it never changes the round verdict',
  ),
  reasonCodes: SandboxReasonCodes,
  executed: z.boolean().nullable().describe('Whether the sample was executed at all'),
  isolation: SandboxIsolationSchema.nullable(),
  completedAt: SecondDate.nullable().describe('When the submission reached its outcome'),
});
export type AttachmentSandboxView = z.output<typeof AttachmentSandboxViewSchema>;

const ReportView = sandboxReportViewSchema.shape;

/** Metadata of one sealed artifact (step 4.6 X12, X18). No download in this release. */
export const SandboxArtifactViewSchema = z.object({
  seq: z.number().int().min(0),
  kind: z.enum(ARTIFACT_KINDS),
  contentType: z.enum(ARTIFACT_CONTENT_TYPES),
  sizeBytes: z.number().int().min(0).describe('Plaintext size'),
  sha256: z.string().describe('SHA-256 of the plaintext artifact'),
  expiresAt: IsoDate.describe(
    'Retention end, rounded down to the day (the exact value would date the analysis)',
  ),
  purged: z.boolean().describe('Crypto-shredded (key destroyed) and deleted'),
});

/** One sandbox submission of a round with the report of the analysis that completed it (X18). */
export const SandboxSubmissionViewSchema = AttachmentSandboxViewSchema.extend({
  partIndex: z.number().int().min(0),
  sha256: z.string(),
  backend: z.enum(SANDBOX_BACKENDS).nullable(),
  versions: z
    .object({
      controller: z.string().nullable(),
      backend: z.string().nullable(),
      analyzer: z.string().nullable(),
      map: z.string().nullable(),
    })
    .describe('Versions of the controller, the backend, the static analyzer and sandbox-map'),
  findings: ReportView.findings.describe('Findings with their fixed severities, highest first'),
  indicators: ReportView.indicators.describe(
    'Network indicators: host names and canonical IPs only (never paths or URLs; ≤ 50 each)',
  ),
  processes: ReportView.processes.describe('Process count and image basenames (≤ 32)'),
  droppedFiles: ReportView.droppedFiles.describe('Files the sample wrote: hash, size, type hint'),
  limitsHit: ReportView.limitsHit,
  artifacts: z
    .array(SandboxArtifactViewSchema)
    .max(16)
    .describe('Sealed artifacts (metadata only; no download API in this release)'),
});
export type SandboxSubmissionView = z.output<typeof SandboxSubmissionViewSchema>;

/**
 * The per-attachment fields shown to a tenant: the normalized result without `cache` and
 * `durationMs`. The content cache is shared by every organization and keyed by the file hash
 * only (A10), so its hit/miss outcome, and the per-file timing that reveals it, would tell a
 * tenant whether some other organization received a byte-identical file within the cache TTL.
 * Both stay in `attachment_scan_results` and in the operator metrics.
 */
const {
  cache: _cacheResult,
  durationMs: _attachmentDuration,
  ...tenantAttachmentFields
} = attachmentResultSchema.shape;
/** Step 6.1: reused by `GET /messages/{messageId}/attachments` (never the cache outcome). */
export const tenantAttachmentShape = tenantAttachmentFields;

/**
 * One attachment's result in a round (step 4.2 A16): the normalized `attachmentResultSchema` of
 * `@email-gateway/security-contracts` (without the cross-tenant cache outcome and timing, see
 * above) plus the display metadata of the part and its sandbox submission. `filename` is the
 * sanitized display name of `email_attachments` (step 3.1 M9).
 */
export const AttachmentScanViewSchema = z.object({
  ...tenantAttachmentShape,
  filename: z
    .string()
    .nullable()
    .describe('Sanitized display filename of the part (attacker-controlled text, escaped)'),
  declaredContentType: z.string().nullable().describe('Content type the message declared'),
  sandbox: AttachmentSandboxViewSchema.nullable().describe(
    'Sandbox submission of a suspicious/unknown attachment (step 4.6 X18); null when not submitted',
  ),
});
export type AttachmentScanView = z.output<typeof AttachmentScanViewSchema>;

/**
 * The per-URL fields shown to a tenant (step 4.3 U16): the normalized `urlResultSchema` shape of
 * `@email-gateway/security-contracts`. The stored rows also hold the reputation cache outcome,
 * the fetch-cache outcome and per-URL durations; the reputation, chain and dynamic caches are
 * shared by every organization (U6), so these would tell a tenant whether another organization
 * received the same URL recently. They are never returned (operators keep them in the rows and
 * the metrics). Platform threat-feed hits are shown (platform facts, not another tenant's data).
 * `registrableDomain` is null also for a host that is itself a public suffix (WP3 deviation 12).
 */
const {
  reputation: _reputation,
  lookalike: _lookalike,
  fetch: _fetch,
  ...tenantUrlFields
} = urlResultSchema.shape;
/** Step 6.1: reused by `GET /messages/{messageId}/urls` (never cache outcomes). */
export const tenantUrlShape = tenantUrlFields;

export const UrlClickDecisionSchema = z.enum(CLICK_DECISIONS);

export const UrlScanViewSchema = z.object({
  ...tenantUrlShape,
  reputation: z
    .array(
      z.object({
        provider: z.string().describe('`local_feed` (platform feed), `dnsbl`, `rdap`, …'),
        kind: z.enum(['url', 'domain', 'ip']),
        status: z.enum(['listed', 'clear', 'error']),
        category: z.enum(['phishing', 'malware', 'spam', 'scam', 'c2', 'other']).nullable(),
      }),
    )
    .describe('Reputation answers (≤ 12; listed first); never the cache outcome'),
  lookalike: z
    .array(
      z.object({
        rule: z.enum(['L1', 'L2', 'L3', 'L4', 'L5', 'L6']),
        targetKind: z.enum(['brand', 'tenant', 'extra']).nullable(),
        targetDomain: z.string().nullable(),
        score: z.number(),
        brand: z
          .object({ source: z.enum(BEC_BRAND_SOURCES), id: z.string() })
          .nullable()
          .optional()
          .describe(
            'Step ATP-7 G1: the platform brand id or tenant brand public id of a brand target',
          ),
      }),
    )
    .describe('Lookalike findings (≤ 5); L4 mixed script and L6 IDN without a target'),
  fetch: z
    .object({
      status: z.enum(['completed', 'error', 'blocked']),
      error: z.string().nullable().describe('Fetch error code when status is error'),
      hops: z.number().int().min(0).describe('Redirects followed'),
      chain: z
        .array(
          z.object({
            host: z.string(),
            status: z.number().int().nullable(),
            kind: z.enum(['initial', 'http', 'meta']),
            blocked: z.string().nullable().describe('SSRF guard reason when the hop was refused'),
          }),
        )
        .describe('Hosts of the redirect chain only (≤ 10; no paths or queries)'),
      finalUrl: z.string().nullable(),
      finalStatus: z.number().int().nullable(),
    })
    .nullable()
    .describe('Scan-time fetch (redirect chain); null when the URL was not fetched'),
  clicks: z
    .object({
      total: z.number().int().min(0),
      lastDecision: UrlClickDecisionSchema.nullable(),
      lastAt: IsoDate.nullable().describe('Whole seconds'),
    })
    .describe('Clicks on the rewritten link (all rounds of the message: one token per URL)'),
});
export type UrlScanView = z.output<typeof UrlScanViewSchema>;

export const UrlRewriteViewSchema = z.object({
  status: z.enum(['rewritten', 'skipped']),
  skipReason: z
    .enum(REWRITE_SKIP_REASONS)
    .nullable()
    .describe('Why the round was not rewritten (e.g. signed_smime, no_urls)'),
  linksRewritten: z.number().int().min(0),
  partsRewritten: z.number().int().min(0),
  dkimSigned: z
    .boolean()
    .describe('The message carried a DKIM signature that no longer verifies downstream'),
  expiresAt: IsoDate.nullable().describe('When the click tokens expire (whole seconds)'),
});
export type UrlRewriteView = z.output<typeof UrlRewriteViewSchema>;

/** Most QR findings of one round in the view (step ATP-2 QR14). */
export const QR_MAX_VIEW_FINDINGS = 2_000;

const qrSummary = qrEvidenceSchema.shape;

/** One QR-code finding (`qr_code_findings`, step ATP-2 QR10/QR14): metadata only. */
export const QrFindingViewSchema = z.object({
  imageIndex: qrFindingViewSchema.shape.imageIndex.describe(
    'Deterministic image order of the round (inline images, attachments, then HTML data images)',
  ),
  symbolIndex: qrFindingViewSchema.shape.symbolIndex.describe(
    'Symbol order within the image; 0 for an image-level `limit` / `error` row',
  ),
  origin: qrFindingViewSchema.shape.origin.describe(
    '`inline_image` / `attachment_image` (MIME part `partIndex`) or `html_data_image` (a ' +
      '`data:` image embedded in the HTML body)',
  ),
  partIndex: qrFindingViewSchema.shape.partIndex.describe(
    'MIME part index of the image; null for `html_data_image`',
  ),
  imageType: qrFindingViewSchema.shape.imageType.describe('Image type from the header'),
  width: qrFindingViewSchema.shape.width.describe('Pixels; null when the header was not read'),
  height: qrFindingViewSchema.shape.height.describe('Pixels; null when the header was not read'),
  frames: qrFindingViewSchema.shape.frames.describe('Frame count (GIF); null when unknown'),
  status: qrFindingViewSchema.shape.status.describe(
    '`decoded` (one row per symbol), `limit` (a decode limit stopped the image) or `error` ' +
      '(the decoder failed)',
  ),
  limit: qrFindingViewSchema.shape.limit.describe('The limit hit when status is `limit`'),
  error: qrFindingViewSchema.shape.error.describe('The error code when status is `error`'),
  symbology: qrFindingViewSchema.shape.symbology.describe(
    '`qr`, `micro_qr` or `rmqr` (decoded rows)',
  ),
  payloadKind: qrFindingViewSchema.shape.payloadKind.describe(
    'Classification of the payload (`url`, `text`, `wifi`, `tel`, …); the payload text is never ' +
      'returned or stored (except URLs, as message URLs)',
  ),
  payloadLength: qrFindingViewSchema.shape.payloadLength.describe('Payload length in characters'),
  payloadTruncated: qrFindingViewSchema.shape.payloadTruncated.describe(
    'The payload exceeded the read limit (its URL is then not taken)',
  ),
  urlSeq: qrFindingViewSchema.shape.urlSeq.describe(
    "`urlSeq` of the message URL the payload's (first) URL became; null when none",
  ),
});
export type QrFindingView = z.output<typeof QrFindingViewSchema>;

/** The QR-code section of the `url` engine entry (step ATP-2 QR11/QR14). */
export const QrScanViewSchema = z.object({
  enabled: qrSummary.enabled.describe(
    'Whether QR decoding ran (false when the platform switched it off; all counts 0)',
  ),
  images: qrSummary.images.describe('Images found in the message (inline, attachment, HTML data)'),
  decoded: qrSummary.decoded.describe('Images with at least one decoded QR code'),
  noCode: qrSummary.noCode.describe('Images decoded without a QR code'),
  tooSmall: qrSummary.tooSmall.describe('Images skipped as too small to hold a QR code'),
  unsupported: qrSummary.unsupported.describe('Images of a type not decoded (WebP, TIFF, SVG, …)'),
  invalid: qrSummary.invalid.describe('Corrupt images the decoder rejected'),
  incomplete: qrSummary.incomplete.describe(
    'Images not fully decoded (a limit or a decoder error); > 0 makes the round incomplete',
  ),
  duplicates: qrSummary.duplicates.describe('Images identical to an earlier one (decoded once)'),
  skipped: qrSummary.skipped.describe('Images not read because of the per-message image limit'),
  symbols: qrSummary.symbols.describe('QR codes decoded'),
  limits: z
    .array(z.enum(QR_LIMIT_CODES))
    .max(QR_LIMIT_CODES.length)
    .describe('Limits hit in the round (`limit.pixels`, `limit.images`, …)'),
  findings: z
    .array(QrFindingViewSchema)
    .max(QR_MAX_VIEW_FINDINGS)
    .describe(
      'One entry per decoded QR code and per image stopped by a limit or an error, by image ' +
        'and symbol (≤ 2000); never image bytes, payload text or hashes',
    ),
});
export type QrScanView = z.output<typeof QrScanViewSchema>;

const BecScore = z.number().int().min(0).max(100);

/** One fired rule (B15) with its evidence entries (≤ 5; B6 allows several per rule). */
export const BecRuleViewSchema = z.object({
  id: becRuleEntrySchema.shape.id,
  code: becRuleEntrySchema.shape.code,
  category: becRuleEntrySchema.shape.category,
  severity: becRuleEntrySchema.shape.severity,
  weight: becRuleEntrySchema.shape.weight.describe('bec-map/1 weight (0 effect when suppressed)'),
  suppressed: becRuleEntrySchema.shape.suppressed.describe(
    '`trust` (authenticated trusted sender) or `feedback` (a suppression rule); null = counted',
  ),
  evidence: z
    .array(becRuleEvidenceSchema)
    .max(BEC_MAX_EVIDENCE_ITEMS)
    .describe(
      'Structured evidence: header, parsed address/display name/domain, profile (public id), ' +
        'lookalike, authentication, lexicon ids and span offsets (never text), URL seqs, ' +
        'history buckets, trusted sender / suppression ids',
    ),
});

/** Brands referenced by one round's BEC evidence (≤ 32). */
export const BEC_MAX_VIEW_BRANDS = 32;

export const BecBrandViewSchema = z.object({
  source: z.enum(BEC_BRAND_SOURCES),
  id: z.string().describe('Platform brand id or the tenant brand public id'),
  name: z.string().nullable().describe('Brand name (tenant) or label (platform); null if unknown'),
  policyKey: z.string().nullable().describe('The key of the brand in `brand.targets`'),
});
export type BecBrandView = z.output<typeof BecBrandViewSchema>;

/** The `bec` section of the `bec` engine entry (step 4.4 B15). */
export const BecScanViewSchema = z.object({
  rulesVersion: z.string(),
  engineVersion: z.string(),
  settingsVersion: z.string(),
  lexiconVersion: z.string(),
  verdict: becVerdictSchema.describe('Final verdict (after the AI layer)'),
  deterministicVerdict: becVerdictSchema.describe('Verdict of the deterministic rules'),
  score: BecScore,
  deterministicScore: BecScore,
  thresholds: z
    .object({ suspicious: BecScore.nullable(), malicious: BecScore.nullable() })
    .describe('The thresholds applied; null when the engine did not record them'),
  inputs: becInputsSchema.nullable().describe('auth, url, text and history input states'),
  rules: z.array(BecRuleViewSchema).max(BEC_MAX_RULES),
  ai: z
    .array(becAiAssessmentViewSchema)
    .max(BEC_MAX_AI_ASSESSMENTS)
    .describe('Applied assessments'),
  aiShadow: z
    .array(becAiShadowAssessmentViewSchema)
    .max(BEC_MAX_AI_SHADOW_ASSESSMENTS)
    .describe('Shadow assessments (never change the verdict)'),
  feedback: z.array(becFeedbackRefSchema).max(BEC_MAX_FEEDBACK_REFS).describe('Newest first'),
  brands: z
    .array(BecBrandViewSchema)
    .max(BEC_MAX_VIEW_BRANDS)
    .describe(
      'Step ATP-7 G1: the brands the rule evidence references (`evidence.brand`), with the ' +
        'organization’s brand name (tenant brands, resolved in the caller’s organization only) ' +
        'or the platform brand label; `name` is null for a brand deleted since the scan',
    ),
  accountRisk: becAccountRiskSchema
    .nullable()
    .describe(
      'Step ATP-7 G7: the ATO account-risk snapshot of the envelope sender (outbound/internal ' +
        'mail of organizations with ATO enabled); null otherwise',
    ),
});
export type BecScanView = z.output<typeof BecScanViewSchema>;

export const ScanEngineResultSchema = z.object({
  engine: z.string(),
  final: z
    .boolean()
    .describe('Whether the engine has its final result; false while attempts are retried'),
  engineVersion: z.string().nullable(),
  outcome: EngineOutcomeSchema.nullable().describe('Final outcome; null before the final result'),
  score: z.number().nullable(),
  requiredScore: z.number().nullable(),
  action: z.string().nullable().describe('Engine action (Rspamd: `no action`, `reject`, …)'),
  reasonCodes: z.array(z.string()),
  symbols: z.array(ScanSymbolSchema).describe('Rspamd symbols, by |score| descending'),
  attempts: z.array(ScanAttemptSchema).describe('Every attempt of the engine in the round'),
  attachments: z
    .array(AttachmentScanViewSchema)
    .optional()
    .describe(
      'Engine `attachment` only (step 4.2 A16): one result per scanned attachment of the ' +
        'round, by part index; empty before the final result and for `skipped`',
    ),
  urls: z
    .array(UrlScanViewSchema)
    .optional()
    .describe(
      'Engine `url` only (step 4.3 U16): one result per URL of the round (≤ 200, by urlSeq); ' +
        'empty before the final result and for `skipped`',
    ),
  rewrite: UrlRewriteViewSchema.nullable()
    .optional()
    .describe("Engine `url` only: the round's link rewriting; null before the final result"),
  qr: QrScanViewSchema.nullable()
    .optional()
    .describe(
      'Engine url only (step ATP-2): QR codes decoded from images; null for rounds without QR ' +
        'evidence',
    ),
  documents: urlDocumentsEvidenceSchema
    .nullable()
    .optional()
    .describe(
      'Engine url only (step ATP-3 SA6): URLs from PDF/Office attachments (attachments ' +
        'considered, extracted, incomplete, URLs taken, links read); null for rounds without it',
    ),
  downloads: urlDownloadsEvidenceSchema
    .nullable()
    .optional()
    .describe(
      'Engine url only (step ATP-3 SA10): downloads of fetched URLs that were hashed and ' +
        'scanned (counts); null for rounds without it',
    ),
  html: htmlStructureEvidenceSchema
    .nullable()
    .optional()
    .describe(
      'Engine url only (step ATP-3 SA9): HTML-body structure counts (forms, password inputs, ' +
        'external forms, hidden text, scripts, remote images, visible characters); null when the ' +
        'round has none',
    ),
  bec: BecScanViewSchema.nullable()
    .optional()
    .describe(
      'Engine `bec` only (step 4.4 B15): the explainable verdict; null before the final ' +
        'result and for failures',
    ),
  submissions: z
    .array(SandboxSubmissionViewSchema)
    .optional()
    .describe(
      'Engine `sandbox` only (step 4.6 X18, asynchronous: its final never changes the round ' +
        'verdict): the round’s sandbox submissions by part index with the bounded report of ' +
        'the analysis that completed each',
    ),
  dlp: dlpResultViewSchema
    .nullable()
    .optional()
    .describe(
      'Engine `dlp` only (step 4.5 D20): the masked DLP result; null before the final result, ' +
        'for failures, and for callers without `dlp:read`',
    ),
  durationMs: z
    .number()
    .int()
    .min(0)
    .nullable()
    .describe(
      'Engine duration of the final result; always null for the `attachment`, `url`, `bec`, ' +
        '`dlp` and `sandbox` engines (cross-tenant cache hits and analysis reuse; the AI ' +
        'layer’s and extraction timing)',
    ),
  settingsVersion: z.string().nullable(),
  completedAt: IsoDate.nullable().describe(
    'Final result time (whole seconds for the `attachment`, `url`, `bec`, `dlp` and `sandbox` ' +
      'engines)',
  ),
});
export type ScanEngineResultView = z.output<typeof ScanEngineResultSchema>;

export const DkimSignatureSchema = z.object({
  domain: z.string(),
  result: AuthOutcomeSchema,
  selector: z.string().nullable(),
});

export const ScanAuthSchema = z.object({
  spf: AuthOutcomeSchema.nullable(),
  spfDomain: z.string().nullable(),
  dkim: AuthOutcomeSchema.nullable(),
  dkimSignatures: z.array(DkimSignatureSchema),
  dmarc: AuthOutcomeSchema.nullable(),
  dmarcPolicy: z.enum(DMARC_POLICIES).nullable(),
  dmarcDomain: z.string().nullable(),
  arc: AuthOutcomeSchema.nullable(),
});
export type ScanAuthView = z.output<typeof ScanAuthSchema>;

export const ScanRoundSchema = z.object({
  scanId: z
    .string()
    .describe('Decimal id of the round (`{scanId}` of the BEC feedback route, step 4.4)'),
  round: z.number().int().min(0).describe('Lifecycle round the scan belongs to (0 = initial)'),
  scanKind: z.enum(['initial', 'rescan', 'release_revalidation', 'retro']),
  status: z.enum(['pending', 'running', 'completed', 'failed', 'timed_out']),
  verdict: ScanVerdictSchema.nullable().describe('Aggregate verdict; null while running'),
  reasonCodes: z.array(z.string()),
  requiredEngines: z.array(z.string()),
  startedAt: IsoDate.nullable(),
  completedAt: IsoDate.nullable(),
  deadlineAt: IsoDate.nullable(),
  auth: ScanAuthSchema.nullable().describe('SPF/DKIM/DMARC/ARC; null before the engine reported'),
  engines: z.array(ScanEngineResultSchema),
  risk: z
    .array(riskScoreViewSchema)
    .describe(
      'Stored risk scores of the round (step 5.1), revisions ascending (0 = the round, 1 = with ' +
        'the late sandbox result); [] while running or for rounds scored before 5.1. A ' +
        'recommendation: 5.1 does not enforce it (policy, step 5.2, decides). The default ' +
        'weights and thresholds are not validated detection accuracy. Step ATP-4: each view ' +
        'carries the derived `atp { score 0-100, severity, confidence }` (ADR-0115); rows of ' +
        '`risk-signals/2` give each contribution a `confidence` (`high`, `medium`, `low`), ' +
        '`risk-signals/1` rows have none and `atp.confidence` null.',
    ),
  policy: policyEvaluationViewSchema
    .nullable()
    .describe(
      'The stored policy evaluation of the round (step 5.2): disposition, decisive rule, ' +
        'actions with the status the policy-engine achieved, floor, recommendation, ' +
        'explanation and hashes; from step 5.3 also `recipientSplit` and the per-recipient ' +
        '`recipientDecisions` (rcptSeq, disposition, source, decisive rule, reason codes) and, in ' +
        '`delivery`, the WARN body banner outcome (`bodyBanner`: applied or skipped_*) and the ' +
        'URL rewrite after the scan (`urlRewrite.policyAttempt`); null while not evaluated (or ' +
        'for rounds before 5.2). Ids, codes and hashes only.',
    ),
});
export type ScanRoundView = z.output<typeof ScanRoundSchema>;

export const MessageScansPageSchema = z.object({
  messageId: z.uuid(),
  data: z.array(ScanRoundSchema).describe('Newest round first'),
  nextCursor: z.string().nullable(),
});
export type MessageScansPage = z.output<typeof MessageScansPageSchema>;
