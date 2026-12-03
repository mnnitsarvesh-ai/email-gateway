import { z } from 'zod';

/**
 * The URL depth keys of the url engine (step ATP-3 §3.4, SA6–SA10; `.env.example` section "URL
 * and attachment depth (step ATP-3)"), as the email-worker uses them: the TLD/path/query heuristic
 * switch, URLs from PDF/Office attachments (a url-owned DLP extractor pool) and the download
 * scanning of fetched non-HTML responses (a url-owned inspector pool). The two pools reuse the DLP
 * extractor / attachment inspector CPU, RSS, heap and timeout keys. Every key has the design
 * default and an explicit bound; the cross-field rules are in `validateUrlDepthConfig` (checked
 * where the url engine is enabled). No secret.
 */

const int = z.coerce.number().int();
const positiveInt = int.min(1);
const flag = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');

export function urlDepthConfigShape() {
  return {
    /** Platform kill switch of the SA7/SA8 heuristics (`false` = no TLD/path/query flags). */
    URL_HEURISTICS_ENABLED: flag.default(true),
    // SA6: URLs from PDF and Office attachments.
    URL_DOCUMENT_URLS_ENABLED: flag.default(true),
    URL_DOCUMENT_MAX_ATTACHMENTS: positiveInt.max(50).default(5),
    URL_DOCUMENT_MAX_BYTES: positiveInt.max(1_073_741_824).default(16_777_216),
    URL_DOCUMENT_EXTRACTOR_POOL_SIZE: positiveInt.max(16).default(1),
    /** `required` (production, containers) refuses to start without prlimit on Linux. */
    URL_DOCUMENT_EXTRACTOR_RLIMITS: z.enum(['required', 'best_effort']).default('required'),
    /**
     * Wall budget of the document stage of one message (all its extractions, pool queue time
     * included); documents not extracted within it are `url.document_incomplete`.
     */
    URL_DOCUMENT_MESSAGE_BUDGET_MS: int.min(100).max(600_000).default(30_000),
    // SA10: hashing and scanning of fetched non-HTML final responses.
    URL_DOWNLOAD_SCAN_ENABLED: flag.default(true),
    URL_DOWNLOAD_MAX_PER_MESSAGE: positiveInt.max(50).default(3),
    URL_DOWNLOAD_MAX_BYTES: positiveInt.max(1_073_741_824).default(8_388_608),
    URL_DOWNLOAD_INSPECTOR_POOL_SIZE: positiveInt.max(16).default(1),
    URL_DOWNLOAD_INSPECTOR_RLIMITS: z.enum(['required', 'best_effort']).default('required'),
    /**
     * Wall budget of the download stage of one message (ClamAV + inspections, pool queue time
     * included); downloads not scanned within it are `url.download_not_scanned` (unknown).
     */
    URL_DOWNLOAD_MESSAGE_BUDGET_MS: int.min(100).max(600_000).default(40_000),
  };
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars -- only its type is used
const urlDepthObject = z.object(urlDepthConfigShape());
export type UrlDepthShapeConfig = z.infer<typeof urlDepthObject>;

type UrlDepthValidationConfig = UrlDepthShapeConfig & {
  NODE_ENV: string;
  SCAN_URL_TIMEOUT_MS: number;
  URL_FETCH_TOTAL_TIMEOUT_MS: number;
  ATTACHMENT_MAX_ENTRY_BYTES: number;
  QR_DECODE_ENABLED: boolean;
  QR_MESSAGE_BUDGET_MS: number;
};

/** The cross-field refusals of §3.4 (startup fails with every violated rule listed). */
export function validateUrlDepthConfig(
  cfg: UrlDepthValidationConfig,
  refuse: (path: string, message: string) => void,
): void {
  const production = cfg.NODE_ENV === 'production';
  if (cfg.URL_DOCUMENT_URLS_ENABLED) {
    if (production && cfg.URL_DOCUMENT_EXTRACTOR_RLIMITS === 'best_effort') {
      refuse(
        'URL_DOCUMENT_EXTRACTOR_RLIMITS',
        'best_effort is refused when NODE_ENV=production (the extractor needs prlimit)',
      );
    }
  }
  if (cfg.URL_DOWNLOAD_SCAN_ENABLED) {
    if (production && cfg.URL_DOWNLOAD_INSPECTOR_RLIMITS === 'best_effort') {
      refuse(
        'URL_DOWNLOAD_INSPECTOR_RLIMITS',
        'best_effort is refused when NODE_ENV=production (the inspector needs prlimit)',
      );
    }
    if (cfg.URL_DOWNLOAD_MAX_BYTES > cfg.ATTACHMENT_MAX_ENTRY_BYTES) {
      refuse('URL_DOWNLOAD_MAX_BYTES', 'must not exceed ATTACHMENT_MAX_ENTRY_BYTES');
    }
  }
  // The sequential stages of one url engine call must fit its timeout with room for the rest
  // (reputation, rewrite, results): QR decoding, documents, the fetches and the downloads. A
  // stage that runs out of its own budget degrades to coverage codes, never to an engine timeout.
  // The per-job limits (DLP_EXTRACT_TIMEOUT_MS, ATTACHMENT_INSPECT_TIMEOUT_MS, CLAMAV_TIMEOUT_MS)
  // are the DLP and attachment engines' own and are not refused here: a job longer than its
  // stage budget is aborted by the budget (`incomplete` / `not_scanned`).
  const stages =
    (cfg.QR_DECODE_ENABLED ? cfg.QR_MESSAGE_BUDGET_MS : 0) +
    (cfg.URL_DOCUMENT_URLS_ENABLED ? cfg.URL_DOCUMENT_MESSAGE_BUDGET_MS : 0) +
    cfg.URL_FETCH_TOTAL_TIMEOUT_MS +
    (cfg.URL_DOWNLOAD_SCAN_ENABLED ? cfg.URL_DOWNLOAD_MESSAGE_BUDGET_MS : 0);
  if (
    (cfg.URL_DOCUMENT_URLS_ENABLED || cfg.URL_DOWNLOAD_SCAN_ENABLED) &&
    stages >= cfg.SCAN_URL_TIMEOUT_MS
  ) {
    refuse(
      'SCAN_URL_TIMEOUT_MS',
      'must be above QR_MESSAGE_BUDGET_MS + URL_DOCUMENT_MESSAGE_BUDGET_MS + URL_FETCH_TOTAL_TIMEOUT_MS + URL_DOWNLOAD_MESSAGE_BUDGET_MS (each counted when its stage is enabled)',
    );
  }
}
