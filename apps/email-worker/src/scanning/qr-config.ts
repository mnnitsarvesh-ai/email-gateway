import { z } from 'zod';

/**
 * The QR-code decoding keys of the url engine (step ATP-2 §3.4, QR4, QR13; `.env.example`
 * section "QR-code phishing protection (step ATP-2)"), as the email-worker uses them. Every key
 * has the design default and an explicit bound; the cross-field rules are in `validateQrConfig`
 * (checked where the url engine is enabled). No secret.
 */

const int = z.coerce.number().int();
const positiveInt = int.min(1);
const flag = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');

export function qrConfigShape() {
  return {
    /** Platform switch (QR13): `false` = no decoder pool, no decoding, evidence `enabled: false`. */
    QR_DECODE_ENABLED: flag.default(true),
    // Decoder pool (QR3): the generalized child pool, third instance.
    QR_DECODER_POOL_SIZE: positiveInt.max(16).default(2),
    QR_DECODER_MAX_JOBS: positiveInt.max(100_000).default(500),
    QR_DECODER_HEAP_MB: int.min(64).max(4_096).default(128),
    /** `required` (production, containers) refuses to start without prlimit on Linux. */
    QR_DECODER_RLIMITS: z.enum(['required', 'best_effort']).default('required'),
    // Per-image pool limits (QR4): wall clock (`limit.time`), CPU, RSS.
    QR_DECODE_TIMEOUT_MS: int.min(100).max(600_000).default(5_000),
    QR_DECODE_CPU_SECONDS: positiveInt.max(600).default(3),
    QR_DECODE_MAX_RSS_MB: int.min(64).max(16_384).default(512),
    // Image limits (QR4).
    QR_MAX_IMAGE_BYTES: positiveInt.max(1_073_741_824).default(8_388_608),
    QR_MAX_IMAGE_PIXELS: positiveInt.max(1_000_000_000).default(36_000_000),
    QR_MIN_IMAGE_DIMENSION: int.min(0).max(65_535).default(21),
    QR_MAX_FRAMES: positiveInt.max(65_534).default(100),
    // Message limits (QR4).
    QR_MAX_IMAGES_PER_MESSAGE: positiveInt.max(1_000).default(20),
    QR_MAX_TOTAL_BYTES: positiveInt.max(4_294_967_295).default(33_554_432),
    QR_MESSAGE_BUDGET_MS: int.min(100).max(600_000).default(15_000),
    // Symbol limits (QR4).
    QR_MAX_SYMBOLS_PER_IMAGE: positiveInt.max(255).default(8),
    QR_MAX_PAYLOAD_CHARS: positiveInt.max(65_535).default(4_096),
  };
}

// eslint-disable-next-line @typescript-eslint/no-unused-vars -- only its type is used
const qrObject = z.object(qrConfigShape());
export type QrShapeConfig = z.infer<typeof qrObject>;

type QrValidationConfig = QrShapeConfig & { NODE_ENV: string; SCAN_URL_TIMEOUT_MS: number };

/**
 * The cross-field refusals of QR decoding (§3.4; startup fails with every violated rule listed).
 * Checked when the url engine is enabled and QR decoding is switched on.
 */
export function validateQrConfig(
  cfg: QrValidationConfig,
  refuse: (path: string, message: string) => void,
): void {
  if (!cfg.QR_DECODE_ENABLED) return;
  if (cfg.QR_DECODE_TIMEOUT_MS >= cfg.QR_MESSAGE_BUDGET_MS) {
    refuse('QR_DECODE_TIMEOUT_MS', 'must be below QR_MESSAGE_BUDGET_MS');
  }
  if (cfg.QR_MESSAGE_BUDGET_MS >= cfg.SCAN_URL_TIMEOUT_MS) {
    refuse('QR_MESSAGE_BUDGET_MS', 'must be below SCAN_URL_TIMEOUT_MS');
  }
  if (cfg.QR_DECODE_CPU_SECONDS * 1000 > cfg.QR_DECODE_TIMEOUT_MS) {
    refuse(
      'QR_DECODE_CPU_SECONDS',
      'must not exceed QR_DECODE_TIMEOUT_MS (the CPU limit could never fire)',
    );
  }
  if (cfg.QR_DECODE_MAX_RSS_MB <= cfg.QR_DECODER_HEAP_MB) {
    refuse(
      'QR_DECODE_MAX_RSS_MB',
      'must be above QR_DECODER_HEAP_MB (the V8 heap cap must hit first)',
    );
  }
  if (cfg.QR_MAX_IMAGE_BYTES > cfg.QR_MAX_TOTAL_BYTES) {
    refuse('QR_MAX_IMAGE_BYTES', 'must not exceed QR_MAX_TOTAL_BYTES');
  }
  if (cfg.NODE_ENV === 'production' && cfg.QR_DECODER_RLIMITS === 'best_effort') {
    refuse(
      'QR_DECODER_RLIMITS',
      'best_effort is refused when NODE_ENV=production (the decoder needs prlimit)',
    );
  }
}
