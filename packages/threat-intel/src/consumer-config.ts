import {
  TI_DEFAULT_MALICIOUS_MIN_CONFIDENCE,
  TI_DEFAULT_SUSPICIOUS_MIN_CONFIDENCE,
  type IntelThresholds,
} from '@email-gateway/security-contracts';
import { z } from 'zod';

/**
 * The shared `TI_*` consumer keys (docs/plan/steps/39-atp-threat-intelligence.md TI18) as zod
 * fragments that services spread into their own `config.ts` schemas:
 *
 * - `TI_GATE_CONFIG_FIELDS`: the gate thresholds (email-worker, click-service, ato-worker,
 *   mailbox-worker, api, intel-worker);
 * - `TI_CACHE_CONFIG_FIELDS`: the lookup cache, generation memo and sightings (the cached
 *   consumers: email-worker, click-service, ato-worker).
 *
 * Call `validateThreatIntelGateConfig` from the service's `superRefine` (suspicious ≤ malicious).
 * Secrets (`TI_CACHE_HMAC_KEY`) are never echoed in errors.
 */

const flag = z.enum(['true', 'false', '1', '0']).transform((v) => v === 'true' || v === '1');
const int = (min: number, max: number) => z.coerce.number().int().min(min).max(max);

export const TI_GATE_CONFIG_FIELDS = {
  TI_MALICIOUS_MIN_CONFIDENCE: int(50, 100).default(TI_DEFAULT_MALICIOUS_MIN_CONFIDENCE),
  TI_SUSPICIOUS_MIN_CONFIDENCE: int(0, 100).default(TI_DEFAULT_SUSPICIOUS_MIN_CONFIDENCE),
};

export const TI_CACHE_CONFIG_FIELDS = {
  TI_CACHE_ENABLED: flag.default(true),
  TI_CACHE_HMAC_KEY: z.string().min(32, 'TI_CACHE_HMAC_KEY must be at least 32 characters'),
  TI_CACHE_POSITIVE_TTL_SECONDS: int(1, 3600).default(300),
  TI_CACHE_NEGATIVE_TTL_SECONDS: int(1, 600).default(60),
  TI_GENERATION_MEMO_MS: int(0, 60_000).default(1000),
  TI_SIGHTINGS_ENABLED: flag.default(true),
};

export const threatIntelGateConfigSchema = z.object(TI_GATE_CONFIG_FIELDS);
export const threatIntelCacheConfigSchema = z.object(TI_CACHE_CONFIG_FIELDS);
export type ThreatIntelGateConfig = z.infer<typeof threatIntelGateConfigSchema>;
export type ThreatIntelCacheConfig = z.infer<typeof threatIntelCacheConfigSchema>;

/** `superRefine` helper: the suspicious threshold must not exceed the malicious one. */
export function validateThreatIntelGateConfig(
  cfg: ThreatIntelGateConfig,
  ctx: z.RefinementCtx,
): void {
  if (cfg.TI_SUSPICIOUS_MIN_CONFIDENCE > cfg.TI_MALICIOUS_MIN_CONFIDENCE) {
    ctx.addIssue({
      code: 'custom',
      path: ['TI_SUSPICIOUS_MIN_CONFIDENCE'],
      message: 'TI_SUSPICIOUS_MIN_CONFIDENCE must not exceed TI_MALICIOUS_MIN_CONFIDENCE',
    });
  }
}

/** The gate thresholds of a parsed config. */
export function intelThresholdsFromConfig(cfg: ThreatIntelGateConfig): IntelThresholds {
  return {
    maliciousMin: cfg.TI_MALICIOUS_MIN_CONFIDENCE,
    suspiciousMin: cfg.TI_SUSPICIOUS_MIN_CONFIDENCE,
  };
}
