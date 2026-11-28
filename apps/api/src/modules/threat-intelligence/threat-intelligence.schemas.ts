import {
  TI_GATES,
  TI_SCOPES,
  TI_SOURCE_KINDS,
  TI_TRUST_TIERS,
} from '@email-gateway/security-contracts';
import { z } from 'zod';
import { LOOKUP_TYPES } from './domain/lookup-value';

/** `GET /threat-intelligence/lookup` (step 6.1 §3.3). */
export const ThreatLookupQuerySchema = z.strictObject({
  type: z.enum(LOOKUP_TYPES).describe('What `value` is'),
  value: z
    .string()
    .min(1)
    .max(2048)
    .describe(
      'sha256: 64 hex characters; url: absolute http(s) URL (≤ 2048); domain: DNS name ' +
        '(≤ 253, not a public suffix); ip: IPv4 or IPv6 literal',
    ),
});
export type ThreatLookupQuery = z.output<typeof ThreatLookupQuerySchema>;

/** Step ATP-1 adds `tenant_indicator` (the caller's own organization's indicators only). */
export const MATCH_SOURCES = ['platform_indicator', 'hash_catalog', 'tenant_indicator'] as const;

/**
 * Step ATP-1 (§6.2, additive): `gate`, `sources`, `reputationScore` and the per-match `scope`,
 * `sourceKind`, `trust`, `effectiveConfidence` and `gate` are always present; the schema marks
 * them optional so clients generated before ATP-1 keep compiling.
 */
export const ThreatLookupResponseSchema = z.object({
  type: z.enum(LOOKUP_TYPES),
  valueSha256: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .describe('SHA-256 of the normalized value (the indicator key; never the value itself)'),
  known: z
    .boolean()
    .describe('True when at least one platform source or one of your own indicators lists it'),
  gate: z
    .enum(TI_GATES)
    .nullable()
    .describe(
      'Step ATP-1: the strongest gate over every match (what the engines would make of it; ' +
        'null when unknown)',
    )
    .optional(),
  sources: z
    .number()
    .int()
    .describe('Distinct platform sources listing the value (never their names)')
    .optional(),
  reputationScore: z
    .number()
    .int()
    .min(0)
    .max(100)
    .describe('Display-only platform reputation (best effective confidence + 5 per extra source)')
    .optional(),
  matches: z.array(
    z.object({
      source: z.enum(MATCH_SOURCES),
      scope: z
        .enum(TI_SCOPES)
        .describe('`platform` or `tenant` (your organization only)')
        .optional(),
      sourceKind: z
        .enum(TI_SOURCE_KINDS)
        .describe('`analyst`, `sandbox`, `feed` (platform) or `tenant`; never a source name')
        .optional(),
      trust: z.enum(TI_TRUST_TIERS).nullable().describe('Platform rows only').optional(),
      effectiveConfidence: z
        .number()
        .int()
        .min(0)
        .max(100)
        .describe('min(confidence, trust ceiling) for platform rows; your confidence otherwise')
        .optional(),
      gate: z
        .enum(TI_GATES)
        .describe(
          'Platform: `malicious` only for high/critical rows of authoritative or high trust at ' +
            'or above the malicious threshold; tenant rows are not gated (high/critical → ' +
            '`malicious`, else `suspicious`)',
        )
        .optional(),
      severity: z.enum(['low', 'medium', 'high', 'critical']),
      category: z.enum(['phishing', 'malware', 'spam', 'scam', 'c2', 'other']).nullable(),
      firstSeenAt: z.iso.datetime(),
      lastSeenAt: z.iso.datetime(),
      expiresAt: z.iso.datetime().nullable(),
    }),
  ),
});
export type ThreatLookupResponse = z.output<typeof ThreatLookupResponseSchema>;

export const THREAT_LOOKUP_EXAMPLE: ThreatLookupResponse = {
  type: 'domain',
  valueSha256: 'a3c9d0f1e2b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
  known: true,
  gate: 'malicious',
  sources: 2,
  reputationScore: 75,
  matches: [
    {
      source: 'tenant_indicator',
      scope: 'tenant',
      sourceKind: 'tenant',
      trust: null,
      effectiveConfidence: 100,
      gate: 'malicious',
      severity: 'high',
      category: 'phishing',
      firstSeenAt: '2026-11-20T10:00:00.000Z',
      lastSeenAt: '2026-11-20T10:00:00.000Z',
      expiresAt: null,
    },
    {
      source: 'platform_indicator',
      scope: 'platform',
      sourceKind: 'feed',
      trust: 'medium',
      effectiveConfidence: 70,
      gate: 'suspicious',
      severity: 'high',
      category: 'phishing',
      firstSeenAt: '2026-11-02T08:15:00.000Z',
      lastSeenAt: '2026-11-11T17:40:00.000Z',
      expiresAt: '2026-12-02T08:15:00.000Z',
    },
  ],
};
