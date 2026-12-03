import { describe, expect, it } from 'vitest';
import { ATTACHMENT_REASON_CODES } from './attachment';
import {
  aggregateIntelRows,
  compareEvaluatedIntelRows,
  DEFAULT_INTEL_THRESHOLDS,
  evaluateIntelGate,
  feedSourceName,
  intelGateRank,
  intelSeverityRank,
  intelThresholdsSchema,
  reputationScore,
  strongerGate,
  TI_AUTH_KINDS,
  TI_CIDR_IPV4_PREFIXES,
  TI_CIDR_IPV6_PREFIXES,
  TI_FEED_TRUST_TIERS,
  TI_GATES,
  TI_INDICATOR_STATUSES,
  TI_INDICATOR_TYPES,
  TI_LOOKUP_KINDS,
  TI_REJECT_REASONS,
  TI_REMOVAL_MODES,
  TI_SCOPES,
  TI_SEVERITIES,
  TI_SOURCE_FORMATS,
  TI_SOURCE_KEY_PATTERN,
  TI_SOURCE_KINDS,
  TI_SYNC_ERROR_CODES,
  TI_SYNC_STATUSES,
  TI_SYNC_TRIGGERS,
  TI_SYNC_WARNING_CODES,
  TI_TAG_PATTERN,
  TI_TENANT_INDICATOR_TYPES,
  TI_TRUST_TIERS,
  tiTagsSchema,
  TRUST_CEILING,
  trustOfSourceKind,
  validateIntelThresholds,
  type EvaluatedIntelRow,
  type IntelAggregateRow,
  type TiSeverity,
  type TiTrustTier,
} from './threat-intel';
import {
  URL_INFORMATIONAL_CODES,
  URL_MAPPING_VERSION,
  URL_REASON_CODES,
  urlReputationAnswerSchema,
} from './url';
import { ATTACHMENT_MAPPING_VERSION } from './attachment';

describe('threat-intelligence vocabularies (§6.1)', () => {
  it('lists the vocabularies of the design exactly', () => {
    expect([...TI_SOURCE_FORMATS]).toEqual([
      'plain_list',
      'csv',
      'json',
      'stix_taxii',
      'misp_feed',
    ]);
    expect([...TI_TRUST_TIERS]).toEqual(['authoritative', 'high', 'medium', 'low']);
    expect([...TI_FEED_TRUST_TIERS]).toEqual(['high', 'medium', 'low']);
    expect(TRUST_CEILING).toEqual({ authoritative: 100, high: 90, medium: 70, low: 50 });
    expect(Object.isFrozen(TRUST_CEILING)).toBe(true);
    expect([...TI_GATES]).toEqual(['malicious', 'suspicious', 'informational']);
    expect([...TI_SCOPES]).toEqual(['platform', 'tenant']);
    expect([...TI_SOURCE_KINDS]).toEqual(['analyst', 'sandbox', 'feed', 'tenant']);
    expect([...TI_REMOVAL_MODES]).toEqual(['expire_missing', 'keep_until_expiry']);
    expect([...TI_AUTH_KINDS]).toEqual(['none', 'header', 'basic', 'bearer']);
    expect([...TI_SYNC_STATUSES]).toEqual([
      'running',
      'succeeded',
      'partial',
      'failed',
      'cancelled',
    ]);
    expect([...TI_SYNC_TRIGGERS]).toEqual(['schedule', 'manual', 'retry']);
    expect([...TI_SYNC_ERROR_CODES]).toEqual([
      'http_status',
      'timeout',
      'dns_error',
      'connection_error',
      'tls_error',
      'blocked',
      'too_large',
      'parse_error',
      'auth_error',
      'credential_unavailable',
      'config_invalid',
      'worker_lost',
      'internal',
    ]);
    expect([...TI_SYNC_WARNING_CODES]).toEqual([
      'removal_guard',
      'entry_limit',
      'page_limit',
      'byte_limit',
      'cursor_reset',
      'rejected_ratio_high',
    ]);
    expect([...TI_REJECT_REASONS]).toEqual([
      'invalid_value',
      'unsupported_type',
      'unsupported_hash',
      'public_suffix',
      'protected_value',
      'too_long',
      'unsupported_pattern',
      'not_ids',
      'duplicate',
      'expired',
      'limit_reached',
    ]);
    expect([...TI_INDICATOR_STATUSES]).toEqual(['active', 'suppressed']);
    expect([...TI_INDICATOR_TYPES]).toEqual([
      'ip',
      'domain',
      'url',
      'email',
      'file_sha256',
      'cidr',
    ]);
    expect([...TI_TENANT_INDICATOR_TYPES]).toEqual(['url', 'domain', 'ip', 'cidr']);
    expect([...TI_LOOKUP_KINDS]).toEqual(['url', 'domain', 'ip', 'cidr', 'email']);
    expect([...TI_SEVERITIES]).toEqual(['low', 'medium', 'high', 'critical']);
  });

  it('bounds CIDR prefixes (TI2): IPv4 /16–/31 (16 values), IPv6 /32–/120 step 8 (12 values)', () => {
    expect(TI_CIDR_IPV4_PREFIXES).toHaveLength(16);
    expect(TI_CIDR_IPV4_PREFIXES[0]).toBe(16);
    expect(TI_CIDR_IPV4_PREFIXES.at(-1)).toBe(31);
    expect([...TI_CIDR_IPV6_PREFIXES]).toEqual([32, 40, 48, 56, 64, 72, 80, 88, 96, 104, 112, 120]);
  });

  it('validates tags and source keys', () => {
    for (const ok of ['tlp:green', 'family:emotet-like', 'a', 'x.y_z-1']) {
      expect(TI_TAG_PATTERN.test(ok), ok).toBe(true);
    }
    for (const bad of ['', 'TLP:green', '-x', 'a b', 'x'.repeat(65), 'é']) {
      expect(TI_TAG_PATTERN.test(bad), bad).toBe(false);
    }
    expect(tiTagsSchema.safeParse(['a', 'b']).success).toBe(true);
    expect(tiTagsSchema.safeParse(['a', 'a']).success).toBe(false);
    expect(tiTagsSchema.safeParse(Array.from({ length: 21 }, (_, i) => `t${i}`)).success).toBe(
      false,
    );
    expect(TI_SOURCE_KEY_PATTERN.test('abuse-list-1')).toBe(true);
    expect(TI_SOURCE_KEY_PATTERN.test('a')).toBe(false);
    expect(TI_SOURCE_KEY_PATTERN.test('-ab')).toBe(false);
    expect(TI_SOURCE_KEY_PATTERN.test('a'.repeat(41))).toBe(false);
    expect(feedSourceName('abc')).toBe('feed:abc');
    expect(feedSourceName('a'.repeat(40)).length).toBeLessThanOrEqual(64);
  });
});

describe('mapping versions and reason codes (TI6, TI7)', () => {
  it('uses url-map/3 (ATP-3) and attachment-map/2', () => {
    expect(URL_MAPPING_VERSION).toBe('url-map/3');
    expect(ATTACHMENT_MAPPING_VERSION).toBe('attachment-map/2');
  });

  it('places the new URL codes in the rule order (M6 after M5, S10 after S9, R-TI in R)', () => {
    const codes = [...URL_REASON_CODES];
    expect(codes.indexOf('url.tenant_indicator_malicious')).toBe(
      codes.indexOf('url.dynamic_phishing') + 1,
    );
    expect(codes.indexOf('url.tenant_indicator_suspicious')).toBe(
      codes.indexOf('url.dynamic_cross_origin_form') + 1,
    );
    expect(codes.indexOf('url.intel_low_confidence')).toBe(
      codes.indexOf('url.fetch_skipped_limit') + 1,
    );
    expect(URL_INFORMATIONAL_CODES).toContain('url.intel_low_confidence');
    expect(URL_INFORMATIONAL_CODES).not.toContain('url.tenant_indicator_suspicious');
  });

  it('adds hash.intel_low_confidence to the attachment codes (R group)', () => {
    const codes = [...ATTACHMENT_REASON_CODES];
    expect(codes.indexOf('hash.intel_low_confidence')).toBe(
      codes.indexOf('filename.bidi_control') + 1,
    );
  });

  it('accepts stored answers with and without the ATP-1 fields (strict)', () => {
    const legacy = { provider: 'local_feed', kind: 'url', status: 'listed', category: 'phishing' };
    expect(urlReputationAnswerSchema.safeParse(legacy).success).toBe(true);
    const gated = {
      ...legacy,
      scope: 'platform',
      gate: 'suspicious',
      confidence: 70,
      trust: 'medium',
    };
    expect(urlReputationAnswerSchema.safeParse(gated).success).toBe(true);
    expect(
      urlReputationAnswerSchema.safeParse({ ...legacy, scope: 'tenant', gate: 'malicious' })
        .success,
    ).toBe(true);
    for (const bad of [
      { ...legacy, scope: 'global' },
      { ...legacy, gate: 'blocked' },
      { ...legacy, confidence: 101 },
      { ...legacy, confidence: 50.5 },
      { ...legacy, trust: 'total' },
      { ...legacy, sources: 2 },
    ]) {
      expect(urlReputationAnswerSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
  });
});

describe('evaluateIntelGate (TI5)', () => {
  const severities: TiSeverity[] = ['low', 'medium', 'high', 'critical'];
  const trusts: TiTrustTier[] = ['authoritative', 'high', 'medium', 'low'];
  const confidences = [0, 39, 40, 49, 50, 69, 70, 79, 80, 89, 90, 99, 100];

  /** Independent restatement of the rule, used to check every combination. */
  const expected = (
    severity: TiSeverity,
    trust: TiTrustTier,
    confidence: number,
    malMin: number,
    susMin: number,
  ): { gate: string; effectiveConfidence: number } => {
    const effective = Math.min(confidence, TRUST_CEILING[trust]);
    const high = severity === 'high' || severity === 'critical';
    const trusted = trust === 'authoritative' || trust === 'high';
    if (high && trusted && effective >= malMin)
      return { gate: 'malicious', effectiveConfidence: effective };
    if (effective >= susMin) return { gate: 'suspicious', effectiveConfidence: effective };
    return { gate: 'informational', effectiveConfidence: effective };
  };

  it.each([
    [80, 40],
    [50, 0],
    [100, 100],
    [90, 70],
    [60, 60],
  ])('every trust × severity × confidence boundary (thresholds %i/%i)', (malMin, susMin) => {
    for (const severity of severities) {
      for (const trust of trusts) {
        for (const confidence of confidences) {
          expect(
            evaluateIntelGate(
              { scope: 'platform', severity, confidence, trust },
              { maliciousMin: malMin, suspiciousMin: susMin },
            ),
            `${severity} ${trust} ${confidence}`,
          ).toEqual(expected(severity, trust, confidence, malMin, susMin));
        }
      }
    }
  });

  it('keeps analyst rows (100, authoritative) and sandbox rows (90, high) behaving as before', () => {
    for (const severity of ['high', 'critical'] as const) {
      expect(
        evaluateIntelGate({ scope: 'platform', severity, confidence: 100, trust: 'authoritative' })
          .gate,
      ).toBe('malicious');
      expect(
        evaluateIntelGate({ scope: 'platform', severity, confidence: 90, trust: 'high' }).gate,
      ).toBe('malicious');
    }
    for (const severity of ['low', 'medium'] as const) {
      expect(
        evaluateIntelGate({ scope: 'platform', severity, confidence: 100, trust: 'authoritative' })
          .gate,
      ).toBe('suspicious');
    }
  });

  it('never lets medium or low trust reach malicious, whatever the confidence and thresholds', () => {
    for (const trust of ['medium', 'low'] as const) {
      for (const malMin of [50, 60, 70]) {
        const result = evaluateIntelGate(
          { scope: 'platform', severity: 'critical', confidence: 100, trust },
          { maliciousMin: malMin, suspiciousMin: 0 },
        );
        expect(result.gate).not.toBe('malicious');
        expect(result.effectiveConfidence).toBe(TRUST_CEILING[trust]);
      }
    }
  });

  it('defaults to 80/40 and treats a platform row without trust as low', () => {
    expect(DEFAULT_INTEL_THRESHOLDS).toEqual({ maliciousMin: 80, suspiciousMin: 40 });
    expect(
      evaluateIntelGate({ scope: 'platform', severity: 'critical', confidence: 100, trust: null }),
    ).toEqual({
      gate: 'suspicious',
      effectiveConfidence: 50,
    });
  });

  it('clamps confidence (non-finite → 0, out of range → 0..100, rounded)', () => {
    const at = (confidence: number) =>
      evaluateIntelGate({
        scope: 'platform',
        severity: 'high',
        confidence,
        trust: 'authoritative',
      });
    expect(at(Number.NaN)).toEqual({ gate: 'informational', effectiveConfidence: 0 });
    expect(at(Number.POSITIVE_INFINITY).effectiveConfidence).toBe(0);
    expect(at(-5).effectiveConfidence).toBe(0);
    expect(at(250)).toEqual({ gate: 'malicious', effectiveConfidence: 100 });
    expect(at(79.6)).toEqual({ gate: 'malicious', effectiveConfidence: 80 });
  });

  it('does not gate tenant rows: high/critical → malicious, low/medium → suspicious', () => {
    for (const confidence of [0, 10, 100]) {
      for (const severity of severities) {
        const result = evaluateIntelGate(
          { scope: 'tenant', severity, confidence, trust: null },
          { maliciousMin: 100, suspiciousMin: 100 },
        );
        expect(result.gate).toBe(
          severity === 'high' || severity === 'critical' ? 'malicious' : 'suspicious',
        );
        expect(result.effectiveConfidence).toBe(confidence);
      }
    }
  });
});

describe('thresholds schema', () => {
  it('applies defaults and bounds', () => {
    expect(intelThresholdsSchema.parse({})).toEqual({ maliciousMin: 80, suspiciousMin: 40 });
    expect(intelThresholdsSchema.parse({ maliciousMin: 50, suspiciousMin: 0 })).toEqual({
      maliciousMin: 50,
      suspiciousMin: 0,
    });
    expect(intelThresholdsSchema.parse({ maliciousMin: 100, suspiciousMin: 100 })).toBeDefined();
    for (const bad of [
      { maliciousMin: 49 },
      { maliciousMin: 101 },
      { suspiciousMin: -1 },
      { maliciousMin: 60, suspiciousMin: 61 },
      { maliciousMin: 80.5 },
      { maliciousMin: 80, extra: 1 },
    ]) {
      expect(intelThresholdsSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
    }
    expect(() => validateIntelThresholds({ maliciousMin: 70, suspiciousMin: 75 })).toThrow(
      /suspiciousMin/,
    );
    expect(validateIntelThresholds({ maliciousMin: 70, suspiciousMin: 70 })).toEqual({
      maliciousMin: 70,
      suspiciousMin: 70,
    });
  });
});

describe('aggregation and reputation score (TI5)', () => {
  const row = (
    source: string,
    trust: TiTrustTier | null,
    severity: TiSeverity,
    confidence: number,
    scope: 'platform' | 'tenant' = 'platform',
  ): IntelAggregateRow => ({ source, trust, severity, confidence, scope });

  it('picks the best row by gate, then severity, then effective confidence', () => {
    const result = aggregateIntelRows([
      row('feed:a', 'low', 'critical', 100),
      row('feed:b', 'high', 'high', 85),
      row('feed:c', 'high', 'critical', 82),
      row('feed:d', 'medium', 'critical', 100),
    ]);
    expect(result.best?.source).toBe('feed:c');
    expect(result.best?.gate).toBe('malicious');
    expect(result.rows.map((r) => r.source)).toEqual(['feed:c', 'feed:b', 'feed:d', 'feed:a']);
    expect(result.sources).toBe(4);
  });

  it('breaks severity ties by effective confidence', () => {
    const result = aggregateIntelRows([
      row('feed:a', 'medium', 'medium', 60),
      row('feed:b', 'high', 'medium', 75),
    ]);
    expect(result.best?.source).toBe('feed:b');
    expect(result.best?.effectiveConfidence).toBe(75);
  });

  it('counts distinct sources and scores: best + 5 per extra suspicious-or-better platform source', () => {
    const result = aggregateIntelRows([
      row('feed:a', 'high', 'high', 90),
      row('feed:a', 'high', 'medium', 60),
      row('feed:b', 'medium', 'medium', 60),
      row('feed:c', 'low', 'low', 45),
      row('feed:d', 'low', 'low', 10),
      row('tenant', null, 'high', 100, 'tenant'),
    ]);
    expect(result.sources).toBe(5);
    // Best: tenant (malicious, high, 100) — tie in gate with feed:a (malicious, high, 90) broken by
    // confidence. Extras: feed:a, feed:b, feed:c (suspicious+ platform); feed:d informational.
    expect(result.best?.source).toBe('tenant');
    expect(result.reputationScore).toBe(100);
    const platformOnly = aggregateIntelRows([
      row('feed:a', 'high', 'high', 80),
      row('feed:b', 'medium', 'medium', 60),
      row('feed:c', 'low', 'low', 45),
      row('feed:d', 'low', 'low', 10),
    ]);
    expect(platformOnly.reputationScore).toBe(80 + 5 * 2);
  });

  it('caps the score at 100 and is 0 without rows', () => {
    const many = Array.from({ length: 30 }, (_, i) => row(`feed:s${i}`, 'high', 'high', 90));
    expect(aggregateIntelRows(many).reputationScore).toBe(100);
    const empty = aggregateIntelRows([]);
    expect(empty).toEqual({ best: null, rows: [], sources: 0, reputationScore: 0 });
    expect(reputationScore([])).toBe(0);
  });

  it('never lets the score change a gate (one source decides)', () => {
    const weak = Array.from({ length: 10 }, (_, i) => row(`feed:w${i}`, 'low', 'critical', 100));
    const result = aggregateIntelRows(weak);
    expect(result.best?.gate).toBe('suspicious');
    expect(result.reputationScore).toBe(95);
  });

  it('orders rows and gates consistently', () => {
    const a = {
      gate: 'suspicious',
      severity: 'critical',
      effectiveConfidence: 50,
    } as EvaluatedIntelRow;
    const b = { gate: 'malicious', severity: 'low', effectiveConfidence: 10 } as EvaluatedIntelRow;
    expect(compareEvaluatedIntelRows(a, b)).toBeGreaterThan(0);
    expect(intelGateRank('malicious')).toBeGreaterThan(intelGateRank('suspicious'));
    expect(intelGateRank('suspicious')).toBeGreaterThan(intelGateRank('informational'));
    expect(intelSeverityRank('critical')).toBe(4);
    expect(intelSeverityRank('unknown')).toBe(intelSeverityRank('medium'));
    expect(strongerGate(null, null)).toBeNull();
    expect(strongerGate(null, 'informational')).toBe('informational');
    expect(strongerGate('suspicious', null)).toBe('suspicious');
    expect(strongerGate('suspicious', 'malicious')).toBe('malicious');
    expect(strongerGate('malicious', 'suspicious')).toBe('malicious');
  });

  it('derives trust from the source kind (feeds capped at high)', () => {
    expect(trustOfSourceKind('analyst', null)).toBe('authoritative');
    expect(trustOfSourceKind('sandbox', 'low')).toBe('high');
    expect(trustOfSourceKind('feed', 'medium')).toBe('medium');
    expect(trustOfSourceKind('feed', null)).toBe('low');
    expect(trustOfSourceKind('feed', 'authoritative')).toBe('high');
    expect(trustOfSourceKind('tenant', 'high')).toBeNull();
  });
});
