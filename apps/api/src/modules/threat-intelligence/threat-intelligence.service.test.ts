import { BadRequestException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../audit/audit.service';
import type { ApiKeyPrincipal } from '../../auth-contracts/principal';
import { scopeFromPrincipal } from '../../auth-contracts/tenant-scope';
import { IntelGate } from './shared/intel-gate.service';
import type { ThreatIntelligenceRepository } from './threat-intelligence.repository';
import { ThreatIntelligenceService } from './threat-intelligence.service';

const principal: ApiKeyPrincipal = {
  kind: 'api_key',
  apiKeyId: 3n,
  apiKeyPublicId: 'key-public-id',
  organizationId: 21n,
  organizationPublicId: 'org-21',
  permissions: new Set(['threat_intel:read']),
};
const scope = scopeFromPrincipal(principal);
const seen = {
  firstSeenAt: new Date('2026-11-01T00:00:00Z'),
  lastSeenAt: new Date('2026-11-02T00:00:00Z'),
};
const gate = new IntelGate({ TI_MALICIOUS_MIN_CONFIDENCE: 80, TI_SUSPICIOUS_MIN_CONFIDENCE: 40 });

const indicator = (overrides: Record<string, unknown> = {}) => ({
  id: 1n,
  scope: 'platform',
  sourceKind: 'analyst',
  sourceId: null,
  trust: 'authoritative',
  valueSha256: 'x',
  severity: 'medium',
  category: 'malware',
  confidence: 100,
  expiresAt: null,
  ...seen,
  ...overrides,
});

function setup(indicators: unknown[] = [], signatures: unknown[] = []) {
  const repo = {
    indicators: vi.fn(() => Promise.resolve(indicators)),
    signatures: vi.fn(() => Promise.resolve(signatures)),
  };
  const audit = {
    record: vi.fn(() => Promise.resolve()),
    actorFrom: () => ({ type: 'api_key', id: principal.apiKeyPublicId }),
  };
  const service = new ThreatIntelligenceService(
    repo as unknown as ThreatIntelligenceRepository,
    audit as unknown as AuditService,
    gate,
  );
  return { service, repo, audit };
}

describe('ThreatIntelligenceService', () => {
  it('matches sha256 against indicators and the hash catalogue, strongest gate first, and audits the hash only', async () => {
    const hex = 'cd'.repeat(32);
    const { service, repo, audit } = setup(
      [indicator()],
      [
        {
          id: 2n,
          sourceKind: 'sandbox',
          sourceId: null,
          trust: 'high',
          severity: 'critical',
          confidence: 90,
          expiresAt: null,
          ...seen,
        },
      ],
    );
    const res = await service.lookup(
      principal,
      scope,
      { type: 'sha256', value: hex },
      { ip: '203.0.113.9', userAgent: null },
    );
    expect(res.known).toBe(true);
    expect(res.gate).toBe('malicious');
    expect(res.sources).toBe(2);
    expect(res.matches.map((m) => [m.source, m.severity, m.gate])).toEqual([
      ['hash_catalog', 'critical', 'malicious'],
      ['platform_indicator', 'medium', 'suspicious'],
    ]);
    expect(repo.indicators).toHaveBeenCalledWith(
      [{ kind: 'file_sha256', hashes: [res.valueSha256] }],
      21n,
      expect.any(Date),
    );
    expect(repo.signatures).toHaveBeenCalledWith(hex, expect.any(Date));
    const entry = (audit.record.mock.calls[0] as unknown[])[0] as Record<string, unknown>;
    expect(entry).toMatchObject({
      organizationId: 21n,
      action: 'threat_intel.looked_up',
      sourceIp: '203.0.113.9',
      metadata: {
        type: 'sha256',
        valueSha256: res.valueSha256,
        known: true,
        matchCount: 2,
        gate: 'malicious',
      },
    });
    expect(JSON.stringify(entry.metadata)).not.toContain(hex);
  });

  it('never makes a low or medium trust feed malicious; tenant rows are not gated (TI5)', async () => {
    const { service } = setup([
      indicator({
        sourceKind: 'feed',
        sourceId: 4n,
        trust: 'low',
        severity: 'critical',
        confidence: 100,
      }),
      indicator({
        id: 5n,
        scope: 'tenant',
        sourceKind: 'tenant',
        trust: null,
        severity: 'high',
        confidence: 10,
      }),
    ]);
    const res = await service.lookup(
      principal,
      scope,
      { type: 'domain', value: 'bad.example' },
      { ip: null, userAgent: null },
    );
    expect(res.matches.map((m) => [m.scope, m.trust, m.effectiveConfidence, m.gate])).toEqual([
      ['tenant', null, 10, 'malicious'],
      ['platform', 'low', 50, 'suspicious'],
    ]);
    expect(res.gate).toBe('malicious');
    // The score and source count describe platform rows only.
    expect(res.sources).toBe(1);
    expect(res.reputationScore).toBe(50);
  });

  it('answers known=false without matches and never queries the catalogue for non-hash types', async () => {
    const { service, repo } = setup();
    const res = await service.lookup(
      principal,
      scope,
      { type: 'domain', value: 'Evil.Example.com' },
      { ip: null, userAgent: null },
    );
    expect(res).toMatchObject({
      type: 'domain',
      known: false,
      matches: [],
      gate: null,
      sources: 0,
    });
    expect(repo.signatures).not.toHaveBeenCalled();
    const keys = (repo.indicators.mock.calls[0] as unknown[])[0] as Array<{ kind: string }>;
    expect(keys.map((k) => k.kind)).toEqual(['domain']);
  });

  it('refuses an invalid value with 400 before any read or audit', async () => {
    const { service, repo, audit } = setup();
    await expect(
      service.lookup(
        principal,
        scope,
        { type: 'ip', value: 'not-an-ip' },
        { ip: null, userAgent: null },
      ),
    ).rejects.toBeInstanceOf(BadRequestException);
    expect(repo.indicators).not.toHaveBeenCalled();
    expect(audit.record).not.toHaveBeenCalled();
  });
});
