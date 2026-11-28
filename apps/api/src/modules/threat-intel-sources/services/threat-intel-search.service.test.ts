import { createHash } from 'node:crypto';
import { BadRequestException } from '@nestjs/common';
import { describe, expect, it, vi } from 'vitest';
import type { AuditService } from '../../../audit/audit.service';
import type { UserPrincipal } from '../../../auth-contracts/principal';
import { IntelGate } from '../../threat-intelligence/shared/intel-gate.service';
import type { ThreatIntelSearchRepository } from '../repositories/threat-intel-search.repository';
import {
  searchPlan,
  TI_SEARCH_AUDIT,
  ThreatIntelSearchService,
} from './threat-intel-search.service';

const sha = (v: string) => createHash('sha256').update(v).digest('hex');
const NOW = new Date('2026-11-28T10:00:00.000Z');
const gate = new IntelGate({ TI_MALICIOUS_MIN_CONFIDENCE: 80, TI_SUSPICIOUS_MIN_CONFIDENCE: 40 });
const platformUser: UserPrincipal = {
  kind: 'user',
  userId: 3n,
  userPublicId: '0190f0f0-0000-7000-8000-000000000003',
  organizationId: 1n,
  organizationPublicId: '0190f0f0-0000-7000-8000-000000000001',
  organizationKind: 'platform',
  sessionId: 's',
  mfaAuthenticated: true,
  mfaEnrollmentRequired: false,
  permissions: new Set(['platform:threat_intel_manage']),
};

const base = {
  severity: 'high' as const,
  confidence: 90,
  status: 'active' as const,
  expiresAt: null,
  firstSeenAt: NOW,
  lastSeenAt: NOW,
  listedAt: NOW,
  hitCount: 3,
  lastHitAt: null,
  tags: ['tlp:green'],
};
const source = (trust: string, enabled = true) => ({
  publicId: '0190f0f0-0000-7000-8000-0000000000c1',
  sourceKey: 'example',
  displayName: 'Example feed',
  trust,
  enabled,
  status: 'active',
});

describe('searchPlan (step ATP-1 §6.2)', () => {
  it('expands a domain to its parents and an IP to its covering networks, like the engines', () => {
    const domain = searchPlan('domain', 'Login.Evil.Example.');
    expect(domain.value).toBe('login.evil.example');
    expect(domain.indicatorKeys).toEqual([
      { type: 'domain', hashes: [sha('login.evil.example'), sha('evil.example')] },
    ]);
    const ip = searchPlan('ip', '198.51.100.7');
    expect(ip.indicatorKeys.map((k) => k.type)).toEqual(['ip', 'cidr']);
    expect(ip.indicatorKeys[1]!.hashes).toContain(sha('198.51.100.0/24'));
    expect(searchPlan('cidr', '198.51.100.9/24').value).toBe('198.51.100.0/24');
    expect(searchPlan('email', 'Alice@Evil.Example').value).toBe('alice@evil.example');
    const hash = searchPlan('sha256', 'AB'.repeat(32));
    expect(hash).toMatchObject({ sha256: 'ab'.repeat(32), valueSha256: sha('ab'.repeat(32)) });
    expect(() => searchPlan('domain', 'co.uk')).toThrow(BadRequestException);
    expect(() => searchPlan('sha256', 'xyz')).toThrow(BadRequestException);
  });
});

describe('ThreatIntelSearchService (step ATP-1 §6.2)', () => {
  it('returns every platform row with gate and matching flag; aggregates matching rows; audits the hash', async () => {
    const repository = {
      indicators: vi.fn(() =>
        Promise.resolve([
          {
            ...base,
            id: 1n,
            organizationId: null,
            orgScope: 0n,
            indicatorType: 'domain',
            value: 'evil.example',
            valueSha256: sha('evil.example'),
            source: 'feed:example',
            sourceId: 7n,
            category: 'phishing',
            intelSource: source('high'),
          },
          {
            ...base,
            id: 2n,
            organizationId: null,
            orgScope: 0n,
            indicatorType: 'domain',
            value: 'evil.example',
            valueSha256: sha('evil.example'),
            source: 'feed:other',
            sourceId: 8n,
            category: null,
            intelSource: { ...source('medium', false), displayName: 'Other feed' },
          },
          {
            ...base,
            id: 3n,
            organizationId: null,
            orgScope: 0n,
            indicatorType: 'domain',
            value: 'evil.example',
            valueSha256: sha('evil.example'),
            source: 'analyst',
            sourceId: null,
            confidence: 100,
            status: 'suppressed' as const,
            category: 'phishing',
            intelSource: null,
          },
        ]),
      ),
      hashes: vi.fn(() => Promise.resolve([])),
    };
    const audit = {
      record: vi.fn(() => Promise.resolve()),
      actorFrom: vi.fn(() => ({ type: 'user', id: platformUser.userPublicId })),
    };
    const service = new ThreatIntelSearchService(
      repository as unknown as ThreatIntelSearchRepository,
      gate,
      audit as unknown as AuditService,
    );
    const res = await service.search(
      platformUser,
      { type: 'domain', value: 'evil.example' },
      { ip: '198.51.100.7', userAgent: null },
      NOW,
    );
    expect(repository.hashes).not.toHaveBeenCalled();
    expect(res.rows.map((r) => [r.source, r.trust, r.gate, r.matching])).toEqual([
      ['feed:example', 'high', 'malicious', true],
      ['analyst', 'authoritative', 'malicious', false],
      ['feed:other', 'medium', 'suspicious', false],
    ]);
    expect(res).toMatchObject({ gate: 'malicious', sources: 1, reputationScore: 90 });
    expect(res.rows[0]).toMatchObject({ sourceName: 'Example feed', sourceEnabled: true });
    expect(audit.record).toHaveBeenCalledWith(
      expect.objectContaining({
        organizationId: null,
        action: TI_SEARCH_AUDIT,
        metadata: {
          type: 'domain',
          valueSha256: sha('evil.example'),
          rowCount: 3,
          gate: 'malicious',
        },
      }),
    );
    expect(
      JSON.stringify((audit.record.mock.calls[0] as unknown[])[0], (_k, v: unknown) =>
        typeof v === 'bigint' ? v.toString() : v,
      ),
    ).not.toContain('evil.example"');
  });
});
