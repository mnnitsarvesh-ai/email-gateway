import type { PrismaService } from '@email-gateway/common';
import { describe, expect, it } from 'vitest';
import { systemScope } from '../../auth-contracts/tenant-scope';
import {
  THREAT_INTEL_PURGE_ORDER,
  ThreatIntelTenantDataRepository,
} from './threat-intel-tenant-data.repository';

const SCOPE = systemScope(42n);

function writerDouble(answers: number[]) {
  const statements: Array<{ sql: string; values: unknown[] }> = [];
  const writer = {
    $executeRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      statements.push({ sql: strings.join('?').replace(/\s+/g, ' ').trim(), values });
      return Promise.resolve(answers.shift() ?? 0);
    },
  } as unknown as PrismaService;
  return { writer, statements };
}

describe('ThreatIntelTenantDataRepository.purgeOrganization (step ATP-1 §3.6)', () => {
  it('deletes the tenant indicators in batches, then the organization generation row', async () => {
    const { writer, statements } = writerDouble([2, 2, 1, 1]);
    const counts = await new ThreatIntelTenantDataRepository(writer).purgeOrganization(SCOPE, 2);
    expect(counts).toEqual({ threat_indicators: 5, threat_intel_generations: 1 });
    const tableOf = (sql: string) => /^DELETE FROM (\w+)/.exec(sql)![1];
    expect(statements.map((s) => tableOf(s.sql))).toEqual([
      'threat_indicators',
      'threat_indicators',
      'threat_indicators',
      'threat_intel_generations',
    ]);
    expect(THREAT_INTEL_PURGE_ORDER).toEqual(['threat_indicators', 'threat_intel_generations']);
  });

  it('binds only the organization of the scope (never platform rows) and the batch size', async () => {
    const { writer, statements } = writerDouble([0, 0]);
    await new ThreatIntelTenantDataRepository(writer).purgeOrganization(SCOPE);
    expect(statements[0]!.sql).toContain('WHERE organization_id = ?');
    expect(statements[0]!.values).toEqual([42n, 500]);
    expect(statements[1]!.values).toEqual([42n, 'org:42', 500]);
    for (const s of statements) expect(s.sql).not.toMatch(/organization_id IS NULL/);
  });

  it('refuses a non-positive batch', async () => {
    const { writer } = writerDouble([]);
    await expect(
      new ThreatIntelTenantDataRepository(writer).purgeOrganization(SCOPE, 0),
    ).rejects.toThrow('batch must be positive');
  });
});
