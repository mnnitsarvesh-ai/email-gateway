import type { PrismaService } from '@email-gateway/common';
import { describe, expect, it } from 'vitest';
import { systemScope } from '../../auth-contracts/tenant-scope';
import {
  FALSE_POSITIVE_PURGE_ORDER,
  FalsePositiveTenantDataRepository,
} from './false-positive-tenant-data.repository';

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

describe('FalsePositiveTenantDataRepository.purgeOrganization (step ATP-9 §3)', () => {
  it('deletes the organization’s reviews in batches until fewer than a batch remain', async () => {
    const { writer, statements } = writerDouble([2, 2, 1]);
    const counts = await new FalsePositiveTenantDataRepository(writer).purgeOrganization(SCOPE, 2);
    expect(counts).toEqual({ false_positive_reviews: 5 });
    expect(statements).toHaveLength(3);
    for (const s of statements) {
      expect(s.sql).toBe(
        'DELETE FROM false_positive_reviews WHERE organization_id = ? ORDER BY id LIMIT ?',
      );
      expect(s.values).toEqual([42n, 2]);
    }
    expect(FALSE_POSITIVE_PURGE_ORDER).toEqual(['false_positive_reviews']);
  });

  it('uses the default batch of 500 and returns 0 once done (resumable, idempotent)', async () => {
    const { writer, statements } = writerDouble([0]);
    expect(await new FalsePositiveTenantDataRepository(writer).purgeOrganization(SCOPE)).toEqual({
      false_positive_reviews: 0,
    });
    expect(statements[0]!.values).toEqual([42n, 500]);
  });

  it('refuses a non-positive batch', async () => {
    const { writer } = writerDouble([]);
    await expect(
      new FalsePositiveTenantDataRepository(writer).purgeOrganization(SCOPE, 0),
    ).rejects.toThrow('batch must be positive');
  });
});
