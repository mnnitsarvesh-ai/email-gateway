import { Prisma } from '@email-gateway/database';
import { describe, expect, it } from 'vitest';
import { AtoMaintenance, type MaintenanceDeps } from './jobs';

/**
 * `retirement()` statements (step 8.4 D1/D22; step AI-7b D10.2) against a recording Prisma
 * double: the gateway-user sweep joins `users` on id AND organization and retires accounts whose
 * user is missing OR soft-deleted; the organization filter applies; the deletion of retired
 * accounts without history is unchanged. The SQL itself runs in `integration/lifecycle.test.ts`.
 */

const NOW = new Date('2026-12-02T10:00:00.000Z');

function recorder() {
  const statements: Array<{ sql: string; values: unknown[] }> = [];
  const record = (query: Prisma.Sql) => {
    statements.push({ sql: query.sql.replace(/\s+/g, ' ').trim(), values: query.values });
  };
  const prisma = {
    $executeRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      record(sqlOf(strings, values));
      return Promise.resolve(0);
    },
    $queryRaw: (strings: TemplateStringsArray, ...values: unknown[]) => {
      record(sqlOf(strings, values));
      return Promise.resolve([]);
    },
    atoAccount: { deleteMany: () => Promise.resolve({ count: 0 }) },
  };
  return { prisma, statements };
}

/** The tagged template as Prisma would build it (nested `Prisma.Sql` fragments inlined). */
function sqlOf(strings: TemplateStringsArray, values: unknown[]): Prisma.Sql {
  return Prisma.sql(strings, ...(values as never[]));
}

function maintenance(organizationIds?: readonly bigint[]) {
  const { prisma, statements } = recorder();
  const deps = {
    prisma,
    now: () => NOW,
    ...(organizationIds && { organizationIds }),
  } as unknown as MaintenanceDeps;
  return { jobs: new AtoMaintenance(deps), statements };
}

describe('AtoMaintenance.retirement (step AI-7b D10.2)', () => {
  it('retires gateway-user accounts whose user is missing or soft-deleted (same organization)', async () => {
    const { jobs, statements } = maintenance();
    await expect(jobs.retirement()).resolves.toBe(false);
    const first = statements[0]!;
    expect(first.sql).toBe(
      "UPDATE ato_accounts a LEFT JOIN users u ON u.id = a.user_id AND u.organization_id = a.organization_id SET a.status = 'retired', a.updated_at = ? WHERE a.kind = 'gateway_user' AND a.status = 'active' AND (u.id IS NULL OR u.deleted_at IS NOT NULL)",
    );
    expect(first.values).toEqual([NOW]);
    // Connectors, idle accounts and the purge of retired accounts follow unchanged.
    expect(statements[1]!.sql).toContain("a.kind = 'smtp_connector'");
    expect(statements[2]!.sql).toContain('a.active_incident_id IS NULL AND a.last_seen_at < ?');
    expect(statements[3]!.sql).toContain(
      "WHERE a.status = 'retired' AND a.active_incident_id IS NULL",
    );
  });

  it('limits the sweep to the configured organizations', async () => {
    const { jobs, statements } = maintenance([7001n, 7002n]);
    await jobs.retirement();
    expect(statements[0]!.sql).toContain(
      '(u.id IS NULL OR u.deleted_at IS NOT NULL) AND a.organization_id IN (?,?)',
    );
    expect(statements[0]!.values).toEqual([NOW, 7001n, 7002n]);
  });
});
