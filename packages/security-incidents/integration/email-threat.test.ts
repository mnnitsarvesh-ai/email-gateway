import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { PrismaClient } from '@email-gateway/database';
import {
  EMAIL_THREAT_ESCALATED_EVENT,
  emailThreatIncidentHandler,
  IncidentCategoryRegistry,
  IncidentStore,
  openOrLinkEmailThreatIncident,
  type EmailThreatEscalationInput,
  type IncidentActor,
} from '../src';
import { fakeCategoryHandler } from '../src/testing';
import { Fixtures } from './support/fixtures';

/**
 * Step ATP-4 A5, A6, A10 on the real MySQL writer: the `email_threat` category, the policy
 * ESCALATE helper (open, link, severity only raised, idempotent per message), the generic purge
 * of closed incidents with the legal-hold skip, and tenant isolation. Synthetic organizations
 * (`it-ato-si-*`), removed afterwards. The purge test uses resolution times in 2001, so it can
 * never touch a real incident.
 */
const fx = new Fixtures();
let prisma: PrismaClient;
let clock = new Date('2026-12-03T08:00:00.000Z');
const registry = new IncidentCategoryRegistry([
  fakeCategoryHandler({ category: 'account_takeover', read: 'ato:read', manage: 'ato:manage' }),
  emailThreatIncidentHandler(),
]);
const store = new IncidentStore({ registry, now: () => clock });
let orgA: bigint;
let orgB: bigint;
let analyst: IncidentActor;

const tx = <T>(
  fn: (tx: Parameters<Parameters<PrismaClient['$transaction']>[0]>[0]) => Promise<T>,
) => prisma.$transaction(fn, { timeout: 120_000, maxWait: 30_000 });

const escalation = (
  organizationId: bigint,
  message: { id: bigint; publicId: string; receivedAt: Date },
  overrides: Partial<EmailThreatEscalationInput> = {},
): EmailThreatEscalationInput => ({
  organizationId,
  message,
  requestedSeverity: null,
  atpSeverity: 'medium',
  riskVerdict: 'phishing',
  riskReasonCodes: ['risk.level.medium', 'risk.signal.url_known_phishing', 'NOT A CODE'],
  policyPublicId: '0190a6f2-7b3c-7def-8abc-0123456789ab',
  ruleId: 'escalate-high',
  evaluationSeq: 0,
  detectedAt: clock,
  ...overrides,
});

beforeAll(async () => {
  prisma = fx.prisma;
  orgA = await fx.organization('ea');
  orgB = await fx.organization('eb');
  const user = await fx.user(orgA, 'atp-analyst');
  analyst = { type: 'user', id: user.publicId, userId: user.id };
});

afterAll(async () => {
  await fx.cleanup();
});

describe('openOrLinkEmailThreatIncident (A5)', () => {
  it('opens one policy incident per message, then links and only raises the severity', async () => {
    const message = await fx.message(orgA, new Date('2026-12-03T07:00:00.000Z'));
    const first = await tx((t) =>
      openOrLinkEmailThreatIncident(store, t, escalation(orgA, message)),
    );
    expect(first.result).toBe('opened');
    expect(first.incident).toMatchObject({
      category: 'email_threat',
      subjectType: 'message',
      subjectRefId: message.id,
      subjectPublicId: message.publicId,
      origin: 'policy',
      severity: 'medium',
      titleCode: 'atp.phishing',
      detectorVersion: 'policy-escalate/1',
      createdByType: 'system',
    });
    expect(first.incident.subjectRefTime?.toISOString()).toBe(message.receivedAt.toISOString());
    expect(first.incident.reasonCodes).toEqual([
      'risk.level.medium',
      'risk.signal.url_known_phishing',
    ]);
    // A re-evaluation (rescan) of the same message links instead of opening a second incident.
    clock = new Date('2026-12-03T08:30:00.000Z');
    const second = await tx((t) =>
      openOrLinkEmailThreatIncident(
        store,
        t,
        escalation(orgA, message, { requestedSeverity: 'high', evaluationSeq: 1 }),
      ),
    );
    expect(second.result).toBe('linked');
    expect(second.incident.id).toBe(first.incident.id);
    expect(second.incident.severity).toBe('high');
    // A lower severity later never lowers it.
    const third = await tx((t) =>
      openOrLinkEmailThreatIncident(
        store,
        t,
        escalation(orgA, message, { requestedSeverity: 'low', evaluationSeq: 2 }),
      ),
    );
    expect(third.result).toBe('linked');
    expect(third.incident.severity).toBe('high');
    const all = await prisma.securityIncident.findMany({
      where: { organizationId: orgA, category: 'email_threat', subjectRefId: message.id },
    });
    expect(all).toHaveLength(1);
    const events = await store.timeline(prisma, orgA, first.incident.id);
    expect(events.map((e) => e.eventType)).toEqual([
      'created',
      EMAIL_THREAT_ESCALATED_EVENT,
      'evidence_linked',
      'severity_changed',
      EMAIL_THREAT_ESCALATED_EVENT,
      'evidence_linked',
      EMAIL_THREAT_ESCALATED_EVENT,
    ]);
    expect(events[1]?.details).toMatchObject({
      policyId: '0190a6f2-7b3c-7def-8abc-0123456789ab',
      ruleId: 'escalate-high',
      evaluationSeq: 0,
      result: 'opened',
    });
    // One message link (idempotent), the created and updated outbox events.
    expect(
      await prisma.securityIncidentLink.count({ where: { incidentId: first.incident.id } }),
    ).toBe(1);
    const outbox = await prisma.messageOutbox.findMany({
      where: { organizationId: orgA, aggregateId: first.incident.id.toString() },
      orderBy: { id: 'asc' },
    });
    expect(outbox.map((o) => o.eventType)).toContain('security.incident.created.v1');
    expect(outbox.map((o) => o.eventType)).toContain('security.incident.updated.v1');
    // Content-free: no sender address anywhere in the incident's rows.
    const text = JSON.stringify(
      { events, outbox: outbox.map((o) => o.payload), incident: second.incident },
      (_k, v: unknown) => (typeof v === 'bigint' ? v.toString() : v),
    );
    expect(text).not.toContain('it-si.example.test');
  });

  it('uses the explicit severity, else the ATP severity, else medium; atp.escalated without risk', async () => {
    const m1 = await fx.message(orgA, new Date('2026-12-03T07:01:00.000Z'));
    const explicit = await tx((t) =>
      openOrLinkEmailThreatIncident(
        store,
        t,
        escalation(orgA, m1, { requestedSeverity: 'critical', atpSeverity: 'low' }),
      ),
    );
    expect(explicit.incident.severity).toBe('critical');
    const m2 = await fx.message(orgA, new Date('2026-12-03T07:02:00.000Z'));
    const none = await tx((t) =>
      openOrLinkEmailThreatIncident(
        store,
        t,
        escalation(orgA, m2, { atpSeverity: null, riskVerdict: null, riskReasonCodes: [] }),
      ),
    );
    expect(none.incident).toMatchObject({ severity: 'medium', titleCode: 'atp.escalated' });
  });

  it('resolves a manual subject inside the tenant only; loads a content-free detail', async () => {
    const message = await fx.message(orgA, new Date('2026-12-03T07:03:00.000Z'));
    const handler = registry.get('email_threat');
    const own = await handler.resolveSubject(prisma, orgA, {
      type: 'message',
      publicId: message.publicId,
    });
    expect(own).toEqual({
      refId: message.id,
      refTime: message.receivedAt,
      publicId: message.publicId,
    });
    expect(
      await handler.resolveSubject(prisma, orgB, { type: 'message', publicId: message.publicId }),
    ).toBeNull();
    const manual = await tx((t) =>
      store.open(t, {
        organizationId: orgA,
        category: 'email_threat',
        subject: { type: 'message', ...own! },
        origin: 'manual',
        severity: 'low',
        titleCode: null,
        reasonCodes: [],
        detectorVersion: null,
        detectedAt: clock,
        actor: analyst,
      }),
    );
    const detail = await handler.loadDetail(prisma, manual);
    expect(detail).toMatchObject({
      message: {
        messageId: message.publicId,
        available: true,
        direction: 'inbound',
        finalVerdict: 'phishing',
        riskScore: 620,
        atpSeverity: 'high',
      },
      risk: null,
    });
    expect(JSON.stringify(detail)).not.toContain('it-si.example.test');
    const sections = await handler.reportSections(prisma, manual);
    expect(sections.map((s) => s.id)).toEqual(['atp.message', 'atp.risk']);
  });

  it('isolates tenants: another organization never reads the incident', async () => {
    const message = await fx.message(orgA, new Date('2026-12-03T07:04:00.000Z'));
    const { incident } = await tx((t) =>
      openOrLinkEmailThreatIncident(store, t, escalation(orgA, message)),
    );
    expect(
      await store.findByPublicId(prisma, orgB, incident.publicId, ['email_threat']),
    ).toBeNull();
    expect(
      await store.findByPublicId(prisma, orgA, incident.publicId, ['account_takeover']),
    ).toBeNull();
    expect(
      (await store.findByPublicId(prisma, orgA, incident.publicId, ['email_threat']))?.id,
    ).toBe(incident.id);
  });
});

describe('IncidentStore.purgeClosedIncidents (A10)', () => {
  it('deletes closed incidents resolved before the cut-off, skips legal holds and active ones', async () => {
    clock = new Date('2001-01-10T00:00:00.000Z');
    const open = async (organizationId: bigint, minute: number) => {
      const m = await fx.message(organizationId, new Date(Date.UTC(2026, 11, 3, 6, minute)));
      return (
        await tx((t) => openOrLinkEmailThreatIncident(store, t, escalation(organizationId, m)))
      ).incident;
    };
    const resolve = (organizationId: bigint, incidentId: bigint) =>
      tx((t) =>
        store.transition(t, {
          organizationId,
          incidentId,
          to: 'resolved',
          resolutionCode: 'remediated',
          note: 'Synthetic resolution for the purge test.',
          actor: analyst,
        }),
      );
    const closedA = await open(orgA, 10);
    await resolve(orgA, closedA.id);
    const activeA = await open(orgA, 11);
    const closedB = await open(orgB, 12);
    await resolve(orgB, closedB.id);
    await fx.legalHold(orgB);
    clock = new Date('2026-12-03T09:00:00.000Z');

    const before = new Date('2001-06-01T00:00:00.000Z');
    const result = await tx((t) =>
      store.purgeClosedIncidents(t, { category: 'email_threat', before, limit: 100 }),
    );
    expect(result.deleted).toBeGreaterThanOrEqual(1);
    expect(result.heldOrganizations).toBeGreaterThanOrEqual(1);
    expect(await prisma.securityIncident.findUnique({ where: { id: closedA.id } })).toBeNull();
    expect(await prisma.securityIncidentEvent.count({ where: { incidentId: closedA.id } })).toBe(0);
    expect(await prisma.securityIncidentLink.count({ where: { incidentId: closedA.id } })).toBe(0);
    // Active: never purged. Held organization: skipped.
    expect(await prisma.securityIncident.findUnique({ where: { id: activeA.id } })).not.toBeNull();
    expect(await prisma.securityIncident.findUnique({ where: { id: closedB.id } })).not.toBeNull();
    // A second run is a no-op for this organization.
    const again = await tx((t) =>
      store.purgeClosedIncidents(t, { category: 'email_threat', before, limit: 100 }),
    );
    expect(again.deleted).toBe(0);
  });
});
