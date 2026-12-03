import type { IncidentRow, IncidentStore } from '@email-gateway/security-incidents';
import { describe, expect, it, vi } from 'vitest';
import {
  EMAIL_THREAT_INCIDENT_CATEGORY,
  emailThreatSubjectDisplay,
  incidentCategoryDefinitions,
  incidentPermissionLists,
} from './incident-categories';

const ORG = 7n;
const RECEIVED = new Date('2026-12-01T08:30:00.000Z');

describe('email_threat incident category (step ATP-4 A6)', () => {
  it('is registered after account_takeover and extends the permission lists', () => {
    expect(incidentCategoryDefinitions().map((d) => d.category)).toEqual([
      'account_takeover',
      'email_threat',
    ]);
    const lists = incidentPermissionLists();
    expect(lists.read).toEqual(expect.arrayContaining(['ato:read', 'threat_incidents:read']));
    expect(lists.manage).toEqual(expect.arrayContaining(['ato:manage', 'threat_incidents:manage']));
  });

  it('has no plan feature and hides senders in reports', () => {
    expect(EMAIL_THREAT_INCIDENT_CATEGORY.featureKey).toBeNull();
    expect(EMAIL_THREAT_INCIDENT_CATEGORY.reportSenders).toBe(false);
  });

  it('displays a content-free label from the message registry, organization-scoped', async () => {
    const findMany = vi.fn().mockResolvedValue([
      { id: 11n, organizationId: ORG, receivedAt: RECEIVED },
      // A row of another organization is never displayed (defence in depth).
      { id: 12n, organizationId: 8n, receivedAt: RECEIVED },
    ]);
    const db = { messageIdentity: { findMany } } as never;
    const out = await EMAIL_THREAT_INCIDENT_CATEGORY.subjectDisplays(db, ORG, [11n, 12n, 11n]);
    expect(findMany).toHaveBeenCalledWith(
      expect.objectContaining({ where: { organizationId: ORG, id: { in: [11n, 12n] } } }),
    );
    expect(out.get(11n)).toBe('Message received 2026-12-01T08:30:00.000Z');
    expect(out.has(12n)).toBe(false);
    expect(emailThreatSubjectDisplay(RECEIVED)).not.toMatch(/@/);
    expect(await EMAIL_THREAT_INCIDENT_CATEGORY.subjectDisplays(db, ORG, [])).toEqual(new Map());
  });

  it('opens a manual incident with origin manual and links the subject message', async () => {
    const incident = { id: 99n, publicId: 'x' } as unknown as IncidentRow;
    const open = vi.fn().mockResolvedValue(incident);
    const link = vi.fn().mockResolvedValue(undefined);
    const now = new Date('2026-12-03T10:00:00.000Z');
    const store = { open, link, now: () => now } as unknown as IncidentStore;
    const actor = { type: 'user' as const, id: 'u', userId: 3n };
    const result = await EMAIL_THREAT_INCIDENT_CATEGORY.openManual(
      { ato: {} as never, incidents: store },
      {} as never,
      {
        organizationId: ORG,
        subjectType: 'message',
        subject: { refId: 11n, refTime: RECEIVED, publicId: 'm-1' },
        severity: 'high',
        note: 'Reported by the recipient',
        actor,
        sourceIp: '192.0.2.1',
      },
    );
    expect(result).toBe(incident);
    expect(open).toHaveBeenCalledWith(
      {},
      expect.objectContaining({
        organizationId: ORG,
        category: 'email_threat',
        subject: { type: 'message', refId: 11n, refTime: RECEIVED, publicId: 'm-1' },
        origin: 'manual',
        severity: 'high',
        detectedAt: now,
        note: 'Reported by the recipient',
        actor,
      }),
    );
    expect(link).toHaveBeenCalledWith(
      {},
      expect.objectContaining({
        incidentId: 99n,
        links: [{ type: 'message', refId: 11n, refTime: RECEIVED }],
      }),
    );
  });

  it('refuses a subject without a receive time', async () => {
    await expect(
      EMAIL_THREAT_INCIDENT_CATEGORY.openManual(
        { ato: {} as never, incidents: {} as never },
        {} as never,
        {
          organizationId: ORG,
          subjectType: 'message',
          subject: { refId: 11n, refTime: null, publicId: 'm-1' },
          severity: 'high',
          note: 'x',
          actor: { type: 'user', id: 'u', userId: 3n },
          sourceIp: null,
        },
      ),
    ).rejects.toMatchObject({ code: 'incident_category_unsupported' });
  });

  it('adds the message public id and the ATP view to the detail', async () => {
    const incident = { subjectPublicId: 'm-1' } as IncidentRow;
    const atp = { score: 82, severity: 'critical', confidence: 'high' };
    const withRisk = await EMAIL_THREAT_INCIDENT_CATEGORY.augmentDetail!({} as never, incident, {
      message: { riskScore: 820, atpSeverity: 'critical' },
      risk: { atp },
    });
    expect(withRisk).toMatchObject({ messageId: 'm-1', atp });
    const fromMessage = await EMAIL_THREAT_INCIDENT_CATEGORY.augmentDetail!({} as never, incident, {
      message: { riskScore: 455, atpSeverity: null },
      risk: null,
    });
    expect(fromMessage.atp).toEqual({ score: 45, severity: null });
    const none = await EMAIL_THREAT_INCIDENT_CATEGORY.augmentDetail!({} as never, incident, {
      message: { riskScore: null },
      risk: null,
    });
    expect(none.atp).toBeNull();
  });
});
