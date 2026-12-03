import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  CAMPAIGN_CORRELATOR_VERSION_VALUE,
  CAMPAIGN_SEED_KIND_VALUES,
  CAMPAIGN_SEVERITY_VALUES,
  CAMPAIGN_STATUS_VALUES,
  CAMPAIGN_UPDATE_CHANGE_VALUES,
  mailCampaignDetectedV1,
  mailCampaignUpdatedV1,
} from './campaign-events';
import { parseEvent } from './envelope';
import { EventTypes } from './events';
import { EXAMPLE_EVENT_PAYLOADS } from './examples';
import { EVENT_REGISTRY } from './registry';
import { eventRoutingKey, eventTypesBoundTo, QUEUE_NAMES, routeMessage } from './topology';

/**
 * Step ATP-5 (docs/plan/steps/45-atp-campaign-correlation.md C6, C8; contracts §46):
 * `mail.campaign.detected.v1` / `mail.campaign.updated.v1` (strict; campaign public id, enums,
 * counts and times only). The content guard over the examples runs in @email-gateway/common.
 */
const envelope = (eventType: string, payload: unknown) => ({
  eventId: randomUUID(),
  eventType,
  occurredAt: '2026-11-01T10:15:31.000Z',
  correlationId: 'corr-12345678',
  organizationId: '42',
  payload,
});

describe('campaign event vocabularies (C6)', () => {
  it('mirrors the security-contracts lists', () => {
    expect(CAMPAIGN_SEVERITY_VALUES).toEqual(['low', 'medium', 'high', 'critical']);
    expect(CAMPAIGN_STATUS_VALUES).toEqual(['active', 'dormant']);
    expect(CAMPAIGN_SEED_KIND_VALUES).toEqual([
      'template_band',
      'template',
      'url',
      'url_domain',
      'attachment_sha256',
    ]);
    expect(CAMPAIGN_UPDATE_CHANGE_VALUES).toEqual([
      'severity_raised',
      'member_milestone',
      'reactivated',
    ]);
    expect(CAMPAIGN_CORRELATOR_VERSION_VALUE).toBe('campaign-correlator/1');
  });
});

describe.each([
  [EventTypes.CampaignDetected, mailCampaignDetectedV1],
  [EventTypes.CampaignUpdated, mailCampaignUpdatedV1],
] as const)('%s (C6, C8)', (type, schema) => {
  const example = EXAMPLE_EVENT_PAYLOADS[type] as Record<string, unknown>;
  const ok = (fields: Record<string, unknown>) =>
    schema.safeParse({ ...example, ...fields }).success;

  it('is registered on email.security with aggregate campaign, version 1', () => {
    expect(EVENT_REGISTRY[type]).toMatchObject({
      type,
      exchange: 'email.security',
      aggregateType: 'campaign',
      version: 1,
    });
  });

  it('reaches only the analytics firehose (no work queue in ATP-5)', () => {
    expect(routeMessage('email.security', eventRoutingKey('42', type))).toEqual([
      'email.analytics',
    ]);
    for (const queue of QUEUE_NAMES.filter((q) => q !== 'email.analytics')) {
      expect(eventTypesBoundTo(queue), queue).not.toContain(type);
    }
  });

  it('parses the example in an envelope', () => {
    expect(parseEvent(envelope(type, example), schema).payload).toEqual(example);
  });

  it('is strict: no indicator value, address, subject or URL', () => {
    expect(ok({ subject: 'Invoice' })).toBe(false);
    expect(ok({ indicator: 'phish.example.com' })).toBe(false);
    expect(ok({ organizationId: '42' })).toBe(false);
    expect(ok({ campaignId: '17' })).toBe(false);
    expect(ok({ severity: 'none' })).toBe(false);
    expect(ok({ seedKind: 'sender_domain' })).toBe(false);
    expect(ok({ correlatorVersion: 'campaign-correlator/2' })).toBe(false);
  });

  it('checks counts and times', () => {
    expect(ok({ memberCount: 0, threatMemberCount: 0 })).toBe(false);
    expect(ok({ threatMemberCount: 99 })).toBe(false);
    expect(ok({ firstSeenAt: '2026-12-01T00:00:00.000Z' })).toBe(false);
    expect(ok({ memberCount: 4_294_967_296 })).toBe(false);
  });
});

describe('mail.campaign.updated.v1 change rules', () => {
  const example = EXAMPLE_EVENT_PAYLOADS[EventTypes.CampaignUpdated] as Record<string, unknown>;
  const ok = (fields: Record<string, unknown>) =>
    mailCampaignUpdatedV1.safeParse({ ...example, ...fields }).success;

  it('needs a lower previousSeverity exactly for severity_raised', () => {
    expect(ok({ change: 'severity_raised', previousSeverity: 'medium' })).toBe(true);
    expect(ok({ change: 'severity_raised', previousSeverity: null })).toBe(false);
    expect(ok({ change: 'severity_raised', previousSeverity: 'high' })).toBe(false);
    expect(ok({ change: 'severity_raised', previousSeverity: 'critical' })).toBe(false);
    expect(ok({ change: 'member_milestone', previousSeverity: null })).toBe(true);
    expect(ok({ change: 'member_milestone', previousSeverity: 'medium' })).toBe(false);
    expect(ok({ change: 'reactivated', previousSeverity: null })).toBe(true);
  });

  it('reports a reactivated campaign as active', () => {
    expect(ok({ change: 'reactivated', previousSeverity: null, status: 'dormant' })).toBe(false);
    expect(ok({ change: 'unknown', previousSeverity: null })).toBe(false);
  });
});
