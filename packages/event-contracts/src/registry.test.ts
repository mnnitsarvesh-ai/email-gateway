import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { parseEvent } from './envelope';
import { EventTypes } from './events';
import { EXAMPLE_EVENT_PAYLOADS } from './examples';
import {
  EVENT_REGISTRY,
  type EventDefinition,
  eventDefinition,
  isRegisteredEventType,
  isReservedEventType,
  type RegisteredEventType,
  RESERVED_EVENT_TYPES,
  schemaVersionOf,
} from './registry';
import { EXCHANGE_NAMES } from './topology';

describe('EVENT_REGISTRY', () => {
  it('registers exactly the EventTypes values, keyed by their own type', () => {
    expect(Object.keys(EVENT_REGISTRY).sort()).toEqual(Object.values(EventTypes).sort());
    for (const [type, definition] of Object.entries(EVENT_REGISTRY)) {
      expect(definition.type).toBe(type);
      expect(definition.version).toBe(schemaVersionOf(type));
    }
  });

  it('maps each type to the exchange and aggregate of design Q1', () => {
    const table = Object.fromEntries(
      Object.values(EVENT_REGISTRY).map((d) => [d.type, [d.exchange, d.aggregateType]]),
    );
    expect(table).toEqual({
      'mail.message.received.v1': ['email.ingestion', 'message'],
      'mail.message.parsed.v1': ['email.ingestion', 'message'],
      'mail.message.parse_failed.v1': ['email.ingestion', 'message'],
      'mail.message.state_changed.v1': ['email.events', 'message'],
      'mail.message.rescan_requested.v1': ['email.security', 'message'],
      'mail.message.scanned.v1': ['email.security', 'message'],
      'mail.policy.decided.v1': ['email.policy', 'message'],
      'mail.delivery.approved.v1': ['email.delivery', 'message'],
      'mail.delivery.status_changed.v1': ['email.delivery', 'message'],
      'domain.status.changed.v1': ['email.events', 'domain'],
      'domain.routing.changed.v1': ['email.events', 'domain'],
      // Step 4.2 A2: the sandbox submission is its own aggregate.
      'mail.attachment.sandbox_requested.v1': ['email.security', 'attachment'],
      // Step 4.3 U2: the three URL events (aggregate message).
      'mail.url.inspection_requested.v1': ['email.security', 'message'],
      'mail.url.inspection_completed.v1': ['email.security', 'message'],
      'mail.url.clicked.v1': ['email.security', 'message'],
      // Step 4.4 B2: the second-stage trigger of a scan round.
      'mail.message.scan_stage_ready.v1': ['email.security', 'message'],
      // Step 4.5 D14: the DLP incident of a scan round.
      'mail.message.dlp_incident.v1': ['email.security', 'message'],
      // Step 4.6 X11: the sandbox task and result (aggregate sandbox_analysis) and the
      // submission's completion (aggregate attachment, like sandbox_requested).
      'mail.sandbox.task_requested.v1': ['email.security', 'sandbox_analysis'],
      'mail.sandbox.task_completed.v1': ['email.security', 'sandbox_analysis'],
      'mail.attachment.sandbox_completed.v1': ['email.security', 'attachment'],
      // Step 5.2 P15: the policy decision (redefined), its archive request (to email.archive)
      // and its notification request.
      'mail.message.archive_requested.v1': ['email.archive', 'message'],
      'mail.policy.notification_requested.v1': ['email.policy', 'message'],
      // Step 5.3 Q27: the release request (aggregate message) and the quarantine notification
      // (aggregate quarantine: the organization).
      'mail.quarantine.release_requested.v1': ['email.policy', 'message'],
      'mail.quarantine.notification_requested.v1': ['email.policy', 'quarantine'],
      // Step 6.2 §4.1: DNS record transitions (aggregate domain) and security alert requests
      // (aggregate organization).
      'domain.dns.records_changed.v1': ['email.events', 'domain'],
      'notification.alert_requested.v1': ['email.policy', 'organization'],
      // Step 8.4 D2: the four ATO sources on email.events, the outputs and the shared incident
      // events on email.security, each with its own aggregate type.
      'auth.login.recorded.v1': ['email.events', 'login'],
      'auth.account.changed.v1': ['email.events', 'audit'],
      'smtp.auth.recorded.v1': ['email.events', 'smtp_telemetry'],
      'smtp.submission.recorded.v1': ['email.events', 'smtp_telemetry'],
      'ato.account.risk.updated.v1': ['email.security', 'ato_account'],
      'security.incident.created.v1': ['email.security', 'security_incident'],
      'security.incident.updated.v1': ['email.security', 'security_incident'],
      'ato.response.requested.v1': ['email.security', 'ato_response'],
      'ato.response.completed.v1': ['email.security', 'ato_response'],
      'ato.restriction.changed.v1': ['email.security', 'ato_restriction'],
      'ato.notification.requested.v1': ['email.security', 'ato_notification'],
      // Step 8.2 §4.2: provider connection health transitions (aggregate provider_connection).
      'integration.connection.health_changed.v1': ['email.events', 'provider_connection'],
      // Step AI-R D8: confirmed assistant report emails (aggregate assistant_report_delivery).
      'assistant.report.email_requested.v1': ['email.policy', 'assistant_report_delivery'],
      // Step AI-6 D5: asynchronous assistant report jobs (aggregate assistant_report_job).
      'assistant.report.generate_requested.v1': ['email.policy', 'assistant_report_job'],
      // Step API-1 D8: the detect-mode scan of a non-gateway copy (exchange of scanned.v1).
      'mail.message.copy_scanned.v1': ['email.security', 'message'],
      // Step API-3 C2.1: late sandbox / URL verdicts (exchange of copy_scanned.v1).
      'mail.threat.late_signal.v1': ['email.security', 'message'],
      // Step API-3 C12: reporter feedback (aggregate organization, exchange of quarantine
      // notifications).
      'mail.report.feedback_requested.v1': ['email.policy', 'organization'],
      // Step API-4 A8: API-mode copy detections (exchange of copy_scanned.v1).
      'mail.message.copy_detected.v1': ['email.security', 'message'],
      // Step ATP-5 C6: tenant campaign events (aggregate campaign).
      'mail.campaign.detected.v1': ['email.security', 'campaign'],
      'mail.campaign.updated.v1': ['email.security', 'campaign'],
    });
    for (const definition of Object.values(EVENT_REGISTRY)) {
      expect(EXCHANGE_NAMES).toContain(definition.exchange);
    }
  });

  it('parses a valid example payload of every type through its schema in an envelope', () => {
    const definitions: EventDefinition[] = Object.values(EVENT_REGISTRY);
    for (const definition of definitions) {
      const payload = EXAMPLE_EVENT_PAYLOADS[definition.type as RegisteredEventType];
      const event = parseEvent(
        {
          eventId: randomUUID(),
          eventType: definition.type,
          occurredAt: '2026-11-01T10:15:30.123Z',
          correlationId: 'corr-12345678',
          organizationId: '42',
          payload,
        },
        definition.schema,
      );
      expect(event.payload, definition.type).toEqual(payload);
    }
  });

  it('rejects an invalid payload with the registered schema', () => {
    const schema = EVENT_REGISTRY['mail.message.received.v1'].schema;
    expect(schema.safeParse({ messageId: '1' }).success).toBe(false);
  });
});

describe('reserved event types', () => {
  it('is empty since step 4.2 registered mail.attachment.sandbox_requested.v1 (A2)', () => {
    expect(RESERVED_EVENT_TYPES).toEqual({});
    expect(Object.isFrozen(RESERVED_EVENT_TYPES)).toBe(true);
    const type = 'mail.attachment.sandbox_requested.v1';
    expect(isReservedEventType(type)).toBe(false);
    expect(isRegisteredEventType(type)).toBe(true);
    expect(eventDefinition(type)).toMatchObject({
      type,
      version: 1,
      exchange: 'email.security',
      aggregateType: 'attachment',
    });
    for (const name of ['toString', '__proto__', 'constructor']) {
      expect(isReservedEventType(name)).toBe(false);
    }
  });
});

describe('eventDefinition', () => {
  it('returns the registered definition and undefined for unknown types', () => {
    expect(eventDefinition('mail.delivery.approved.v1')?.exchange).toBe('email.delivery');
    expect(eventDefinition('mail.delivery.approved.v2')).toBeUndefined();
    expect(eventDefinition('toString')).toBeUndefined();
    expect(eventDefinition('__proto__')).toBeUndefined();
  });
});

describe('schemaVersionOf', () => {
  it('returns N of .vN', () => {
    expect(schemaVersionOf('mail.message.received.v1')).toBe(1);
    expect(schemaVersionOf('mail.delivery.status_changed.v12')).toBe(12);
  });

  it('throws on malformed types', () => {
    for (const type of [
      '',
      'mail.received',
      'mail.message.received',
      'mail.message.received.v',
      'mail.message.received.v0',
      'mail.message.received.v01',
      'mail.message.received.V1',
      'v1',
      'Mail.message.received.v1',
      'mail.message.received.v1.extra',
    ]) {
      expect(() => schemaVersionOf(type), type).toThrow('Malformed event type');
    }
  });
});
