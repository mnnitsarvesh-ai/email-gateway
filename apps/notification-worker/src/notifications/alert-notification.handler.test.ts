import { NonRetryableError } from '@email-gateway/common';
import type { EventEnvelope, NotificationAlertRequestedV1 } from '@email-gateway/event-contracts';
import {
  buildEnvelope,
  resolveNotificationSettings,
  WEBHOOK_EXAMPLE_DATA,
} from '@email-gateway/webhooks';
import { describe, expect, it, vi } from 'vitest';
import { AlertNotificationHandler } from './alert-notification.handler';
import type { AlertRemediationPolicy, StoredAlertEvent } from './alert-reads';
import type { NoticeMail, NoticeMailer } from './mailer';
import { NoticeSendError } from './mailer';
import type { NotificationMetrics } from './notification-metrics';
import { PreferenceFilter } from './preference-filter';

const logger = { child: () => logger, info: vi.fn(), warn: vi.fn() } as never;
const ORG_PUBLIC = '0192f0c4-0000-7000-8000-00000000a001';
const EVENT_ID = '0190f0f0-0000-7000-8000-00000000e301';
const SOURCE_EVENT = '0190f0f0-0000-7000-8000-00000000e300';
const MESSAGE_PUBLIC = WEBHOOK_EXAMPLE_DATA['email.threat.detected'].message.id;
const DOMAIN_PUBLIC = WEBHOOK_EXAMPLE_DATA['domain.dns.failed'].domain.id;
const SUBSCRIPTION = '0192f0c4-aaaa-7bbb-8ccc-000000000001';
const CONNECTION = WEBHOOK_EXAMPLE_DATA['integration.health_changed'].connection.id;
const RECEIVED = '2026-11-13T09:14:02.481Z';
const INTAKE_SOURCE = '0192f0c4-bbbb-7ccc-8ddd-000000000086';
const API_CONNECTION = '0192f0c4-cccc-7ddd-8eee-0000000000a1';
const CLAWBACK = '0192f0c4-dddd-7eee-8fff-0000000000c1';
const REMEDIATION_POLICY = '0192f0c4-eeee-7fff-8000-0000000000d1';
const WINDOW = { from: '2026-11-13T09:00:00.000Z', to: '2026-11-13T10:00:00.000Z' };
const INCIDENT = '0192f0c4-ffff-7000-8111-0000000000e1';
const INCIDENT_MESSAGE = '0192f0c4-ffff-7000-8111-0000000000e2';

let preferenceRows: Array<{ organizationId: bigint; userId: bigint; preferences: unknown }> = [];
const tx = {
  notificationUserPreference: {
    findMany: vi.fn((args: { where: { organizationId: bigint; userId: { in: bigint[] } } }) =>
      Promise.resolve(
        preferenceRows.filter(
          (r) =>
            r.organizationId === args.where.organizationId &&
            args.where.userId.in.includes(r.userId),
        ),
      ),
    ),
  },
} as never;

function alert(
  kind: NotificationAlertRequestedV1['kind'],
  over: Partial<NotificationAlertRequestedV1> = {},
): EventEnvelope<NotificationAlertRequestedV1> {
  const refs: NotificationAlertRequestedV1['refs'] =
    kind === 'threat_detected'
      ? { webhookEventId: threatStored().eventId, messageId: '501', receivedAt: RECEIVED }
      : kind === 'security_incident'
        ? { webhookEventId: incidentStored().eventId, incidentId: INCIDENT }
        : kind === 'dlp_detected'
          ? {
              webhookEventId: mailboxStored('mailbox.dlp.detected').eventId,
              messageId: '501',
              receivedAt: RECEIVED,
            }
          : kind === 'api_mode_detect_only_ended'
            ? { remediationPolicyId: REMEDIATION_POLICY }
            : kind === 'domain_dns_failed'
              ? { webhookEventId: dnsStored().eventId, domainId: '31' }
              : kind === 'integration_unhealthy'
                ? { webhookEventId: integrationStored().eventId, connectionId: CONNECTION }
                : kind === 'journal_intake_silent'
                  ? { intakeSourceId: INTAKE_SOURCE }
                  : kind === 'api_mode_unhealthy'
                    ? { apiModeConnectionId: API_CONNECTION }
                    : kind === 'api_mode_purge_approval'
                      ? { clawbackId: CLAWBACK }
                      : kind === 'api_mode_report_received'
                        ? {}
                        : { subscriptionId: SUBSCRIPTION };
  return {
    eventId: EVENT_ID,
    eventType: 'notification.alert_requested.v1',
    occurredAt: '2026-11-13T09:14:03.000Z',
    correlationId: 'corr-12345678',
    organizationId: '7',
    payload: {
      kind,
      severity:
        kind === 'webhook_disabled' ||
        kind === 'journal_intake_silent' ||
        kind === 'api_mode_unhealthy' ||
        kind === 'api_mode_purge_approval' ||
        kind === 'api_mode_report_received'
          ? 'medium'
          : 'high',
      refs,
      window: WINDOW,
      counts: { suppressedBefore: 3 },
      requestedAt: '2026-11-13T09:14:03.000Z',
      ...over,
    },
  };
}

function threatStored(): StoredAlertEvent {
  const built = buildEnvelope({
    type: 'email.threat.detected',
    occurredAt: '2026-11-13T09:14:03.000Z',
    organizationPublicId: ORG_PUBLIC,
    sourceEventId: SOURCE_EVENT,
    data: WEBHOOK_EXAMPLE_DATA['email.threat.detected'],
  });
  return {
    eventId: built.envelope.id,
    eventType: 'email.threat.detected',
    occurredAt: new Date('2026-11-13T09:14:03.000Z'),
    severity: 'high',
    messageId: 501n,
    messageReceivedAt: new Date(RECEIVED),
    domainId: null,
    envelope: built.envelope,
  };
}

/** A stored API-mode detection (step API-4 A9.1) of the same message as the threat example. */
function mailboxStored(
  type: 'mailbox.threat.detected' | 'mailbox.dlp.detected',
  data: Record<string, unknown> = {},
): StoredAlertEvent {
  const example = WEBHOOK_EXAMPLE_DATA[type] as Record<string, unknown>;
  const built = buildEnvelope({
    type,
    occurredAt: '2026-11-13T09:14:03.000Z',
    organizationPublicId: ORG_PUBLIC,
    sourceEventId: SOURCE_EVENT,
    data: {
      ...example,
      message: WEBHOOK_EXAMPLE_DATA['email.threat.detected'].message,
      ...data,
    } as never,
  });
  return {
    eventId: built.envelope.id,
    eventType: type,
    occurredAt: new Date('2026-11-13T09:14:03.000Z'),
    severity: 'high',
    messageId: 501n,
    messageReceivedAt: new Date(RECEIVED),
    domainId: null,
    envelope: built.envelope,
  };
}

/** A stored `security.incident.created` of an email_threat incident (step ATP-4 A9). */
function incidentStored(category = 'email_threat'): StoredAlertEvent {
  const built = buildEnvelope({
    type: 'security.incident.created',
    occurredAt: '2026-11-13T09:14:03.000Z',
    organizationPublicId: ORG_PUBLIC,
    sourceEventId: SOURCE_EVENT,
    data: {
      incident: {
        id: INCIDENT,
        category,
        status: 'open',
        severity: 'critical',
        origin: 'policy',
        detectedAt: '2026-11-13T09:14:02.000Z',
        reasonCodes: ['url.feed_malicious', 'bec.sender.ti_malicious'],
      },
      subject: { type: 'message', id: INCIDENT_MESSAGE },
    } as never,
  });
  return {
    eventId: built.envelope.id,
    eventType: 'security.incident.created',
    occurredAt: new Date('2026-11-13T09:14:03.000Z'),
    severity: 'high',
    messageId: null,
    messageReceivedAt: null,
    domainId: null,
    envelope: built.envelope,
  };
}

function dnsStored(): StoredAlertEvent {
  const built = buildEnvelope({
    type: 'domain.dns.failed',
    occurredAt: '2026-11-13T09:05:00.000Z',
    organizationPublicId: ORG_PUBLIC,
    sourceEventId: SOURCE_EVENT,
    data: WEBHOOK_EXAMPLE_DATA['domain.dns.failed'],
  });
  return {
    eventId: built.envelope.id,
    eventType: 'domain.dns.failed',
    occurredAt: new Date('2026-11-13T09:05:00.000Z'),
    severity: 'high',
    messageId: null,
    messageReceivedAt: null,
    domainId: 31n,
    envelope: built.envelope,
  };
}

function integrationStored(): StoredAlertEvent {
  const built = buildEnvelope({
    type: 'integration.health_changed',
    occurredAt: '2026-11-13T09:30:00.000Z',
    organizationPublicId: ORG_PUBLIC,
    sourceEventId: SOURCE_EVENT,
    data: WEBHOOK_EXAMPLE_DATA['integration.health_changed'],
  });
  return {
    eventId: built.envelope.id,
    eventType: 'integration.health_changed',
    occurredAt: new Date('2026-11-13T09:30:00.000Z'),
    severity: 'high',
    messageId: null,
    messageReceivedAt: null,
    domainId: null,
    envelope: built.envelope,
  };
}

interface SetupOptions {
  configured?: boolean;
  fail?: boolean;
  settings?: unknown;
  contact?: string | null;
  holders?: Record<string, Array<{ id: bigint; email: string }>>;
  maxRecipients?: number;
  /** `email_messages.ingest_source` of message 501 (null = purged). */
  ingestSource?: 'gateway' | 'journal_intake' | 'mailbox_api' | null;
  /** Extra stored public events the reads return. */
  stored?: StoredAlertEvent[];
  /** The remediation policy row of the detect-only alert. */
  policy?: Partial<AlertRemediationPolicy> | null;
  simulated?: { count: number; capped: boolean };
  /** The incident row of the security_incident alert (null = purged). */
  incident?: { category?: string; status?: string } | null;
}

const HOLDERS: Record<string, Array<{ id: bigint; email: string }>> = {
  'quarantine:approve': [
    { id: 11n, email: 'ann@acme.example' },
    { id: 12n, email: 'bob@acme.example' },
  ],
  'domain:manage': [{ id: 13n, email: 'dom@acme.example' }],
  'webhook:manage': [{ id: 14n, email: 'hook@acme.example' }],
  'integration:read': [{ id: 15n, email: 'ops@acme.example' }],
  'journal:manage': [{ id: 16n, email: 'it@acme.example' }],
  'remediation:read': [
    { id: 17n, email: 'analyst@acme.example' },
    { id: 18n, email: 'optout@acme.example' },
  ],
  'remediation:purge': [{ id: 19n, email: 'approver@acme.example' }],
  'remediation:write': [{ id: 20n, email: 'triage@acme.example' }],
  'dlp:read': [
    { id: 21n, email: 'dlp@acme.example' },
    { id: 22n, email: 'dlp-optout@acme.example' },
  ],
  'threat_incidents:manage': [
    { id: 23n, email: 'soc@acme.example' },
    { id: 24n, email: 'soc-optout@acme.example' },
  ],
};

function setup(options: SetupOptions = {}) {
  const sent: NoticeMail[] = [];
  const mailer: NoticeMailer = {
    configured: options.configured ?? true,
    from: options.configured === false ? null : 'Gateway <no-reply@gw.example>',
    send: vi.fn((mail: NoticeMail) =>
      options.fail
        ? Promise.reject(new NoticeSendError(451))
        : (sent.push(mail), Promise.resolve()),
    ),
    close: () => undefined,
  };
  const holders = options.holders ?? HOLDERS;
  const reads = {
    organization: vi.fn(() =>
      Promise.resolve({
        id: 7n,
        publicId: ORG_PUBLIC,
        name: 'Acme',
        notificationEmail: options.contact === undefined ? 'SecOps@Acme.example' : options.contact,
      }),
    ),
    settings: vi.fn(() =>
      Promise.resolve({ settings: resolve(options.settings), invalidStored: false }),
    ),
    holders: vi.fn(
      (_tx: unknown, _org: bigint, permission: string, take: number, afterId: bigint | null) =>
        Promise.resolve(
          (holders[permission] ?? [])
            .filter((h) => afterId === null || h.id > afterId)
            .slice(0, take),
        ),
    ),
    windowEventCount: vi.fn(() => Promise.resolve(5)),
    webhookEvent: vi.fn((_tx: unknown, _org: bigint, eventId: string) => {
      const stored = [
        threatStored(),
        dnsStored(),
        integrationStored(),
        mailboxStored('mailbox.dlp.detected'),
        incidentStored(),
        ...(options.stored ?? []),
      ];
      return Promise.resolve(stored.find((e) => e.eventId === eventId) ?? null);
    }),
    securityIncident: vi.fn((_tx: unknown, _org: bigint, publicId: string) =>
      Promise.resolve(
        publicId === INCIDENT && options.incident !== null
          ? {
              publicId: INCIDENT,
              category: options.incident?.category ?? 'email_threat',
              severity: 'critical',
              origin: 'policy',
              status: options.incident?.status ?? 'investigating',
              reasonCodes: ['url.feed_malicious', 'bec.sender.ti_malicious'],
              detectedAt: new Date('2026-11-13T09:14:02.000Z'),
            }
          : null,
      ),
    ),
    messageIngestSource: vi.fn(() =>
      Promise.resolve(options.ingestSource === undefined ? 'gateway' : options.ingestSource),
    ),
    remediationPolicy: vi.fn((_tx: unknown, _org: bigint, publicId: string) =>
      Promise.resolve(
        publicId === REMEDIATION_POLICY && options.policy !== null
          ? {
              publicId: REMEDIATION_POLICY,
              domainId: null,
              domainName: null,
              mode: 'detect_only',
              detectOnlyUntil: new Date('2026-11-13T09:00:00.000Z'),
              detectOnlyThen: 'remind' as const,
              detectOnlyStartedAt: new Date('2026-11-06T09:00:00.000Z'),
              detectOnlyNotifiedAt: new Date('2026-11-13T09:00:05.000Z'),
              ...options.policy,
            }
          : null,
      ),
    ),
    simulatedActions: vi.fn(() =>
      Promise.resolve(options.simulated ?? { count: 37, capped: false }),
    ),
    messageIdentity: vi.fn(() =>
      Promise.resolve({ publicId: MESSAGE_PUBLIC, receivedAt: new Date(RECEIVED) }),
    ),
    domain: vi.fn(() =>
      Promise.resolve({ id: 31n, publicId: DOMAIN_PUBLIC, name: 'acme.example', status: 'active' }),
    ),
    failingRecordPurposes: vi.fn(() => Promise.resolve(['spf'])),
    subscription: vi.fn(() =>
      Promise.resolve({
        publicId: SUBSCRIPTION,
        name: 'SIEM feed',
        status: 'disabled',
        consecutiveFailures: 50,
        failingSince: new Date('2026-11-12T09:00:00.000Z'),
        disabledAt: new Date('2026-11-13T09:00:00.000Z'),
        disabledReason: 'sustained_failure',
      }),
    ),
    intakeSource: vi.fn((_tx: unknown, _org: bigint, publicId: string) =>
      Promise.resolve(
        publicId === INTAKE_SOURCE
          ? {
              publicId: INTAKE_SOURCE,
              displayName: 'Contoso journal',
              kind: 'microsoft_365_journal',
              healthStatus: 'silent',
              lastAcceptedAt: new Date('2026-11-13T05:00:00.000Z'),
              silenceAlertMinutes: 240,
            }
          : null,
      ),
    ),
    apiModeConnection: vi.fn((_tx: unknown, _org: bigint, publicId: string) =>
      Promise.resolve(
        publicId === API_CONNECTION
          ? {
              publicId: API_CONNECTION,
              provider: 'microsoft_365',
              healthStatus: 'degraded',
              displayName: 'Contoso tenant',
              failingChecks: ['coverage.percent', 'lag.p95_1h'],
            }
          : null,
      ),
    ),
    clawback: vi.fn((_tx: unknown, _org: bigint, publicId: string) =>
      Promise.resolve(
        publicId === CLAWBACK
          ? {
              publicId: CLAWBACK,
              trigger: 'admin',
              status: 'pending_approval',
              action: 'move_quarantine',
              mailboxesEligible: 120,
              targetsEligible: 131,
              approvalStatus: 'pending',
              approvalReasons: ['mailbox_threshold'],
              approvalExpiresAt: new Date('2026-11-16T09:14:03.000Z'),
            }
          : null,
      ),
    ),
    reportCounts: vi.fn(() =>
      Promise.resolve({
        pendingTriage: 4,
        inReview: 1,
        receivedInWindow: 3,
        oldestPendingAt: '2026-11-13T07:30:00.000Z',
      }),
    ),
    providerConnection: vi.fn(
      (_tx: unknown, _org: bigint, publicId: string) =>
        Promise.resolve(
          publicId === CONNECTION
            ? {
                publicId: CONNECTION,
                displayName: 'Contoso tenant',
                provider: 'microsoft_365',
                healthStatus: 'critical',
              }
            : null,
        ) as Promise<{
          publicId: string;
          displayName: string;
          provider: string;
          healthStatus: string;
        } | null>,
    ),
  };
  const counts: Array<Record<string, string>> = [];
  const suppressed: Array<[Record<string, string>, number | undefined]> = [];
  const metrics = {
    alertMessages: { inc: (labels: Record<string, string>) => counts.push(labels) },
    alertsSuppressed: {
      inc: (labels: Record<string, string>, n?: number) => suppressed.push([labels, n]),
    },
    sendDuration: { startTimer: () => () => 0 },
  } as unknown as NotificationMetrics;
  preferenceRows = [];
  const handler = new AlertNotificationHandler(
    reads,
    mailer,
    metrics,
    logger,
    { maxRecipients: options.maxRecipients ?? 50, portalUrl: 'https://portal.example' },
    new PreferenceFilter(metrics),
  );
  return { handler, reads, sent, counts, suppressed };
}

// resolveNotificationSettings is pure; the reads fake returns it like the real reads do.
const resolve = (stored: unknown) => resolveNotificationSettings(stored ?? null).settings;

describe('AlertNotificationHandler journal_intake_silent (step 8.6 D9)', () => {
  it('silent (medium): journal:manage holders + contact, source name and kind, intake link, no address', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('journal_intake_silent'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'journal:manage', 50, null);
    expect(s.reads.intakeSource).toHaveBeenCalledWith(tx, 7n, INTAKE_SOURCE);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['it@acme.example', 'secops@acme.example']);
    expect(mail.subject).toBe(
      '[Email Gateway] Security alert (medium): journal intake source needs attention',
    );
    expect(mail.text).toContain('Alert: Journal intake source silent or failing');
    expect(mail.text).toContain(`Journal intake source: Contoso journal (${INTAKE_SOURCE})`);
    expect(mail.text).toContain('Source kind: Microsoft 365 journaling');
    expect(mail.text).toContain('Problem: silent.');
    expect(mail.text).toContain('(240 minutes)');
    expect(mail.text).toContain('Health now: silent');
    expect(mail.text).toContain('Last accepted message: 2026-11-13T05:00:00.000Z');
    expect(mail.text).toContain(
      `Details: https://portal.example/settings/journaling/intake/${INTAKE_SOURCE}`,
    );
    expect(mail.text).not.toContain('@');
    expect(mail.text).not.toContain('journal-');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'journal_intake_silent',
      INTAKE_SOURCE,
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'journal_intake_silent', result: 'sent' }]);
  });

  it('failing (high): the failing text', async () => {
    const s = setup();
    await s.handler.handle(alert('journal_intake_silent', { severity: 'high' }), tx);
    expect(s.sent[0]!.subject).toContain('(high)');
    expect(s.sent[0]!.text).toContain('Problem: failing.');
    expect(s.sent[0]!.text).not.toContain('Problem: silent.');
  });

  it('is sent even when every tenant-configurable alert kind is switched off', async () => {
    const s = setup({
      settings: {
        alerts: {
          threatDetected: { enabled: false },
          domainDnsFailed: { enabled: false },
          webhookDisabled: { enabled: false },
        },
      },
    });
    expect(await s.handler.handle(alert('journal_intake_silent'), tx)).toBe('sent');
  });

  it('a missing or foreign source dead-letters; no mail', async () => {
    const s = setup();
    await expect(
      s.handler.handle(alert('journal_intake_silent', { refs: {} }), tx),
    ).rejects.toThrow('alert_refs_missing');
    await expect(
      s.handler.handle(
        alert('journal_intake_silent', {
          refs: { intakeSourceId: '0192f0c4-bbbb-7ccc-8ddd-000000000099' },
        }),
        tx,
      ),
    ).rejects.toThrow('intake_source_not_found');
    expect(s.sent).toEqual([]);
    expect(s.counts).toEqual([
      { kind: 'journal_intake_silent', result: 'failed' },
      { kind: 'journal_intake_silent', result: 'failed' },
    ]);
  });

  it('no journal:manage holder and no contact: no_recipients', async () => {
    const s = setup({ holders: {}, contact: null });
    expect(await s.handler.handle(alert('journal_intake_silent'), tx)).toBe('no_recipients');
  });
});

describe('AlertNotificationHandler api_mode_unhealthy (step API-1 D11.3)', () => {
  it('degraded (medium): remediation:read holders + contact, provider, checks, api-mode link, no address', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('api_mode_unhealthy'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'remediation:read', 50, null);
    expect(s.reads.apiModeConnection).toHaveBeenCalledWith(tx, 7n, API_CONNECTION);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual([
      'analyst@acme.example',
      'optout@acme.example',
      'secops@acme.example',
    ]);
    expect(mail.subject).toBe(
      '[Email Gateway] Security alert (medium): API-mode protection needs attention',
    );
    expect(mail.text).toContain('Alert: API-mode protection connection degraded or failing');
    expect(mail.text).toContain('Provider: Microsoft 365');
    expect(mail.text).toContain(`Connection: Contoso tenant (${API_CONNECTION})`);
    expect(mail.text).toContain('Problem: degraded.');
    expect(mail.text).toContain('Health now: degraded');
    expect(mail.text).toContain('- Mailbox coverage (coverage.percent)');
    expect(mail.text).toContain('- Detection lag (p95, last hour) (lag.p95_1h)');
    expect(mail.text).toContain(
      `Details: https://portal.example/api-mode?connection=${API_CONNECTION}`,
    );
    expect(mail.text).not.toContain('@');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'api_mode_unhealthy',
      API_CONNECTION,
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'api_mode_unhealthy', result: 'sent' }]);
  });

  it('failing (high): the failing text', async () => {
    const s = setup();
    await s.handler.handle(alert('api_mode_unhealthy', { severity: 'high' }), tx);
    expect(s.sent[0]!.subject).toContain('(high)');
    expect(s.sent[0]!.text).toContain('Problem: failing.');
  });

  it('is sent even when every tenant-configurable alert kind is switched off', async () => {
    const s = setup({
      settings: {
        alerts: {
          threatDetected: { enabled: false },
          domainDnsFailed: { enabled: false },
          webhookDisabled: { enabled: false },
        },
      },
      contact: null,
    });
    expect(await s.handler.handle(alert('api_mode_unhealthy'), tx)).toBe('sent');
  });

  it('recipients pass the preference filter with the kind api_mode_unhealthy', async () => {
    const s = setup({ contact: null });
    // An opt-out of another kind never removes a recipient of this one.
    preferenceRows = [
      { organizationId: 7n, userId: 18n, preferences: { optOut: ['integration_unhealthy'] } },
    ];
    await s.handler.handle(alert('api_mode_unhealthy'), tx);
    expect(s.sent[0]!.recipients).toEqual(['analyst@acme.example', 'optout@acme.example']);
    // The shared preference vocabulary (`@email-gateway/webhooks` PREFERENCE_KINDS) does not list
    // `api_mode_unhealthy` yet: a document naming it does not validate and opts out of nothing
    // (logged), exactly as for journal_intake_silent, until the vocabulary gains the kind.
    const t = setup({ contact: null });
    preferenceRows = [
      { organizationId: 7n, userId: 18n, preferences: { optOut: ['api_mode_unhealthy'] } },
    ];
    await t.handler.handle(alert('api_mode_unhealthy'), tx);
    expect(t.sent[0]!.recipients).toEqual(['analyst@acme.example', 'optout@acme.example']);
  });

  it('a missing or foreign connection dead-letters; no mail', async () => {
    const s = setup();
    await expect(s.handler.handle(alert('api_mode_unhealthy', { refs: {} }), tx)).rejects.toThrow(
      'alert_refs_missing',
    );
    await expect(
      s.handler.handle(
        alert('api_mode_unhealthy', {
          refs: { apiModeConnectionId: '0192f0c4-cccc-7ddd-8eee-0000000000ff' },
        }),
        tx,
      ),
    ).rejects.toThrow('api_mode_connection_not_found');
    expect(s.sent).toEqual([]);
  });

  it('no remediation:read holder and no contact: no_recipients', async () => {
    const s = setup({ holders: {}, contact: null });
    expect(await s.handler.handle(alert('api_mode_unhealthy'), tx)).toBe('no_recipients');
  });
});

describe('AlertNotificationHandler api_mode_purge_approval (step API-3 C6)', () => {
  it('remediation:purge holders + contact, clawback facts, purge link, no address or subject', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('api_mode_purge_approval'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'remediation:purge', 50, null);
    expect(s.reads.clawback).toHaveBeenCalledWith(tx, 7n, CLAWBACK);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['approver@acme.example', 'secops@acme.example']);
    expect(mail.subject).toBe(
      '[Email Gateway] Security alert (medium): clawback approval requested',
    );
    expect(mail.text).toContain('A security alert was raised for Acme.');
    expect(mail.text).toContain('Alert: API-mode clawback needs a second approver');
    expect(mail.text).toContain(`Clawback: ${CLAWBACK}`);
    expect(mail.text).toContain('Trigger: administrator search');
    expect(mail.text).toContain('Status now: pending_approval');
    expect(mail.text).toContain('Requested action: move_quarantine');
    expect(mail.text).toContain('Eligible mailboxes: 120 (131 message copies)');
    expect(mail.text).toContain(
      'Approval needed because: more mailboxes than the approval threshold',
    );
    expect(mail.text).toContain('Approval status: pending');
    expect(mail.text).toContain('Approval expires: 2026-11-16T09:14:03.000Z');
    expect(mail.text).toContain(
      `Review: https://portal.example/api-mode?tab=purge&clawback=${CLAWBACK}`,
    );
    expect(mail.text).not.toContain('@');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'api_mode_purge_approval',
      CLAWBACK,
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'api_mode_purge_approval', result: 'sent' }]);
  });

  it('is sent even when every tenant-configurable alert kind is switched off', async () => {
    const s = setup({
      settings: {
        alerts: {
          threatDetected: { enabled: false },
          domainDnsFailed: { enabled: false },
          webhookDisabled: { enabled: false },
        },
      },
      contact: null,
    });
    expect(await s.handler.handle(alert('api_mode_purge_approval'), tx)).toBe('sent');
    expect(s.sent[0]!.recipients).toEqual(['approver@acme.example']);
  });

  it('a missing or foreign clawback dead-letters; no mail', async () => {
    const s = setup();
    await expect(
      s.handler.handle(alert('api_mode_purge_approval', { refs: {} }), tx),
    ).rejects.toThrow('alert_refs_missing');
    await expect(
      s.handler.handle(
        alert('api_mode_purge_approval', {
          refs: { clawbackId: '0192f0c4-dddd-7eee-8fff-0000000000ff' },
        }),
        tx,
      ),
    ).rejects.toThrow('clawback_not_found');
    expect(s.sent).toEqual([]);
  });

  it('no remediation:purge holder and no contact: no_recipients', async () => {
    const s = setup({
      holders: { 'remediation:read': HOLDERS['remediation:read']! },
      contact: null,
    });
    expect(await s.handler.handle(alert('api_mode_purge_approval'), tx)).toBe('no_recipients');
  });
});

describe('AlertNotificationHandler api_mode_report_received (step API-3 C13)', () => {
  it('remediation:write holders + contact, report counts, reports link, no address', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('api_mode_report_received'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'remediation:write', 50, null);
    expect(s.reads.reportCounts).toHaveBeenCalledWith(tx, 7n, new Date(WINDOW.from));
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['triage@acme.example', 'secops@acme.example']);
    expect(mail.subject).toBe(
      '[Email Gateway] Security alert (medium): reported messages need triage',
    );
    expect(mail.text).toContain('Alert: API-mode user reports waiting for triage');
    expect(mail.text).toContain('Reports waiting for triage: 4');
    expect(mail.text).toContain('Reports in review: 1');
    expect(mail.text).toContain('Reports received in this window: 3');
    expect(mail.text).toContain('Oldest report waiting since: 2026-11-13T07:30:00.000Z');
    expect(mail.text).toContain('Review: https://portal.example/api-mode?tab=reports');
    expect(mail.text).not.toContain('@');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'api_mode_report_received',
      '-',
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'api_mode_report_received', result: 'sent' }]);
  });

  it('no remediation:write holder and no contact: no_recipients', async () => {
    const s = setup({ holders: {}, contact: null });
    expect(await s.handler.handle(alert('api_mode_report_received'), tx)).toBe('no_recipients');
  });
});

describe('AlertNotificationHandler (step 6.2 N3, N4)', () => {
  it('integration_unhealthy (step 8.2 D12): integration:read holders, check titles, health link', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('integration_unhealthy'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'integration:read', 50, null);
    expect(s.reads.providerConnection).toHaveBeenCalledWith(tx, 7n, CONNECTION);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['ops@acme.example', 'secops@acme.example']);
    expect(mail.subject).toBe(
      '[Email Gateway] Security alert (high): mail platform connection unhealthy',
    );
    expect(mail.text).toContain('Provider: Microsoft 365');
    expect(mail.text).toContain(`Connection: Contoso tenant (${CONNECTION})`);
    expect(mail.text).toContain('Health: healthy -> critical at 2026-11-13T09:30:00.000Z');
    expect(mail.text).toContain(
      '- Linked domains are verified in the provider tenant (domains.provider_verified)',
    );
    expect(mail.text).toContain(
      '- No mail loops for linked domains in the last 24 hours (routing.loops)',
    );
    expect(mail.text).toContain(
      `https://portal.example/integrations/providers/${CONNECTION}?tab=health`,
    );
    expect(mail.text).not.toContain('@');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'integration_unhealthy',
      CONNECTION,
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'integration_unhealthy', result: 'sent' }]);
  });

  it('integration_unhealthy: refs missing, a foreign connection or a mismatched event dead-letter', async () => {
    const s = setup();
    await expect(
      s.handler.handle(alert('integration_unhealthy', { refs: { connectionId: CONNECTION } }), tx),
    ).rejects.toThrow(NonRetryableError);
    await expect(
      s.handler.handle(
        alert('integration_unhealthy', {
          refs: {
            webhookEventId: integrationStored().eventId,
            connectionId: '0192f0c4-ffff-7fff-8fff-000000000099',
          },
        }),
        tx,
      ),
    ).rejects.toThrow('webhook_event_mismatch');
    s.reads.providerConnection.mockResolvedValueOnce(null);
    await expect(s.handler.handle(alert('integration_unhealthy'), tx)).rejects.toThrow(
      'connection_not_found',
    );
    expect(s.sent).toEqual([]);
  });

  it('integration_unhealthy: a user who opted out is left out', async () => {
    const s = setup();
    preferenceRows = [
      { organizationId: 7n, userId: 15n, preferences: { optOut: ['integration_unhealthy'] } },
    ];
    expect(await s.handler.handle(alert('integration_unhealthy'), tx)).toBe('sent');
    expect(s.sent[0]!.recipients).toEqual(['secops@acme.example']);
  });

  it('threat_detected: one mail to quarantine:approve holders + the organization contact, Bcc', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('threat_detected'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'quarantine:approve', 50, null);
    expect(s.sent).toHaveLength(1);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual([
      'ann@acme.example',
      'bob@acme.example',
      'secops@acme.example',
    ]);
    expect(mail.messageId).toBe(`<security-alert.${EVENT_ID}@gw.example>`);
    expect(mail.subject).toBe('[Email Gateway] Security alert (high): threat detected');
    expect(mail.text).toContain('Verdict: malicious');
    expect(mail.text).toContain(`First message of the window: ${MESSAGE_PUBLIC}`);
    expect(mail.text).toContain(`https://portal.example/messages/${MESSAGE_PUBLIC}`);
    expect(mail.text).toContain('Events in this window so far: 5');
    expect(mail.text).toContain('Suppressed before this alert: 3');
    // The stored envelope carries the Internet-Message-ID and sender domains: never rendered.
    expect(mail.text).not.toContain('@');
    expect(mail.text).not.toContain('partner.example');
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'threat_detected',
      '-',
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'threat_detected', result: 'sent' }]);
  });

  it('domain_dns_failed: domain:manage holders, the domain name, purposes and link', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('domain_dns_failed'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'domain:manage', 50, null);
    expect(s.reads.domain).toHaveBeenCalledWith(tx, 7n, 31n);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['dom@acme.example', 'secops@acme.example']);
    expect(mail.text).toContain('Domain: acme.example');
    expect(mail.text).toContain('Failed records: spf');
    expect(mail.text).toContain(`https://portal.example/domains/${DOMAIN_PUBLIC}`);
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'domain_dns_failed',
      DOMAIN_PUBLIC,
      new Date(WINDOW.from),
    );
  });

  it('webhook_disabled: webhook:manage holders, name and counters, never the endpoint', async () => {
    const s = setup();
    expect(await s.handler.handle(alert('webhook_disabled'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'webhook:manage', 50, null);
    expect(s.reads.subscription).toHaveBeenCalledWith(tx, 7n, SUBSCRIPTION);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['hook@acme.example', 'secops@acme.example']);
    expect(mail.subject).toBe('[Email Gateway] Security alert (medium): webhook endpoint disabled');
    expect(mail.text).toContain(`Subscription: SIEM feed (${SUBSCRIPTION})`);
    expect(mail.text).toContain('Consecutive failed deliveries: 50');
    expect(mail.text).toContain(`https://portal.example/webhooks/${SUBSCRIPTION}`);
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'webhook_disabled',
      SUBSCRIPTION,
      new Date(WINDOW.from),
    );
  });

  it('removes users who opted out of the kind before the cap and counts them', async () => {
    const s = setup({
      maxRecipients: 1,
      contact: null,
      holders: {
        'quarantine:approve': [
          { id: 11n, email: 'ann@acme.example' },
          { id: 12n, email: 'bob@acme.example' },
          { id: 15n, email: 'cat@acme.example' },
        ],
      },
    });
    preferenceRows = [
      { organizationId: 7n, userId: 11n, preferences: { optOut: ['threat_detected'] } },
      { organizationId: 7n, userId: 12n, preferences: { optOut: ['domain_dns_failed'] } },
    ];
    expect(await s.handler.handle(alert('threat_detected'), tx)).toBe('sent');
    // ann opted out; bob fills the cap of 1 from the second page.
    expect(s.sent[0]!.recipients).toEqual(['bob@acme.example']);
    expect(s.suppressed).toEqual([[{ kind: 'threat_detected', reason: 'opt_out' }, 1]]);
  });

  it('organization contact: only with includeOrganizationContact, de-duplicated, invalid counted', async () => {
    const off = setup({ settings: { alerts: { includeOrganizationContact: false } } });
    await off.handler.handle(alert('threat_detected'), tx);
    expect(off.sent[0]!.recipients).toEqual(['ann@acme.example', 'bob@acme.example']);

    const dup = setup({ contact: 'ANN@acme.example' });
    await dup.handler.handle(alert('threat_detected'), tx);
    expect(dup.sent[0]!.recipients).toEqual(['ann@acme.example', 'bob@acme.example']);

    const invalid = setup({ contact: 'not an address' });
    await invalid.handler.handle(alert('threat_detected'), tx);
    expect(invalid.sent[0]!.recipients).toEqual(['ann@acme.example', 'bob@acme.example']);
    expect(invalid.suppressed).toEqual([
      [{ kind: 'threat_detected', reason: 'invalid_contact' }, undefined],
    ]);

    // Only the contact: still one mail.
    const contactOnly = setup({ holders: {} });
    expect(await contactOnly.handler.handle(alert('webhook_disabled'), tx)).toBe('sent');
    expect(contactOnly.sent[0]!.recipients).toEqual(['secops@acme.example']);
  });

  it.each([
    [
      'threat alerts switched off',
      'threat_detected',
      { alerts: { threatDetected: { enabled: false } } },
      {},
    ],
    [
      'DNS alerts switched off',
      'domain_dns_failed',
      { alerts: { domainDnsFailed: { enabled: false } } },
      {},
    ],
    [
      'webhook alerts switched off',
      'webhook_disabled',
      { alerts: { webhookDisabled: { enabled: false } } },
      {},
    ],
    ['minSeverity raised above the alert', 'threat_detected', {}, { severity: 'medium' }],
  ] as const)(
    '%s since the request → disabled, nothing read or sent',
    async (_l, kind, settings, over) => {
      const s = setup({ settings });
      expect(await s.handler.handle(alert(kind, over as never), tx)).toBe('disabled');
      expect(s.sent).toEqual([]);
      expect(s.reads.holders).not.toHaveBeenCalled();
      expect(s.counts).toEqual([{ kind, result: 'disabled' }]);
      expect(s.suppressed).toEqual([[{ kind, reason: 'disabled' }, undefined]]);
    },
  );

  it('a medium threat is sent when the tenant lowered minSeverity to medium', async () => {
    const s = setup({ settings: { alerts: { threatDetected: { minSeverity: 'medium' } } } });
    expect(await s.handler.handle(alert('threat_detected', { severity: 'medium' }), tx)).toBe(
      'sent',
    );
  });

  it('no holder and no contact → no_recipients; everyone opted out → no_recipients', async () => {
    const none = setup({ holders: {}, contact: null });
    expect(await none.handler.handle(alert('domain_dns_failed'), tx)).toBe('no_recipients');
    expect(none.sent).toEqual([]);
    expect(none.counts).toEqual([{ kind: 'domain_dns_failed', result: 'no_recipients' }]);

    const opted = setup({ contact: null });
    preferenceRows = [
      { organizationId: 7n, userId: 13n, preferences: { optOut: ['domain_dns_failed'] } },
    ];
    expect(await opted.handler.handle(alert('domain_dns_failed'), tx)).toBe('no_recipients');
    // Another organization's preference row never applies.
    const foreign = setup({ contact: null });
    preferenceRows = [
      { organizationId: 8n, userId: 13n, preferences: { optOut: ['domain_dns_failed'] } },
    ];
    expect(await foreign.handler.handle(alert('domain_dns_failed'), tx)).toBe('sent');
  });

  it('no relay → disabled (as the existing handlers); a relay failure is counted and thrown', async () => {
    const off = setup({ configured: false });
    expect(await off.handler.handle(alert('threat_detected'), tx)).toBe('disabled');
    expect(off.suppressed).toEqual([]);
    const failing = setup({ fail: true });
    await expect(failing.handler.handle(alert('threat_detected'), tx)).rejects.toBeInstanceOf(
      NoticeSendError,
    );
    expect(failing.counts).toEqual([{ kind: 'threat_detected', result: 'failed' }]);
  });

  it('dead-letters missing or mismatching references without a send', async () => {
    const cases: Array<[string, (s: ReturnType<typeof setup>) => void, ReturnType<typeof alert>]> =
      [
        [
          'organization_not_found',
          (s) => s.reads.organization.mockResolvedValue(null as never),
          alert('threat_detected'),
        ],
        [
          'webhook_event_not_found',
          (s) => s.reads.webhookEvent.mockResolvedValue(null),
          alert('threat_detected'),
        ],
        [
          'webhook_event_mismatch',
          (s) => s.reads.webhookEvent.mockResolvedValue(dnsStored()),
          alert('threat_detected', {
            refs: { webhookEventId: dnsStored().eventId, messageId: '501', receivedAt: RECEIVED },
          }),
        ],
        [
          'webhook_event_mismatch',
          () => undefined,
          alert('threat_detected', {
            refs: {
              webhookEventId: threatStored().eventId,
              messageId: '999',
              receivedAt: RECEIVED,
            },
          }),
        ],
        [
          'message_not_found',
          (s) => s.reads.messageIdentity.mockResolvedValue(null as never),
          alert('threat_detected'),
        ],
        [
          'message_mismatch',
          () => undefined,
          alert('threat_detected', {
            refs: {
              webhookEventId: threatStored().eventId,
              messageId: '501',
              receivedAt: '2026-11-13T09:14:02.000Z',
            },
          }),
        ],
        [
          'webhook_event_mismatch',
          (s) =>
            s.reads.organization.mockResolvedValue({
              id: 7n,
              publicId: '0192f0c4-0000-7000-8000-00000000b002',
              name: 'Other',
              notificationEmail: null,
            }),
          alert('threat_detected'),
        ],
        [
          'domain_not_found',
          (s) => s.reads.domain.mockResolvedValue(null as never),
          alert('domain_dns_failed'),
        ],
        [
          'webhook_event_mismatch',
          () => undefined,
          alert('domain_dns_failed', {
            refs: { webhookEventId: dnsStored().eventId, domainId: '32' },
          }),
        ],
        [
          'subscription_not_found',
          (s) => s.reads.subscription.mockResolvedValue(null as never),
          alert('webhook_disabled'),
        ],
      ];
    for (const [code, arrange, e] of cases) {
      const s = setup();
      arrange(s);
      const error = await s.handler.handle(e, tx).then(
        () => null,
        (err: unknown) => err,
      );
      expect(error, code).toBeInstanceOf(NonRetryableError);
      expect((error as NonRetryableError).code, code).toBe(code);
      expect(s.sent, code).toEqual([]);
      expect(s.counts, code).toEqual([{ kind: e.payload.kind, result: 'failed' }]);
    }
  });

  it('reads only within the envelope organization', async () => {
    const s = setup();
    await s.handler.handle(alert('threat_detected'), tx);
    for (const fn of [
      s.reads.organization,
      s.reads.settings,
      s.reads.webhookEvent,
      s.reads.messageIdentity,
    ]) {
      for (const call of fn.mock.calls as unknown[][]) expect(call[1]).toBe(7n);
    }
  });
});

/** What no API-mode alert may contain: content, addresses of the message, matched values. */
function assertContentFree(text: string): void {
  // The message example's sender/recipient domains are fine; local parts and content are not.
  expect(text).not.toMatch(/[a-z0-9._-]+@[a-z0-9.-]+/i);
  for (const forbidden of ['Subject:', 'Body', 'Quarterly', '4111', 'IBAN DE', '/messages/']) {
    expect(text).not.toContain(forbidden);
  }
}

describe('AlertNotificationHandler API-mode detections (step API-4 A9.2)', () => {
  it('threat_detected of a copy (mailbox.threat.detected): after delivery, protection mode, /api-mode link', async () => {
    const stored = mailboxStored('mailbox.threat.detected');
    const s = setup({ stored: [stored], ingestSource: 'journal_intake' });
    const event = alert('threat_detected', {
      refs: { webhookEventId: stored.eventId, messageId: '501', receivedAt: RECEIVED },
    });
    expect(await s.handler.handle(event, tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'quarantine:approve', 50, null);
    const mail = s.sent[0]!;
    expect(mail.subject).toBe('[Email Gateway] Security alert (high): threat detected');
    expect(mail.text).toContain('Verdict: malicious');
    expect(mail.text).toContain('Detection stage: after delivery (API mode)');
    expect(mail.text).toContain(
      'Protection mode: API mode (after delivery, through the mailbox API)',
    );
    expect(mail.text).toContain('Mailboxes with a copy: 2');
    expect(mail.text).toContain(
      `Details: https://portal.example/api-mode?tab=detections&message=${MESSAGE_PUBLIC}`,
    );
    assertContentFree(mail.text);
  });

  it('threat_detected of a copy sandbox detection: stage after delivery (API mode), sandbox', async () => {
    const example = WEBHOOK_EXAMPLE_DATA['mailbox.threat.detected'];
    const stored = mailboxStored('mailbox.threat.detected', {
      detection: {
        ...example.detection,
        stage: 'sandbox',
        protectionMode: 'hybrid',
        remediation: null,
        attachment: { partIndex: 3, sha256: 'c'.repeat(64), detectedType: 'seven_zip' },
      },
    });
    const s = setup({ stored: [stored], ingestSource: 'mailbox_api' });
    await s.handler.handle(
      alert('threat_detected', {
        refs: { webhookEventId: stored.eventId, messageId: '501', receivedAt: RECEIVED },
      }),
      tx,
    );
    expect(s.sent[0]!.text).toContain('Detection stage: after delivery (API mode), sandbox');
    expect(s.sent[0]!.text).toContain('Protection mode: Hybrid (gateway and API mode)');
  });

  it('threat_detected: a stored type that disagrees with the ingest source dead-letters', async () => {
    const stored = mailboxStored('mailbox.threat.detected');
    const gateway = setup({ stored: [stored], ingestSource: 'gateway' });
    await expect(
      gateway.handler.handle(
        alert('threat_detected', {
          refs: { webhookEventId: stored.eventId, messageId: '501', receivedAt: RECEIVED },
        }),
        tx,
      ),
    ).rejects.toThrow('webhook_event_mismatch');
    // A gateway-type event of a copy message is refused too.
    const copy = setup({ ingestSource: 'journal_intake' });
    await expect(copy.handler.handle(alert('threat_detected'), tx)).rejects.toThrow(
      'webhook_event_mismatch',
    );
    expect(gateway.sent).toEqual([]);
    expect(copy.sent).toEqual([]);
  });

  it('dlp_detected: dlp:read holders minus opt-outs, action, direction, categories, link; no matched value', async () => {
    const s = setup({ ingestSource: 'journal_intake', contact: null });
    preferenceRows = [
      { organizationId: 7n, userId: 22n, preferences: { optOut: ['dlp_detected'] } },
    ];
    expect(await s.handler.handle(alert('dlp_detected'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'dlp:read', 50, null);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['dlp@acme.example']);
    expect(mail.subject).toBe('[Email Gateway] Security alert (high): sensitive data detected');
    expect(mail.text).toContain('Alert: Sensitive data detected (DLP, API mode)');
    expect(mail.text).toContain('A security alert was raised for Acme.');
    expect(mail.text).toContain('DLP action: block');
    expect(mail.text).toContain('Direction: outbound');
    expect(mail.text).toContain('DLP categories: payment_card');
    expect(mail.text).toContain('Protection mode: API mode');
    expect(mail.text).toContain('outbound detections are recorded, never removed');
    expect(mail.text).toContain(
      `https://portal.example/api-mode?tab=detections&message=${MESSAGE_PUBLIC}`,
    );
    assertContentFree(mail.text);
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'dlp_detected',
      '-',
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'dlp_detected', result: 'sent' }]);
  });

  it('dlp_detected: switched off or under alerts.dlpDetected.minSeverity → disabled', async () => {
    const off = setup({
      ingestSource: 'journal_intake',
      settings: { alerts: { dlpDetected: { enabled: false } } },
    });
    expect(await off.handler.handle(alert('dlp_detected'), tx)).toBe('disabled');
    const high = setup({
      ingestSource: 'journal_intake',
      settings: { alerts: { dlpDetected: { minSeverity: 'high' } } },
    });
    expect(await high.handler.handle(alert('dlp_detected', { severity: 'medium' }), tx)).toBe(
      'disabled',
    );
    expect(off.sent).toEqual([]);
    expect(high.sent).toEqual([]);
  });

  it('dlp_detected: refs missing or a gateway message dead-letter', async () => {
    const s = setup({ ingestSource: 'gateway' });
    await expect(s.handler.handle(alert('dlp_detected'), tx)).rejects.toThrow(
      'webhook_event_mismatch',
    );
    const missing = setup({ ingestSource: 'journal_intake' });
    await expect(
      missing.handler.handle(alert('dlp_detected', { refs: { messageId: '501' } }), tx),
    ).rejects.toThrow('alert_refs_missing');
  });
});

describe('AlertNotificationHandler security_incident (step ATP-4 A9)', () => {
  it('threat_incidents:manage holders minus opt-outs, category, severity, codes, incident link; no content', async () => {
    const s = setup({ contact: null });
    preferenceRows = [
      { organizationId: 7n, userId: 24n, preferences: { optOut: ['security_incident'] } },
    ];
    expect(await s.handler.handle(alert('security_incident'), tx)).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'threat_incidents:manage', 50, null);
    expect(s.reads.securityIncident).toHaveBeenCalledWith(tx, 7n, INCIDENT);
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['soc@acme.example']);
    expect(mail.subject).toBe('[Email Gateway] Security alert (high): security incident opened');
    expect(mail.text).toContain('Alert: Security incident opened');
    expect(mail.text).toContain('Category: E-mail threat (advanced threat protection)');
    expect(mail.text).toContain('Incident severity: critical');
    expect(mail.text).toContain('Opened by: policy ESCALATE action');
    expect(mail.text).toContain('Reason codes: url.feed_malicious, bec.sender.ti_malicious');
    expect(mail.text).toContain('Status now: investigating');
    expect(mail.text).toContain(`https://portal.example/incidents/${INCIDENT}`);
    expect(mail.text).not.toContain(INCIDENT_MESSAGE);
    assertContentFree(mail.text);
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'security_incident',
      '-',
      new Date(WINDOW.from),
    );
    expect(s.counts).toEqual([{ kind: 'security_incident', result: 'sent' }]);
  });

  it('switched off or under alerts.threatDetected.minSeverity → disabled', async () => {
    const off = setup({ settings: { alerts: { threatDetected: { enabled: false } } } });
    expect(await off.handler.handle(alert('security_incident'), tx)).toBe('disabled');
    const high = setup({ settings: { alerts: { threatDetected: { minSeverity: 'high' } } } });
    expect(await high.handler.handle(alert('security_incident', { severity: 'medium' }), tx)).toBe(
      'disabled',
    );
    expect(off.sent).toEqual([]);
    expect(high.sent).toEqual([]);
  });

  it('missing refs, a purged incident or an account takeover incident dead-letter', async () => {
    const missing = setup();
    await expect(
      missing.handler.handle(alert('security_incident', { refs: { incidentId: INCIDENT } }), tx),
    ).rejects.toThrow('alert_refs_missing');
    const purged = setup({ incident: null });
    await expect(purged.handler.handle(alert('security_incident'), tx)).rejects.toThrow(
      'incident_not_found',
    );
    const ato = setup({ incident: { category: 'account_takeover' } });
    await expect(ato.handler.handle(alert('security_incident'), tx)).rejects.toThrow(
      'webhook_event_mismatch',
    );
    expect([...missing.sent, ...purged.sent, ...ato.sent]).toEqual([]);
  });
});

describe('AlertNotificationHandler api_mode_detect_only_ended (step API-4 B7)', () => {
  it('remind: remediation:write holders, organization scope, simulated count, remediation link', async () => {
    const s = setup({ contact: null });
    expect(
      await s.handler.handle(alert('api_mode_detect_only_ended', { severity: 'low' }), tx),
    ).toBe('sent');
    expect(s.reads.holders).toHaveBeenCalledWith(tx, 7n, 'remediation:write', 50, null);
    expect(s.reads.simulatedActions).toHaveBeenCalledWith(
      tx,
      7n,
      null,
      new Date('2026-11-06T09:00:00.000Z'),
    );
    const mail = s.sent[0]!;
    expect(mail.recipients).toEqual(['triage@acme.example']);
    expect(mail.subject).toBe('[Email Gateway] Security alert (low): detect-only period ended');
    expect(mail.text).toContain(`Remediation policy: organization policy (${REMEDIATION_POLICY})`);
    expect(mail.text).toContain('Detect-only period ended: 2026-11-13T09:00:00.000Z');
    expect(mail.text).toContain('What happened: reminder only.');
    expect(mail.text).toContain('Policy mode now: detect_only');
    expect(mail.text).toContain(
      'Actions that would have been taken (simulated) since 2026-11-06T09:00:00.000Z: 37',
    );
    expect(mail.text).toContain('Review: https://portal.example/api-mode?tab=remediation');
    assertContentFree(mail.text);
    expect(s.reads.windowEventCount).toHaveBeenCalledWith(
      tx,
      7n,
      'api_mode_detect_only_ended',
      REMEDIATION_POLICY,
      new Date(WINDOW.from),
    );
  });

  it('enforce: a domain policy switched automatically (period columns cleared), capped count', async () => {
    const s = setup({
      policy: {
        domainId: 31n,
        domainName: 'acme.example',
        mode: 'enforce',
        detectOnlyUntil: null,
        detectOnlyThen: null,
        detectOnlyStartedAt: null,
        detectOnlyNotifiedAt: new Date('2026-11-13T09:00:05.000Z'),
      },
      simulated: { count: 10_000, capped: true },
    });
    await s.handler.handle(alert('api_mode_detect_only_ended', { severity: 'medium' }), tx);
    // The start is gone: the count covers the longest period (30 days) before the end.
    expect(s.reads.simulatedActions).toHaveBeenCalledWith(
      tx,
      7n,
      31n,
      new Date(Date.parse('2026-11-13T09:00:05.000Z') - 30 * 86_400_000),
    );
    const text = s.sent[0]!.text;
    expect(text).toContain('Remediation policy: domain acme.example');
    expect(text).toContain('switched to enforce automatically');
    expect(text).toContain('Policy mode now: enforce');
    expect(text).toContain(': 10000 or more');
  });

  it('a missing policy dead-letters; it is never switched off by tenant settings', async () => {
    const gone = setup({ policy: null });
    await expect(gone.handler.handle(alert('api_mode_detect_only_ended'), tx)).rejects.toThrow(
      'remediation_policy_not_found',
    );
    const s = setup({
      settings: { alerts: { threatDetected: { enabled: false }, dlpDetected: { enabled: false } } },
    });
    expect(await s.handler.handle(alert('api_mode_detect_only_ended'), tx)).toBe('sent');
  });
});
