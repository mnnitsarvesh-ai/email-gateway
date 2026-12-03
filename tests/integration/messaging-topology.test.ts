import {
  EXCHANGE_NAMES,
  policyFor,
  policyKindOf,
  policyOptionsOf,
  QUEUE_NAMES,
  queueDefinition,
  TOPOLOGY,
  TOPOLOGY_VERSION,
  topicMatches,
} from '@email-gateway/event-contracts';
import { beforeAll, describe, expect, it } from 'vitest';
import {
  ManagementApi,
  runInit,
  type RawBinding,
  type RawExchange,
  type RawPolicy,
} from './support/broker';
import { stack } from './support/env';

/**
 * The provisioned vhost `email-gateway` matches the topology exactly (step 3.2 Q1, Q4, §3; v2:
 * step 3.3 L7; v3: step 4.1 S2; v4: step 4.2 A2; v5: step 4.3 U2; v6: step 4.4 B3; v7: step 4.5
 * D2; v8: step 4.6 X11; v9: step 5.2 P15; v10: step 5.3 Q27; v11: step 6.2 §4.3; v12: step 8.1 A26;
 * v13: step 8.4 §4.1; v14: step 8.2 D12; v15: step AI-R D8; v16: step AI-6 D5; v17: step API-1
 * D7; v18: step API-3 C2.1, C12; v19: step API-4 A8.3; v20: step ATP-5 C8): checks through the management API. The prune case adds one stray binding to the dormant
 * `scan.auth` and lets `init.mjs` remove it again.
 */
/**
 * Bindings of topology v8 (queue and exchange destinations), besides the default exchange's. v7
 * turned the dormant scan.dlp into a work queue with the same three bindings (it always had its
 * retry binding), so the count stayed v6's 41 (docs/plan/steps/13-dlp.md §12, WP1 deviation 1).
 * v8 (step 4.6 X11): scan.sandbox keeps two bindings (task_requested.v1 replaces
 * sandbox_requested.v1, the retry key is qualified) and scan.sandbox.submissions /
 * scan.sandbox.results add two each: 45 (40 queue + 5 exchange bindings). v9 (step 5.2 P15):
 * email.policy.evaluate keeps its three bindings, email.archive keeps two
 * (archive_requested.v1 on email.archive replaces policy.decided.v1 on email.policy, pruned by
 * init.mjs) and email.notifications adds two: 47 (42 queue + 5 exchange bindings). v10 (step 5.3
 * Q27): email.notifications adds one: 48. v11 (step 6.2 §4.3): email.webhooks adds nine (eight
 * event bindings + its retry binding) and email.notifications one (alert_requested.v1): 58 (53
 * queue + 5 exchange bindings). v12 (step 8.1 A26): email.archive turns from dormant into a lossy
 * work queue with the same two bindings: still 58. v13 (step 8.4 §4.1): ato.events five (four
 * events + retry), ato.mail two, ato.responses two, email.webhooks four and email.notifications
 * one: 72 (67 queue + 5 exchange bindings). v14 (step 8.2 D12): email.webhooks adds one
 * (integration.connection.health_changed.v1): 73 (68 queue + 5 exchange bindings). v15 (step AI-R
 * D8): email.notifications adds one (assistant.report.email_requested.v1): 74 (69 queue + 5
 * exchange bindings). v16 (step AI-6 D5): assistant.reports adds two
 * (assistant.report.generate_requested.v1 + its retry binding): 76 (71 queue + 5 exchange
 * bindings). v17 (step API-1 D7): email.mailbox adds two (mail.message.copy_scanned.v1 + its
 * retry binding): 78 (73 queue + 5 exchange bindings). v18 (step API-3 C2.1, C12): email.mailbox
 * adds mail.threat.late_signal.v1 and email.notifications mail.report.feedback_requested.v1: 80
 * (75 queue + 5 exchange bindings). v19 (step API-4 A8.3): email.webhooks adds
 * mail.message.copy_detected.v1: 81 (76 queue + 5 exchange bindings). v20 (step ATP-5 C8):
 * email.campaigns adds two (mail.message.scanned.v1 + its retry binding): 83 (78 queue + 5
 * exchange bindings).
 */
const TOPOLOGY_BINDINGS = 83;
const api = new ManagementApi();
const vhost = stack.rabbitmqVhost();

let exchanges: RawExchange[];
let queues: Awaited<ReturnType<ManagementApi['queues']>>;
let bindings: RawBinding[];
let policies: RawPolicy[];

beforeAll(async () => {
  [exchanges, queues, bindings, policies] = await Promise.all([
    api.exchanges(vhost),
    api.queues(vhost),
    api.bindings(vhost),
    api.policies(vhost),
  ]);
});

describe(`RabbitMQ topology v${TOPOLOGY_VERSION} on the real vhost`, () => {
  it('has exactly the six durable topic exchanges (besides the default and amq.*)', () => {
    const own = exchanges.filter((e) => e.name !== '' && !e.name.startsWith('amq.'));
    expect(own.map((e) => e.name).sort()).toEqual([...EXCHANGE_NAMES].sort());
    for (const exchange of own) {
      expect(exchange).toMatchObject({
        type: 'topic',
        durable: true,
        auto_delete: false,
        internal: false,
      });
    }
  });

  it('has exactly the twenty-seven durable quorum queues, each under its policy eg.<queue>', () => {
    expect(QUEUE_NAMES).toHaveLength(27);
    expect(queues.map((q) => q.name).sort()).toEqual([...QUEUE_NAMES].sort());
    for (const queue of queues) {
      expect(queue.type, queue.name).toBe('quorum');
      expect(queue.durable, queue.name).toBe(true);
      expect(queue.policy, queue.name).toBe(`eg.${queue.name}`);
      // Only the queue type is an argument; everything mutable is a policy (Q4).
      expect(queue.arguments, queue.name).toEqual({ 'x-queue-type': 'quorum' });
    }
  });

  it('applies the Q4 policy of every queue role', () => {
    for (const definition of TOPOLOGY.queues) {
      const policy = policies.find((p) => p.name === `eg.${definition.name}`);
      expect(policy, definition.name).toBeDefined();
      expect(policy?.['apply-to']).toBe('queues');
      expect(policy?.priority).toBe(10);
      expect(new RegExp(policy?.pattern ?? '^$').test(definition.name)).toBe(true);
      for (const other of QUEUE_NAMES.filter((q) => q !== definition.name)) {
        expect(new RegExp(policy?.pattern ?? '^$').test(other), `${policy?.name} vs ${other}`).toBe(
          false,
        );
      }
      const expected = policyFor(
        policyKindOf(definition),
        definition.name,
        policyOptionsOf(definition),
      );
      expect(policy?.definition).toEqual(expected);
      const queue = queues.find((q) => q.name === definition.name);
      expect(queue?.effective_policy_definition, definition.name).toEqual(expected);
    }
    expect(policies.filter((p) => p.name.startsWith('eg.'))).toHaveLength(QUEUE_NAMES.length);
  });

  it('has every binding of TOPOLOGY (queue and exchange destinations) and nothing else', () => {
    const id = (b: {
      source: string;
      destination: string;
      destination_type: string;
      routing_key: string;
    }) => `${b.source} -> ${b.destination_type}:${b.destination} [${b.routing_key}]`;
    const expected = [
      ...TOPOLOGY.queues.flatMap((q) =>
        q.bindings.map((b) =>
          id({
            source: b.exchange,
            destination: q.name,
            destination_type: 'queue',
            routing_key: b.routingKey,
          }),
        ),
      ),
      ...TOPOLOGY.exchangeBindings.map((b) =>
        id({
          source: b.source,
          destination: b.destination,
          destination_type: 'exchange',
          routing_key: b.routingKey,
        }),
      ),
    ].sort();
    // The default exchange's implicit per-queue bindings are not part of the topology.
    const actual = bindings
      .filter((b) => b.source !== '')
      .map(id)
      .sort();
    expect(actual).toEqual(expected);
    expect(bindings.filter((b) => b.destination_type === 'exchange')).toHaveLength(5);
  });

  it('is topology v20: the vhost description and the rescan bindings (steps 4.1 S2, 4.2 A2, 4.3 U2, 4.4 B3, 4.5 D2, 4.6 X11, 5.2 P15, 5.3 Q27, 6.2, 8.1, 8.4, 8.2, AI-R, AI-6, API-1, API-3, API-4, ATP-5)', async () => {
    expect(TOPOLOGY_VERSION).toBe(20);
    const info = await api.get<{ description?: string }>(`/vhosts/${encodeURIComponent(vhost)}`);
    expect(info.description).toBe('email-gateway topology v20');
    const rescan = bindings
      .filter(
        (b) =>
          b.source === 'email.security' &&
          b.routing_key === 'org.*.mail.message.rescan_requested.v1',
      )
      .map((b) => `${b.destination_type}:${b.destination}`)
      .sort();
    // v2 bound five scan queues; v3 removed scan.auth's event bindings (authentication results
    // come from the rspamd engine on scan.spam, ADR-0026); v6's scan.bec is a stage-2 queue and
    // gets no rescan binding (a rescan round triggers it through scan_stage_ready.v1).
    expect(rescan).toEqual(
      ['scan.attachment', 'scan.dlp', 'scan.spam', 'scan.url'].map((q) => `queue:${q}`),
    );
    expect(bindings.filter((b) => b.source !== '')).toHaveLength(TOPOLOGY_BINDINGS);
  });

  it('scan.auth keeps only its retry binding (reserved, no event binding)', () => {
    const auth = bindings
      .filter((b) => b.source !== '' && b.destination === 'scan.auth')
      .map((b) => `${b.source} [${b.routing_key}]`);
    expect(auth).toEqual(['email.security [retry.scan.auth.#]']);
    expect(queueDefinition('scan.auth')).toMatchObject({ role: 'dormant' });
  });

  it('scan.spam is a work queue (work policy) consumed by the scanner role user eg-scanner', async () => {
    expect(queueDefinition('scan.spam')).toMatchObject({
      role: 'work',
      consumer: { kind: 'ledger', ledgerName: 'email-worker.scan.rspamd', service: 'email-worker' },
    });
    const spam = bindings
      .filter((b) => b.source !== '' && b.destination === 'scan.spam')
      .map((b) => `${b.source} [${b.routing_key}]`)
      .sort();
    expect(spam).toEqual(
      [
        'email.ingestion [org.*.mail.message.parsed.v1]',
        'email.security [org.*.mail.message.rescan_requested.v1]',
        'email.security [retry.scan.spam.#]',
      ].sort(),
    );
    const details = await api.get<{
      consumer_details?: { channel_details?: { user?: string } }[];
    }>(`/queues/${encodeURIComponent(vhost)}/scan.spam`);
    const users = (details.consumer_details ?? []).map((c) => c.channel_details?.user);
    expect(users.length, 'consumers on scan.spam').toBeGreaterThanOrEqual(1);
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    expect(new Set(users)).toEqual(new Set([scanner]));
  });

  it('scan.attachment is a work queue (work policy, v4) for the scanner role user eg-scanner', async () => {
    expect(queueDefinition('scan.attachment')).toMatchObject({
      role: 'work',
      consumer: {
        kind: 'ledger',
        ledgerName: 'email-worker.scan.attachment',
        service: 'email-worker',
      },
    });
    const attachment = bindings
      .filter((b) => b.source !== '' && b.destination === 'scan.attachment')
      .map((b) => `${b.source} [${b.routing_key}]`)
      .sort();
    expect(attachment).toEqual(
      [
        'email.ingestion [org.*.mail.message.parsed.v1]',
        'email.security [org.*.mail.message.rescan_requested.v1]',
        'email.security [retry.scan.attachment.#]',
      ].sort(),
    );
    const policy = policies.find((p) => p.name === 'eg.scan.attachment');
    expect(policy?.definition).toEqual(policyFor('work', 'scan.attachment'));
    expect(policy?.definition).toMatchObject({
      'dead-letter-routing-key': 'dead-letter.scan.attachment',
      overflow: 'reject-publish',
    });
    // The running stack consumes it (the email-worker attachment engine, step 4.2 WP3), only as
    // the scanner role user.
    const details = await api.get<{
      consumer_details?: { channel_details?: { user?: string } }[];
    }>(`/queues/${encodeURIComponent(vhost)}/scan.attachment`);
    const users = (details.consumer_details ?? []).map((c) => c.channel_details?.user);
    expect(users.length, 'consumers on scan.attachment').toBeGreaterThanOrEqual(1);
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    expect(new Set(users)).toEqual(new Set([scanner]));
  });

  /** The users of the consumers of `queue` on the running stack. */
  const consumerUsers = async (queue: string) => {
    const details = await api.get<{
      consumer_details?: { channel_details?: { user?: string } }[];
    }>(`/queues/${encodeURIComponent(vhost)}/${encodeURIComponent(queue)}`);
    return (details.consumer_details ?? []).map((c) => c.channel_details?.user);
  };
  const bindingsOf = (queue: string) =>
    bindings
      .filter((b) => b.source !== '' && b.destination === queue)
      .map((b) => `${b.source} [${b.routing_key}]`)
      .sort();

  it('scan.url is a work queue (v5) with the qualified retry binding, for eg-scanner only', async () => {
    expect(queueDefinition('scan.url')).toMatchObject({
      role: 'work',
      consumer: { kind: 'ledger', ledgerName: 'email-worker.scan.url', service: 'email-worker' },
    });
    // scan.url is a dot-prefix of scan.url.inspect / scan.url.results: retry.scan.url.org.# never
    // matches their retry hops (the unqualified retry.scan.url.# of v4 was pruned).
    expect(bindingsOf('scan.url')).toEqual(
      [
        'email.ingestion [org.*.mail.message.parsed.v1]',
        'email.security [org.*.mail.message.rescan_requested.v1]',
        'email.security [retry.scan.url.org.#]',
      ].sort(),
    );
    expect(policies.find((p) => p.name === 'eg.scan.url')?.definition).toEqual(
      policyFor('work', 'scan.url'),
    );
    // The URL engine (step 4.3 WP3) consumes it: at least one consumer, every one the scanner.
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    const users = await consumerUsers('scan.url');
    expect(users.length, 'consumers on scan.url').toBeGreaterThanOrEqual(1);
    for (const user of users) expect(user).toBe(scanner);
  });

  it('scan.bec is a stage-2 work queue (v6) bound only to scan_stage_ready.v1, for eg-scanner only', async () => {
    expect(queueDefinition('scan.bec')).toMatchObject({
      role: 'work',
      consumer: { kind: 'ledger', ledgerName: 'email-worker.scan.bec', service: 'email-worker' },
    });
    expect(bindingsOf('scan.bec')).toEqual(
      [
        'email.security [org.*.mail.message.scan_stage_ready.v1]',
        'email.security [retry.scan.bec.#]',
      ].sort(),
    );
    expect(policies.find((p) => p.name === 'eg.scan.bec')?.definition).toEqual(
      policyFor('work', 'scan.bec'),
    );
    // The stage trigger reaches no other queue than scan.bec (and the firehose through
    // email.events); parsed.v1 / rescan_requested.v1 never reach scan.bec.
    const stage = bindings
      .filter((b) => b.source !== '' && b.routing_key === 'org.*.mail.message.scan_stage_ready.v1')
      .map((b) => `${b.destination_type}:${b.destination}`);
    expect(stage).toEqual(['queue:scan.bec']);
    // The BEC engine (step 4.4 WP3, SCAN_CONSUMERS containing bec) consumes it: at least one
    // consumer, every one the scanner. This assertion needs the WP3 email-worker running; before
    // WP3 the queue has no consumer and this case fails by design (as scan.url's did in 4.3).
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    const users = await consumerUsers('scan.bec');
    expect(users.length, 'consumers on scan.bec').toBeGreaterThanOrEqual(1);
    for (const user of users) expect(user).toBe(scanner);
  });

  it('scan.dlp is a stage-1 work queue (v7) bound to parsed.v1 and rescan_requested.v1, for eg-scanner only', async () => {
    expect(queueDefinition('scan.dlp')).toMatchObject({
      role: 'work',
      homeExchange: 'email.security',
      consumer: { kind: 'ledger', ledgerName: 'email-worker.scan.dlp', service: 'email-worker' },
      retry: {
        strategy: 'hold',
        maxAttempts: 10,
        baseDelayMs: 2_000,
        maxDelayMs: 60_000,
        maxRetryAgeMs: 86_400_000,
      },
    });
    expect(queueDefinition('scan.dlp').role).not.toBe('dormant');
    expect(bindingsOf('scan.dlp')).toEqual(
      [
        'email.ingestion [org.*.mail.message.parsed.v1]',
        'email.security [org.*.mail.message.rescan_requested.v1]',
        'email.security [retry.scan.dlp.#]',
      ].sort(),
    );
    // The applied policy is the work policy (dead-letters to email.dead-letter, reject-publish),
    // no longer the dormant drop-head buffer.
    const policy = policies.find((p) => p.name === 'eg.scan.dlp');
    expect(policy?.definition).toEqual(policyFor('work', 'scan.dlp'));
    expect(policy?.definition).toMatchObject({
      overflow: 'reject-publish',
      'dead-letter-routing-key': 'dead-letter.scan.dlp',
    });
    expect(queues.find((q) => q.name === 'scan.dlp')?.effective_policy_definition).toMatchObject({
      overflow: 'reject-publish',
    });
    // The stage trigger never reaches the stage-1 queue.
    expect(
      bindings.some(
        (b) =>
          b.destination === 'scan.dlp' &&
          b.routing_key === 'org.*.mail.message.scan_stage_ready.v1',
      ),
    ).toBe(false);
    // The DLP engine (step 4.5 WP3, SCAN_CONSUMERS containing dlp) consumes it: at least one
    // consumer, every one the scanner. This assertion needs the WP3 email-worker running; before
    // WP3 the queue has no consumer and this case fails by design (as scan.bec's did in 4.4).
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    const users = await consumerUsers('scan.dlp');
    expect(users.length, 'consumers on scan.dlp').toBeGreaterThanOrEqual(1);
    for (const user of users) expect(user).toBe(scanner);
  });

  it('mail.message.dlp_incident.v1 (v7) reaches no work queue: only the email.events firehose', () => {
    const type = 'mail.message.dlp_incident.v1';
    // No queue binding names the incident (the notification-worker binds it in step 6.2).
    const direct = bindings.filter((b) => b.source !== '' && b.routing_key === `org.*.${type}`);
    expect(direct).toEqual([]);
    // What the live bindings route an incident key to: from email.security only the exchange
    // binding to email.events (org.#), and from email.events only the dormant firehose.
    const key = `org.42.${type}`;
    const matches = (pattern: string) => topicMatches(pattern, key);
    const fromSecurity = bindings
      .filter((b) => b.source === 'email.security' && matches(b.routing_key))
      .map((b) => `${b.destination_type}:${b.destination}`);
    expect(fromSecurity).toEqual(['exchange:email.events']);
    const fromEvents = bindings
      .filter((b) => b.source === 'email.events' && matches(b.routing_key))
      .map((b) => `${b.destination_type}:${b.destination}`);
    expect(fromEvents).toEqual(['queue:email.analytics']);
    expect(queueDefinition('email.analytics').role).toBe('dormant');
  });

  it('scan.url.inspect is a lossy work queue (v5) for the stateless browser worker', async () => {
    expect(queueDefinition('scan.url.inspect')).toMatchObject({
      role: 'work',
      lossy: true,
      consumer: { kind: 'stateless', service: 'url-browser-worker' },
    });
    expect(bindingsOf('scan.url.inspect')).toEqual(
      [
        'email.security [org.*.mail.url.inspection_requested.v1]',
        'email.security [retry.scan.url.inspect.#]',
      ].sort(),
    );
    const policy = policies.find((p) => p.name === 'eg.scan.url.inspect');
    expect(policy?.definition).toEqual(policyFor('work-lossy', 'scan.url.inspect'));
    expect(policy?.definition).toMatchObject({
      overflow: 'drop-head',
      'max-length': 10_000,
      'dead-letter-routing-key': 'dead-letter.scan.url.inspect',
    });
    const browser = process.env.RABBITMQ_URL_BROWSER_USER || 'eg-url-browser';
    for (const user of await consumerUsers('scan.url.inspect')) expect(user).toBe(browser);
  });

  it('scan.url.results is a work queue (v5) for eg-scanner only', async () => {
    expect(queueDefinition('scan.url.results')).toMatchObject({
      role: 'work',
      consumer: {
        kind: 'ledger',
        ledgerName: 'email-worker.scan.url.results',
        service: 'email-worker',
      },
    });
    expect(bindingsOf('scan.url.results')).toEqual(
      [
        'email.security [org.*.mail.url.inspection_completed.v1]',
        'email.security [retry.scan.url.results.#]',
      ].sort(),
    );
    expect(policies.find((p) => p.name === 'eg.scan.url.results')?.definition).toEqual(
      policyFor('work', 'scan.url.results'),
    );
    // The results consumer runs wherever SCAN_CONSUMERS contains url (U15).
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    const users = await consumerUsers('scan.url.results');
    expect(users.length, 'consumers on scan.url.results').toBeGreaterThanOrEqual(1);
    for (const user of users) expect(user).toBe(scanner);
  });

  it('scan.sandbox is a lossy work queue (v8) for the stateless sandbox-controller, with the qualified retry binding', async () => {
    expect(queueDefinition('scan.sandbox')).toMatchObject({
      role: 'work',
      lossy: true,
      consumer: { kind: 'stateless', service: 'sandbox-controller' },
    });
    // The v1–v7 binding of sandbox_requested.v1 and the unqualified retry.scan.sandbox.# are gone
    // (pruned by init.mjs): scan.sandbox is a dot-prefix of the two new queues.
    expect(bindingsOf('scan.sandbox')).toEqual(
      [
        'email.security [org.*.mail.sandbox.task_requested.v1]',
        'email.security [retry.scan.sandbox.org.#]',
      ].sort(),
    );
    const policy = policies.find((p) => p.name === 'eg.scan.sandbox');
    expect(policy?.definition).toEqual(policyFor('work-lossy', 'scan.sandbox'));
    expect(policy?.definition).toMatchObject({
      overflow: 'drop-head',
      'max-length': 10_000,
      'dead-letter-routing-key': 'dead-letter.scan.sandbox',
    });
    // Only the controller's own broker user may consume it (the stack suite of WP5 proves that
    // the controller does; it is an optional deployable, profile `sandbox`).
    const controller = process.env.RABBITMQ_SANDBOX_USER || 'eg-sandbox';
    for (const user of await consumerUsers('scan.sandbox')) expect(user).toBe(controller);
  });

  it('scan.sandbox.submissions and scan.sandbox.results are work queues (v8) for eg-scanner only', async () => {
    expect(queueDefinition('scan.sandbox.submissions')).toMatchObject({
      role: 'work',
      consumer: {
        kind: 'ledger',
        ledgerName: 'email-worker.scan.sandbox',
        service: 'email-worker',
      },
    });
    expect(queueDefinition('scan.sandbox.results')).toMatchObject({
      role: 'work',
      consumer: {
        kind: 'ledger',
        ledgerName: 'email-worker.scan.sandbox.results',
        service: 'email-worker',
      },
    });
    expect(bindingsOf('scan.sandbox.submissions')).toEqual(
      [
        'email.security [org.*.mail.attachment.sandbox_requested.v1]',
        'email.security [retry.scan.sandbox.submissions.#]',
      ].sort(),
    );
    expect(bindingsOf('scan.sandbox.results')).toEqual(
      [
        'email.security [org.*.mail.sandbox.task_completed.v1]',
        'email.security [retry.scan.sandbox.results.#]',
      ].sort(),
    );
    for (const name of ['scan.sandbox.submissions', 'scan.sandbox.results']) {
      expect(policies.find((p) => p.name === `eg.${name}`)?.definition, name).toEqual(
        policyFor('work', name),
      );
    }
    // The sandbox engine of the email-worker (SCAN_CONSUMERS empty or containing sandbox, step
    // 4.6 WP3) consumes both as eg-scanner; nobody else may.
    const scanner = process.env.RABBITMQ_SCANNER_USER || 'eg-scanner';
    for (const name of ['scan.sandbox.submissions', 'scan.sandbox.results']) {
      for (const user of await consumerUsers(name)) expect(user, name).toBe(scanner);
    }
  });

  it('routes the sandbox events on the live bindings (v8): submission → dispatcher, task → controller, result → results consumer, completion → firehose (and v11 webhook fanout)', () => {
    const route = (type: string) => {
      const key = `org.42.${type}`;
      const fromSecurity = bindings
        .filter((b) => b.source === 'email.security' && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
      return fromSecurity;
    };
    expect(route('mail.attachment.sandbox_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:scan.sandbox.submissions',
    ]);
    expect(route('mail.sandbox.task_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:scan.sandbox',
    ]);
    expect(route('mail.sandbox.task_completed.v1')).toEqual([
      'exchange:email.events',
      'queue:scan.sandbox.results',
    ]);
    // v11 (step 6.2 §4.3): the late sandbox verdict also reaches the webhook fanout.
    expect(route('mail.attachment.sandbox_completed.v1')).toEqual([
      'exchange:email.events',
      'queue:email.webhooks',
    ]);
    // Retry hops reach exactly their own queue.
    const retry = (queue: string) =>
      bindings
        .filter(
          (b) =>
            b.source === 'email.security' &&
            topicMatches(b.routing_key, `retry.${queue}.org.42.mail.sandbox.task_requested.v1`),
        )
        .map((b) => b.destination);
    for (const queue of ['scan.sandbox', 'scan.sandbox.submissions', 'scan.sandbox.results']) {
      expect(retry(queue), queue).toEqual([queue]);
    }
  });

  it('email.policy.evaluate is a work queue (v9) for the policy-engine (eg-policy-engine) only', async () => {
    expect(queueDefinition('email.policy.evaluate')).toMatchObject({
      role: 'work',
      homeExchange: 'email.policy',
      consumer: { kind: 'ledger', ledgerName: 'policy-engine.evaluate', service: 'policy-engine' },
    });
    expect(queueDefinition('email.policy.evaluate').lossy).toBeUndefined();
    // Bindings unchanged from the dormant v1–v8 queue.
    expect(bindingsOf('email.policy.evaluate')).toEqual(
      [
        'email.ingestion [org.*.mail.message.parse_failed.v1]',
        'email.policy [retry.email.policy.evaluate.#]',
        'email.security [org.*.mail.message.scanned.v1]',
      ].sort(),
    );
    // The delivery gate never drops: work policy (reject-publish), dead letters to email.events.
    expect(
      queues.find((q) => q.name === 'email.policy.evaluate')?.effective_policy_definition,
    ).toEqual(policyFor('work', 'email.policy.evaluate'));
    // Consumers (from WP3 on): the policy-engine role user only.
    const engine = process.env.RABBITMQ_POLICY_ENGINE_USER || 'eg-policy-engine';
    for (const user of await consumerUsers('email.policy.evaluate')) expect(user).toBe(engine);
  });

  it('email.notifications is a work queue (v9) for the notification-worker (eg-notification) only', async () => {
    expect(queueDefinition('email.notifications')).toMatchObject({
      role: 'work',
      homeExchange: 'email.policy',
      consumer: {
        kind: 'ledger',
        ledgerName: 'notification-worker.policy',
        service: 'notification-worker',
      },
    });
    expect(bindingsOf('email.notifications')).toEqual(
      [
        'email.policy [org.*.mail.policy.notification_requested.v1]',
        // v10 (step 5.3 Q20).
        'email.policy [org.*.mail.quarantine.notification_requested.v1]',
        // v11 (step 6.2 N2).
        'email.policy [org.*.notification.alert_requested.v1]',
        // v13 (step 8.4 D16): account takeover notifications.
        'email.security [org.*.ato.notification.requested.v1]',
        // v15 (step AI-R D8): assistant report emails.
        'email.policy [org.*.assistant.report.email_requested.v1]',
        // v18 (step API-3 C12): reporter feedback of API-mode user reports.
        'email.policy [org.*.mail.report.feedback_requested.v1]',
        'email.policy [retry.email.notifications.#]',
      ].sort(),
    );
    expect(
      queues.find((q) => q.name === 'email.notifications')?.effective_policy_definition,
    ).toEqual(policyFor('work', 'email.notifications'));
    const worker = process.env.RABBITMQ_NOTIFICATION_USER || 'eg-notification';
    for (const user of await consumerUsers('email.notifications')) expect(user).toBe(worker);
  });

  it('email.quarantine is a work queue (v10) for the policy-engine release executor (eg-policy-engine) only', async () => {
    expect(queueDefinition('email.quarantine')).toMatchObject({
      role: 'work',
      homeExchange: 'email.policy',
      consumer: {
        kind: 'ledger',
        ledgerName: 'policy-engine.quarantine',
        service: 'policy-engine',
      },
    });
    expect(queueDefinition('email.quarantine').lossy).toBeUndefined();
    // The v1–v9 mail.policy.decided.v1 binding is pruned; the release request replaces it.
    expect(bindingsOf('email.quarantine')).toEqual(
      [
        'email.policy [org.*.mail.quarantine.release_requested.v1]',
        'email.policy [retry.email.quarantine.#]',
      ].sort(),
    );
    // A queued release is never dropped: work policy (reject-publish), dead letters to email.events.
    expect(queues.find((q) => q.name === 'email.quarantine')?.effective_policy_definition).toEqual(
      policyFor('work', 'email.quarantine'),
    );
    const engine = process.env.RABBITMQ_POLICY_ENGINE_USER || 'eg-policy-engine';
    for (const user of await consumerUsers('email.quarantine')) expect(user).toBe(engine);
  });

  it('email.campaigns is a lossy work queue without dead-lettered heads (v20) for the policy-engine campaigns role (eg-policy-engine) only', async () => {
    expect(queueDefinition('email.campaigns')).toMatchObject({
      role: 'work',
      homeExchange: 'email.policy',
      lossy: true,
      lossyDeadLetterHeads: false,
      consumer: {
        kind: 'ledger',
        ledgerName: 'policy-engine.campaigns',
        service: 'policy-engine',
      },
    });
    expect(bindingsOf('email.campaigns')).toEqual(
      [
        'email.security [org.*.mail.message.scanned.v1]',
        'email.policy [retry.email.campaigns.#]',
      ].sort(),
    );
    // Drop-head at 500 000 without dead-letter keys (like ato.mail): never blocks the relay.
    expect(queues.find((q) => q.name === 'email.campaigns')?.effective_policy_definition).toEqual({
      'delivery-limit': 20,
      overflow: 'drop-head',
      'max-length': 500_000,
    });
    const reached = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    expect(reached('email.policy', 'retry.email.campaigns.org.42.mail.message.scanned.v1')).toEqual(
      ['queue:email.campaigns'],
    );
    expect(
      reached('email.events', 'dead-letter.email.campaigns.org.42.mail.message.scanned.v1'),
    ).toEqual(['queue:email.dead-letter']);
    // Campaign events reach only the firehose (through email.events).
    for (const type of ['mail.campaign.detected.v1', 'mail.campaign.updated.v1']) {
      expect(reached('email.security', `org.42.${type}`), type).toEqual(['exchange:email.events']);
    }
    const engine = process.env.RABBITMQ_POLICY_ENGINE_USER || 'eg-policy-engine';
    for (const user of await consumerUsers('email.campaigns')) expect(user).toBe(engine);
  });

  it('routes the policy and quarantine events on the live bindings (v10/v11/v12): decision → firehose and webhook fanout, release request → email.quarantine, archive request → email.archive, notifications → email.notifications', () => {
    const route = (exchange: string, type: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, `org.42.${type}`))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    // v10 (step 5.3 Q2): the decision is a firehose event only.
    // v11 (step 6.2 §4.3): and the webhook fanout.
    expect(route('email.policy', 'mail.policy.decided.v1')).toEqual([
      'exchange:email.events',
      'queue:email.webhooks',
    ]);
    expect(route('email.policy', 'mail.quarantine.release_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.quarantine',
    ]);
    expect(route('email.policy', 'mail.quarantine.notification_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.notifications',
    ]);
    expect(route('email.archive', 'mail.message.archive_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.archive',
    ]);
    expect(route('email.policy', 'mail.policy.notification_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.notifications',
    ]);
    // The v1–v8 binding of the decision to email.archive is gone (pruned by init.mjs).
    expect(bindingsOf('email.archive')).toEqual(
      [
        'email.archive [org.*.mail.message.archive_requested.v1]',
        'email.archive [retry.email.archive.#]',
      ].sort(),
    );
    // v12 (step 8.1 A26): no longer dormant (see the email.archive case below).
    expect(queueDefinition('email.archive').role).toBe('work');
    // Retry hops on email.policy reach exactly their own queue.
    for (const queue of [
      'email.policy.evaluate',
      'email.notifications',
      'email.quarantine',
      'email.campaigns',
    ]) {
      const reached = bindings
        .filter(
          (b) =>
            b.source === 'email.policy' &&
            topicMatches(b.routing_key, `retry.${queue}.org.42.mail.message.scanned.v1`),
        )
        .map((b) => b.destination);
      expect(reached, queue).toEqual([queue]);
    }
  });

  it('email.archive is a lossy work queue (v12, step 8.1 A26) for the archive-worker (eg-archive) only', async () => {
    expect(queueDefinition('email.archive')).toMatchObject({
      role: 'work',
      homeExchange: 'email.archive',
      lossy: true,
      consumer: { kind: 'ledger', ledgerName: 'archive-worker.archive', service: 'archive-worker' },
      retry: {
        strategy: 'hold',
        maxAttempts: 10,
        baseDelayMs: 2_000,
        maxDelayMs: 60_000,
        maxRetryAgeMs: 24 * 3_600_000,
      },
    });
    // The applied policy is work-lossy: drop-head at 10 000 and at-most-once dead-lettering (the
    // relay never stalls on the archive; the worker reconciles from policy_execution_logs).
    expect(queues.find((q) => q.name === 'email.archive')?.effective_policy_definition).toEqual({
      'delivery-limit': 20,
      'dead-letter-exchange': 'email.events',
      'dead-letter-routing-key': 'dead-letter.email.archive',
      'dead-letter-strategy': 'at-most-once',
      overflow: 'drop-head',
      'max-length': 10_000,
    });
    expect(policyFor('work-lossy', 'email.archive')).toEqual(
      queues.find((q) => q.name === 'email.archive')?.effective_policy_definition,
    );
    // Retry hops on email.archive reach exactly email.archive; its dead letters email.dead-letter.
    const reached = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    expect(
      reached('email.archive', 'retry.email.archive.org.42.mail.message.archive_requested.v1'),
    ).toEqual(['queue:email.archive']);
    expect(
      reached('email.events', 'dead-letter.email.archive.org.42.mail.message.archive_requested.v1'),
    ).toEqual(['queue:email.dead-letter']);
    // Consumers (from WP3 on): the archive-worker role user only.
    const worker = process.env.RABBITMQ_ARCHIVE_USER || 'eg-archive';
    for (const user of await consumerUsers('email.archive')) expect(user).toBe(worker);
  });

  it('email.webhooks is a work queue (v11) for the webhook-worker fanout (eg-webhook) only', async () => {
    expect(queueDefinition('email.webhooks')).toMatchObject({
      role: 'work',
      homeExchange: 'email.events',
      consumer: { kind: 'ledger', ledgerName: 'webhook-worker.fanout', service: 'webhook-worker' },
    });
    expect(queueDefinition('email.webhooks').lossy).toBeUndefined();
    expect(bindingsOf('email.webhooks')).toEqual(
      [
        'email.ingestion [org.*.mail.message.received.v1]',
        'email.security [org.*.mail.message.scanned.v1]',
        'email.security [org.*.mail.attachment.sandbox_completed.v1]',
        'email.policy [org.*.mail.policy.decided.v1]',
        'email.delivery [org.*.mail.delivery.approved.v1]',
        'email.events [org.*.mail.message.state_changed.v1]',
        'email.events [org.*.domain.status.changed.v1]',
        'email.events [org.*.domain.dns.records_changed.v1]',
        // v13 (step 8.4 D16, D24).
        'email.security [org.*.security.incident.created.v1]',
        'email.security [org.*.security.incident.updated.v1]',
        'email.security [org.*.ato.account.risk.updated.v1]',
        'email.security [org.*.ato.response.completed.v1]',
        // v14 (step 8.2 D12).
        'email.events [org.*.integration.connection.health_changed.v1]',
        // v19 (step API-4 A8.3): API-mode copy detections.
        'email.security [org.*.mail.message.copy_detected.v1]',
        'email.events [retry.email.webhooks.#]',
      ].sort(),
    );
    // Never dropped: work policy (reject-publish at 1 000 000), dead letters to email.events.
    expect(queues.find((q) => q.name === 'email.webhooks')?.effective_policy_definition).toEqual(
      policyFor('work', 'email.webhooks'),
    );
    // Consumers (from WP2 on): the webhook-worker role user only.
    const worker = process.env.RABBITMQ_WEBHOOK_USER || 'eg-webhook';
    for (const user of await consumerUsers('email.webhooks')) expect(user).toBe(worker);
  });

  it('routes the v11 events on the live bindings: each source event once into email.webhooks, alerts to email.notifications, hops to their own queue', () => {
    const route = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    const onEvents = (key: string) =>
      bindings
        .filter((b) => b.source === 'email.events' && topicMatches(b.routing_key, key))
        .map((b) => b.destination)
        .sort();
    for (const [exchange, type] of [
      ['email.ingestion', 'mail.message.received.v1'],
      ['email.security', 'mail.message.scanned.v1'],
      ['email.policy', 'mail.policy.decided.v1'],
      ['email.delivery', 'mail.delivery.approved.v1'],
    ] as const) {
      expect(route(exchange, `org.42.${type}`), type).toContain('queue:email.webhooks');
      // The email.events copy of a forwarded event does not reach email.webhooks a second time.
      expect(onEvents(`org.42.${type}`), type).not.toContain('email.webhooks');
    }
    for (const type of [
      'mail.message.state_changed.v1',
      'domain.status.changed.v1',
      'domain.dns.records_changed.v1',
    ]) {
      expect(onEvents(`org.42.${type}`), type).toEqual(['email.analytics', 'email.webhooks']);
    }
    expect(route('email.policy', 'org.42.notification.alert_requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.notifications',
    ]);
    expect(onEvents('retry.email.webhooks.org.42.domain.dns.records_changed.v1')).toEqual([
      'email.webhooks',
    ]);
    expect(onEvents('dead-letter.email.webhooks.org.42.mail.message.received.v1')).toEqual([
      'email.dead-letter',
    ]);
    expect(onEvents('dead-letter.email.webhooks')).toEqual(['email.dead-letter']);
  });

  it('has the three ATO queues of v13 (step 8.4 D3) for the ato-worker (eg-ato) only', async () => {
    expect(
      Object.fromEntries(
        ['ato.events', 'ato.mail', 'ato.responses'].map((name) => [name, bindingsOf(name)]),
      ),
    ).toEqual({
      'ato.events': [
        'email.events [org.*.auth.account.changed.v1]',
        'email.events [org.*.auth.login.recorded.v1]',
        'email.events [org.*.smtp.auth.recorded.v1]',
        'email.events [org.*.smtp.submission.recorded.v1]',
        'email.security [retry.ato.events.#]',
      ],
      'ato.mail': [
        'email.security [org.*.mail.message.scanned.v1]',
        'email.security [retry.ato.mail.#]',
      ],
      'ato.responses': [
        'email.security [org.*.ato.response.requested.v1]',
        'email.security [retry.ato.responses.#]',
      ],
    });
    // ato.events and ato.responses never drop (work, reject-publish); ato.mail drops heads at
    // 500 000 WITHOUT dead-lettering them (no dead-letter keys in its applied policy).
    const effective = (name: string) =>
      queues.find((q) => q.name === name)?.effective_policy_definition;
    expect(effective('ato.events')).toEqual(policyFor('work', 'ato.events'));
    expect(effective('ato.responses')).toEqual(policyFor('work', 'ato.responses'));
    expect(effective('ato.mail')).toEqual({
      'delivery-limit': 20,
      overflow: 'drop-head',
      'max-length': 500_000,
    });
    // The v12 lossy policies are unchanged.
    expect(effective('email.archive')).toEqual(policyFor('work-lossy', 'email.archive'));
    expect(effective('scan.url.inspect')).toEqual(policyFor('work-lossy', 'scan.url.inspect'));
    expect(effective('scan.sandbox')).toEqual(policyFor('work-lossy', 'scan.sandbox'));
    const reached = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    // Sources published to email.events reach ato.events once; outputs reach their consumers.
    expect(reached('email.events', 'org.42.auth.login.recorded.v1')).toEqual([
      'queue:ato.events',
      'queue:email.analytics',
    ]);
    expect(reached('email.security', 'org.42.mail.message.scanned.v1')).toEqual([
      'exchange:email.events',
      'queue:ato.mail',
      // v20 (step ATP-5 C8): the campaign correlator.
      'queue:email.campaigns',
      'queue:email.policy.evaluate',
      'queue:email.webhooks',
    ]);
    expect(reached('email.security', 'org.42.ato.response.requested.v1')).toEqual([
      'exchange:email.events',
      'queue:ato.responses',
    ]);
    expect(reached('email.security', 'org.42.ato.notification.requested.v1')).toEqual([
      'exchange:email.events',
      'queue:email.notifications',
    ]);
    expect(reached('email.security', 'org.42.ato.restriction.changed.v1')).toEqual([
      'exchange:email.events',
    ]);
    // Hops: retries on email.security reach exactly their queue, dead letters email.dead-letter.
    for (const [queue, type] of [
      ['ato.events', 'auth.login.recorded.v1'],
      ['ato.mail', 'mail.message.scanned.v1'],
      ['ato.responses', 'ato.response.requested.v1'],
    ] as const) {
      expect(reached('email.security', `retry.${queue}.org.42.${type}`), queue).toEqual([
        `queue:${queue}`,
      ]);
      expect(reached('email.events', `dead-letter.${queue}.org.42.${type}`), queue).toEqual([
        'queue:email.dead-letter',
      ]);
    }
    // Consumers (from WP4 on): the ato-worker role user only.
    const worker = process.env.RABBITMQ_ATO_USER || 'eg-ato';
    for (const queue of ['ato.events', 'ato.mail', 'ato.responses']) {
      for (const user of await consumerUsers(queue)) expect(user, queue).toBe(worker);
    }
  });

  it('has the assistant.reports queue of v16 (step AI-6 D5) for the api report job consumer (eg-assistant) only', async () => {
    expect(queueDefinition('assistant.reports')).toMatchObject({
      role: 'work',
      homeExchange: 'email.policy',
      consumer: { kind: 'ledger', ledgerName: 'api-assistant.reports', service: 'api-assistant' },
    });
    expect(bindingsOf('assistant.reports')).toEqual([
      'email.policy [org.*.assistant.report.generate_requested.v1]',
      'email.policy [retry.assistant.reports.#]',
    ]);
    // A queued report job is never dropped (work, reject-publish).
    expect(queues.find((q) => q.name === 'assistant.reports')?.effective_policy_definition).toEqual(
      policyFor('work', 'assistant.reports'),
    );
    const reached = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    const type = 'assistant.report.generate_requested.v1';
    // The event reaches the consumer queue (and the firehose through email.events) only.
    expect(reached('email.policy', `org.42.${type}`)).toEqual([
      'exchange:email.events',
      'queue:assistant.reports',
    ]);
    // Hops: its retry reaches exactly its queue, its dead letters email.dead-letter.
    expect(reached('email.policy', `retry.assistant.reports.org.42.${type}`)).toEqual([
      'queue:assistant.reports',
    ]);
    expect(reached('email.events', `dead-letter.assistant.reports.org.42.${type}`)).toEqual([
      'queue:email.dead-letter',
    ]);
    // Consumers (from WP3 on, api-assistant pods or a host-run api): the eg-assistant user only.
    const worker = process.env.RABBITMQ_ASSISTANT_USER || 'eg-assistant';
    for (const user of await consumerUsers('assistant.reports')) expect(user).toBe(worker);
  });

  it('has the email.mailbox queue of v17 (step API-1 D7; v18 step API-3 C2.1 late signals) for the mailbox-worker copies role (eg-mailbox) only', async () => {
    expect(queueDefinition('email.mailbox')).toMatchObject({
      role: 'work',
      homeExchange: 'email.security',
      consumer: { kind: 'ledger', ledgerName: 'mailbox-worker.copies', service: 'mailbox-worker' },
    });
    expect(bindingsOf('email.mailbox')).toEqual([
      'email.security [org.*.mail.message.copy_scanned.v1]',
      'email.security [org.*.mail.threat.late_signal.v1]',
      'email.security [retry.email.mailbox.#]',
    ]);
    // A copy event is never dropped (work, reject-publish).
    expect(queues.find((q) => q.name === 'email.mailbox')?.effective_policy_definition).toEqual(
      policyFor('work', 'email.mailbox'),
    );
    const reached = (exchange: string, key: string) =>
      bindings
        .filter((b) => b.source === exchange && topicMatches(b.routing_key, key))
        .map((b) => `${b.destination_type}:${b.destination}`)
        .sort();
    const type = 'mail.message.copy_scanned.v1';
    // The event reaches the copies queue (and the firehose through email.events) only: never the
    // policy engine, the webhook fanout or the ATO mail feed.
    expect(reached('email.security', `org.42.${type}`)).toEqual([
      'exchange:email.events',
      'queue:email.mailbox',
    ]);
    expect(reached('email.security', `retry.email.mailbox.org.42.${type}`)).toEqual([
      'queue:email.mailbox',
    ]);
    expect(reached('email.events', `dead-letter.email.mailbox.org.42.${type}`)).toEqual([
      'queue:email.dead-letter',
    ]);
    // v18 (step API-3 C2.1): late signals take the same route; reporter feedback reaches only
    // email.notifications (and the firehose), never the copies queue.
    expect(reached('email.security', 'org.42.mail.threat.late_signal.v1')).toEqual([
      'exchange:email.events',
      'queue:email.mailbox',
    ]);
    expect(reached('email.policy', 'org.42.mail.report.feedback_requested.v1')).toEqual(
      reached('email.policy', 'org.42.mail.quarantine.notification_requested.v1'),
    );
    expect(reached('email.policy', 'org.42.mail.report.feedback_requested.v1')).toContain(
      'queue:email.notifications',
    );
    // v19 (step API-4 A8.3): copy detections reach the webhook fanout (and the firehose), never
    // the copies queue.
    expect(reached('email.security', 'org.42.mail.message.copy_detected.v1')).toEqual([
      'exchange:email.events',
      'queue:email.webhooks',
    ]);
    // Consumers (from WP3 on): the eg-mailbox user only.
    const worker = process.env.RABBITMQ_MAILBOX_USER || 'eg-mailbox';
    for (const user of await consumerUsers('email.mailbox')) expect(user).toBe(worker);
  });

  it('init.mjs prunes a binding on a topology queue that the definitions do not have', async () => {
    // The v2 binding scan.auth lost in v3, re-added by hand as on a broker upgraded from v2.
    const stray = {
      source: 'email.ingestion',
      destination: 'scan.auth',
      routing_key: 'org.*.mail.message.parsed.v1',
    };
    await api.bindQueue(vhost, stray.source, stray.destination, stray.routing_key);
    const has = async () =>
      (await api.bindings(vhost)).some(
        (b) =>
          b.source === stray.source &&
          b.destination === stray.destination &&
          b.routing_key === stray.routing_key,
      );
    expect(await has()).toBe(true);
    const dryRun = await runInit(['--prune-dry-run', '--vhost', vhost]);
    expect(dryRun).toMatch(/scan\.auth/);
    expect(await has()).toBe(true);
    const output = await runInit(['--vhost', vhost]);
    expect(output).toContain(`1 binding(s) on topology objects of ${vhost} were removed`);
    expect(await has()).toBe(false);
    expect((await api.bindings(vhost)).filter((b) => b.source !== '')).toHaveLength(
      TOPOLOGY_BINDINGS,
    );
    await api.purge(vhost, 'scan.auth');
  });
});
