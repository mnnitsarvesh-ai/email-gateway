#!/usr/bin/env node
// Secrets of the single-node k3s target (step K3S-1 D6, ADR-0121; Node 22, no dependencies).
//
//   node scripts/generate-secrets.mjs [--out <dir>] [--site <site.env>] [--allow-placeholders]
//                                     [--import <dir>]
//
// Writes <dir>/secrets.yaml (mode 0600): one `kind: Secret` document (namespace email-gateway)
// for every Secret name and key the rendered overlay references (scripts/check-overlay.mjs
// compares the render against SECRET_TEMPLATE below). <dir> defaults to ../generated (git-ignored).
//
//   - Platform-owned values are random (crypto.randomBytes / generateKeyPairSync) in the format
//     each consumer validates: 48/64 hex characters as scripts/init-env.mjs and .env.example
//     (64-hex keys for the AES/HMAC keys, at most 32 characters for the MySQL replication
//     password), Ed25519/X25519 key pairs as base64url DER, connection URLs with the per-account
//     `connection_limit` of the design's DB budget.
//   - Owner inputs (S3 keys, relay password, optional provider/LLM keys) come from
//     <dir>/owner-inputs.env, created on the first run with REPLACE_ME_* placeholders. A value
//     `file:<path>` is read from that file (certificates, service-account JSON).
//   - Refuses to write secrets.yaml while a required owner input still holds a REPLACE_ME_
//     placeholder, unless --allow-placeholders (smoke installs only).
//   - Re-running keeps every value already in secrets.yaml (rotation is out of scope), including
//     an `optionalAbsent` rotation key (previous key / key id) written there.
//   - --import <dir>: values restored from a key-custody bundle (import-key-bundle.sh passes the
//     decrypted bundle's items/secret directory, files <dir>/<Secret>/<key>, namespace
//     email-gateway). They replace the kept or generated value of a platform-owned key (random,
//     constant or key pair) and add an `optionalAbsent` rotation key; an item that is not such a
//     key, or half of a key pair, is refused. Values derived from them are re-derived.
//   - The first run (no secrets.yaml yet) generates NEW key material and says so: on a replacement
//     machine the bundle must be imported before `deploy.sh data` (docs/runbooks/single-node.md
//     "Machine loss"), and deploy.sh refuses to replace live keys (check-live-keys.sh).
//   - Never prints a value: only Secret names, key counts and the names of missing inputs.
//   - WP2 (D8-D11): the backup account and write-only S3 key, the redis-dkim monitor password, and
//     the Secrets of the namespace eg-monitoring (exporter credentials copied from the platform
//     Secrets, the Alertmanager configuration rendered from site.env, also written to
//     <dir>/alertmanager.yml for `amtool check-config`).
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const NAMESPACE = 'email-gateway';
export const PLACEHOLDER_PREFIX = 'REPLACE_ME_';

// ------------------------------------------------------------------------ value specs
const hex = (length = 48) => ({ kind: 'hex', length });
const constant = (value) => ({ kind: 'const', value });
/** An owner input from owner-inputs.env; `optional` inputs may stay empty. */
const owner = (input, { optional = false } = {}) => ({ kind: 'owner', input, optional });
/** A value derived from other generated values (connection URLs, shared passwords). */
const derived = (fn) => ({ kind: 'derived', fn });
const keyPair = (curve, part, pair) => ({ kind: 'keypair', curve, part, pair });

const MYSQL = 'email-gateway-mysql';
const RABBIT = 'email-gateway-rabbitmq';
const VHOST = 'email-gateway';
const DB = 'email_gateway';

/** mysql://user:password@host:3306/db?connection_limit=N (hex passwords are URL-safe). */
const mysqlUrl = (userKey, passwordKey, host, limit) =>
  derived(
    (v) =>
      `mysql://${v(MYSQL, userKey)}:${v(MYSQL, passwordKey)}@${host}:3306/${v(MYSQL, 'database')}` +
      `?connection_limit=${limit}`,
  );
/** amqp URL of a RabbitMQ role user (users/passwords in email-gateway-rabbitmq-init). */
const amqpUrl = (role) =>
  derived(
    (v) =>
      `amqp://${v('email-gateway-rabbitmq-init', `RABBITMQ_${role}_USER`)}:` +
      `${v('email-gateway-rabbitmq-init', `RABBITMQ_${role}_PASSWORD`)}@rabbitmq:5672/${VHOST}`,
  );

/** RabbitMQ role users of init.mjs --users (default names of .env.example). */
const RABBIT_ROLES = {
  RELAY: 'eg-relay',
  EMAIL_WORKER: 'eg-email-worker',
  DELIVERY_WORKER: 'eg-delivery-worker',
  OPS: 'eg-ops',
  SCANNER: 'eg-scanner',
  URL_BROWSER: 'eg-url-browser',
  SANDBOX: 'eg-sandbox',
  POLICY_ENGINE: 'eg-policy-engine',
  NOTIFICATION: 'eg-notification',
  WEBHOOK: 'eg-webhook',
  ARCHIVE: 'eg-archive',
  ATO: 'eg-ato',
  ASSISTANT: 'eg-assistant',
  MAILBOX: 'eg-mailbox',
};

/**
 * Every Secret and key. `optionalAbsent` lists keys the manifests reference with
 * `optional: true` that are deliberately not written (previous keys during a rotation, optional
 * provider platform credentials); `optionalSecret` marks a Secret referenced only optionally.
 * Order matters for derived values: a derived key may use keys of earlier entries.
 */
export const SECRET_TEMPLATE = [
  {
    name: MYSQL,
    keys: {
      'root-password': hex(48),
      database: constant(DB),
      'app-user': constant('gateway_app'),
      'app-password': hex(48),
      'migrator-user': constant('gateway_migrator'),
      'migrator-password': hex(48),
      'reader-user': constant('gateway_reader'),
      'reader-password': hex(48),
      'replication-user': constant('gateway_repl'),
      // CHANGE REPLICATION SOURCE TO refuses passwords longer than 32 characters.
      'replication-password': hex(32),
      'click-user': constant('gateway_click'),
      'click-password': hex(48),
      'intel-user': constant('gateway_intel'),
      'intel-password': hex(48),
      'exporter-user': constant('gateway_exporter'),
      'exporter-password': hex(48),
    },
  },
  { name: 'email-gateway-redis', keys: { password: hex(48) } },
  {
    name: 'email-gateway-redis-dkim',
    keys: { 'writer-password': hex(48), 'reader-password': hex(48), 'probe-password': hex(48) },
  },
  {
    name: RABBIT,
    keys: {
      'admin-user': constant('gateway'),
      'admin-password': hex(48),
      // The broker's bootstrap admin as a conf.d file (mounted, never an environment variable).
      'default-user.conf': derived(
        (v) =>
          `default_user = ${v(RABBIT, 'admin-user')}\ndefault_pass = ${v(RABBIT, 'admin-password')}\n`,
      ),
    },
  },
  {
    // Environment of the rabbitmq-init Job (envFrom).
    name: 'email-gateway-rabbitmq-init',
    keys: {
      RABBITMQ_USER: derived((v) => v(RABBIT, 'admin-user')),
      RABBITMQ_PASSWORD: derived((v) => v(RABBIT, 'admin-password')),
      RABBITMQ_VHOST: constant(VHOST),
      ...Object.fromEntries(
        Object.entries(RABBIT_ROLES).flatMap(([role, user]) => [
          [`RABBITMQ_${role}_USER`, constant(user)],
          [`RABBITMQ_${role}_PASSWORD`, hex(48)],
        ]),
      ),
    },
  },
  {
    name: 'email-gateway-rspamd',
    keys: {
      'controller-password': hex(48),
      'controller-enable-password': hex(48),
      'spamhaus-dqs-key': owner('RSPAMD_SPAMHAUS_DQS_KEY', { optional: true }),
    },
  },
  {
    name: 'email-gateway-secrets',
    keys: {
      // DB budget (D2): api 10, api-assistant 5, every other app account 4, migrator 2.
      'database-url': mysqlUrl('app-user', 'app-password', 'mysql', 4),
      'database-url-api': mysqlUrl('app-user', 'app-password', 'mysql', 10),
      'database-url-assistant': mysqlUrl('app-user', 'app-password', 'mysql', 5),
      'database-read-url': mysqlUrl('reader-user', 'reader-password', 'mysql-replica', 4),
      'database-read-url-api': mysqlUrl('reader-user', 'reader-password', 'mysql-replica', 10),
      'database-read-url-assistant': mysqlUrl('reader-user', 'reader-password', 'mysql-replica', 5),
      'migration-database-url': mysqlUrl('migrator-user', 'migrator-password', 'mysql', 2),
      'intel-database-url': mysqlUrl('intel-user', 'intel-password', 'mysql', 4),
      'redis-url': derived((v) => `redis://:${v('email-gateway-redis', 'password')}@redis:6379/0`),
      'redis-dkim-url': derived(
        (v) =>
          `redis://dkim-writer:${v('email-gateway-redis-dkim', 'writer-password')}@redis-dkim:6379/0`,
      ),
      'redis-dkim-probe-url': derived(
        (v) =>
          `redis://dkim-probe:${v('email-gateway-redis-dkim', 'probe-password')}@redis-dkim:6379/0`,
      ),
      'rabbitmq-ops-url': amqpUrl('OPS'),
      'rabbitmq-assistant-url': amqpUrl('ASSISTANT'),
      'rabbitmq-archive-url': amqpUrl('ARCHIVE'),
      'rabbitmq-ato-url': amqpUrl('ATO'),
      'rabbitmq-policy-engine-url': amqpUrl('POLICY_ENGINE'),
      'rabbitmq-delivery-worker-url': amqpUrl('DELIVERY_WORKER'),
      'rabbitmq-email-worker-url': amqpUrl('EMAIL_WORKER'),
      'rabbitmq-scanner-url': amqpUrl('SCANNER'),
      'rabbitmq-relay-url': amqpUrl('RELAY'),
      'rabbitmq-mailbox-url': amqpUrl('MAILBOX'),
      'rabbitmq-notification-url': amqpUrl('NOTIFICATION'),
      'rabbitmq-webhook-url': amqpUrl('WEBHOOK'),
      'auth-jwt-secret': hex(64),
      'auth-token-pepper': hex(64),
      'data-encryption-key': hex(64),
      // Loop prevention HMAC of the X-Gateway-Trace header (smtp-adapter, delivery-worker).
      'gateway-trace-secret': hex(64),
      'notify-smtp-password': owner('NOTIFY_SMTP_PASSWORD'),
      'rspamd-controller-password': derived((v) =>
        v('email-gateway-rspamd', 'controller-password'),
      ),
    },
  },
  {
    name: 'email-gateway-click-db',
    keys: { 'database-url': mysqlUrl('click-user', 'click-password', 'mysql', 4) },
  },
  { name: 'email-gateway-rabbitmq-sandbox', keys: { url: amqpUrl('SANDBOX') } },
  { name: 'email-gateway-rabbitmq-url-browser', keys: { url: amqpUrl('URL_BROWSER') } },
  {
    name: 'email-gateway-s3-app',
    keys: {
      'access-key-id': owner('S3_APP_ACCESS_KEY_ID'),
      'secret-access-key': owner('S3_APP_SECRET_ACCESS_KEY'),
    },
  },
  {
    name: 'email-gateway-s3-archive-jobs',
    keys: {
      'access-key-id': owner('S3_ARCHIVE_JOBS_ACCESS_KEY_ID'),
      'secret-access-key': owner('S3_ARCHIVE_JOBS_SECRET_ACCESS_KEY'),
    },
  },
  {
    name: 'email-gateway-admin-portal-session',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  {
    name: 'email-gateway-api-cursor-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  { name: 'email-gateway-api-mode-notification-secret', keys: { secret: hex(64) } },
  { name: 'email-gateway-api-trusted-forwarder', keys: { token: hex(48) } },
  { name: 'email-gateway-archive-download-token-key', keys: { key: hex(64) } },
  {
    name: 'email-gateway-archive-export-signing',
    keys: {
      'private-key': keyPair('ed25519', 'private', 'archive-export'),
      'public-key': keyPair('ed25519', 'public', 'archive-export'),
    },
    optionalAbsent: ['previous-public-keys'],
  },
  {
    name: 'email-gateway-archive-root-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key', 'previous-key-id'],
  },
  // OpenSearch runs without its security plugin (D2) and ignores these; the apps require the
  // username/password pair to be set together, so they are still generated.
  { name: 'email-gateway-archive-search-api', keys: { password: hex(48) } },
  { name: 'email-gateway-archive-search-worker', keys: { password: hex(48) } },
  {
    name: 'email-gateway-assistant-llm',
    keys: {
      'anthropic-api-key': owner('ASSISTANT_ANTHROPIC_API_KEY', { optional: true }),
      'openai-api-key': owner('ASSISTANT_OPENAI_API_KEY', { optional: true }),
    },
  },
  {
    name: 'email-gateway-assistant-tenant-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  { name: 'email-gateway-ato-key', keys: { 'hmac-key': hex(48) } },
  { name: 'email-gateway-attachment-cache-key', keys: { 'hmac-key': hex(48) } },
  { name: 'email-gateway-bec-context-key', keys: { 'hmac-key': hex(64) } },
  {
    name: 'email-gateway-bec-llm',
    keys: { 'api-key': owner('BEC_LLM_API_KEY', { optional: true }) },
  },
  {
    name: 'email-gateway-dlp-evidence-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  { name: 'email-gateway-journal-intake-address-secret', keys: { secret: hex(64) } },
  {
    name: 'email-gateway-provider-credential-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  { name: 'email-gateway-provider-impact-token-key', keys: { key: hex(64) } },
  { name: 'email-gateway-provider-route-token-key', keys: { key: hex(64) } },
  {
    // Platform mail-flow app credentials (step 8.2). Empty until the platform has them.
    name: 'email-gateway-provider-platform',
    keys: {
      'm365-mailflow-cert.pem': owner('PROVIDER_M365_MAILFLOW_CERT_PEM', { optional: true }),
      'm365-mailflow-cert-thumbprint': owner('PROVIDER_M365_MAILFLOW_CERT_THUMBPRINT', {
        optional: true,
      }),
      'google-mailflow-sa-key.json': owner('PROVIDER_GOOGLE_MAILFLOW_SA_KEY_JSON', {
        optional: true,
      }),
    },
  },
  { name: 'email-gateway-quarantine-download-key', keys: { key: hex(64) } },
  { name: 'email-gateway-report-render-token', keys: { token: hex(48) } },
  {
    name: 'email-gateway-sandbox-keys',
    keys: {
      'sample-key': hex(64),
      'result-key': hex(64),
      'artifact-private-key': keyPair('x25519', 'private', 'sandbox-artifact'),
      'artifact-public-key': keyPair('x25519', 'public', 'sandbox-artifact'),
    },
    optionalAbsent: ['sample-key-previous'],
  },
  {
    // The sandbox's own bucket key (execution is disabled, SANDBOX_BACKEND=disabled).
    name: 'email-gateway-sandbox-s3',
    keys: {
      'access-key-id': owner('SANDBOX_S3_ACCESS_KEY_ID', { optional: true }),
      'secret-access-key': owner('SANDBOX_S3_SECRET_ACCESS_KEY', { optional: true }),
    },
  },
  { name: 'email-gateway-smtp-ato-key', keys: { 'username-hash-key': hex(48) } },
  {
    name: 'email-gateway-threat-intel-credential-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  { name: 'email-gateway-ti-cache-key', keys: { 'hmac-key': hex(48) } },
  { name: 'email-gateway-url-cache-key', keys: { 'hmac-key': hex(48) } },
  { name: 'email-gateway-url-egress-token', keys: { token: hex(48) } },
  {
    name: 'email-gateway-url-token-keys',
    keys: { current: hex(64), 'current-id': constant('1') },
    optionalAbsent: ['previous', 'previous-id'],
  },
  {
    name: 'email-gateway-webhook-secret-key',
    keys: { key: hex(64) },
    optionalAbsent: ['previous-key'],
  },
  // Referenced only with `optional: true` (whole Secret): ATO and mailbox platform credentials.
  { name: 'email-gateway-provider-ato-platform', keys: {}, optionalSecret: true },
  { name: 'email-gateway-provider-mailbox-platform', keys: {}, optionalSecret: true },
  // WP2 (backup, monitoring) entries follow in WP2_EXTENSIONS; entries of the same Secret name and
  // namespace are merged by allSecretSpecs().
];

const MONITORING = 'eg-monitoring';
const SECRETS_DIR = '/etc/alertmanager/secrets';

/**
 * Alertmanager configuration (step K3S-1 D11), rendered from site.env and the owner inputs. It
 * holds no secret itself: the relay password and the webhook URLs are files of the same Secret
 * (smtp_auth_password_file, url_file). Routing:
 *   - Watchdog only to the heartbeat webhook (external dead-man's switch), else nowhere;
 *   - BackupInProgress nowhere (it only inhibits the replica alerts during the nightly dump);
 *   - the optional webhook receives every other alert (continue);
 *   - severity=critical: email immediately (group_wait 30s, repeat 4h);
 *   - everything else (warnings): an email digest (group_wait 5m, group_interval 1h, repeat 24h).
 */
export function alertmanagerYaml(site, { webhook, heartbeat }) {
  const q = (value) => JSON.stringify(String(value ?? ''));
  const need = (key) => {
    const value = site.get(key) ?? '';
    if (!value) throw new Error(`site.env ${key} is required for the Alertmanager configuration`);
    return value;
  };
  const to = need('ALERT_EMAIL_TO')
    .split(',')
    .map((a) => a.trim())
    .filter(Boolean)
    .join(', ');
  const secure = site.get('NOTIFY_SMTP_SECURE') ?? 'starttls';
  const lines = [
    '# Generated by scripts/generate-secrets.mjs from site.env (step K3S-1 D11). No secret values:',
    '# the relay password and webhook URLs are files of the Secret alertmanager-config.',
    'global:',
    '  resolve_timeout: 5m',
    `  smtp_smarthost: ${q(`${need('NOTIFY_SMTP_HOST')}:${site.get('NOTIFY_SMTP_PORT') || '587'}`)}`,
    `  smtp_from: ${q(need('ALERT_EMAIL_FROM'))}`,
    `  smtp_hello: ${q(site.get('MX_HOST') || 'localhost')}`,
    `  smtp_require_tls: ${secure === 'none' ? 'false' : 'true'}`,
  ];
  if (site.get('NOTIFY_SMTP_USER')) {
    lines.push(
      `  smtp_auth_username: ${q(site.get('NOTIFY_SMTP_USER'))}`,
      `  smtp_auth_password_file: ${q(`${SECRETS_DIR}/smtp-password`)}`,
    );
  }
  lines.push(
    'route:',
    '  receiver: email-digest',
    '  group_by: [alertname, severity]',
    '  group_wait: 5m',
    '  group_interval: 1h',
    '  repeat_interval: 24h',
    '  routes:',
    '    - matchers: [\'alertname="Watchdog"\']',
    `      receiver: ${heartbeat ? 'heartbeat' : "'null'"}`,
    '      group_wait: 0s',
    '      group_interval: 1m',
    '      repeat_interval: 1m',
    '    - matchers: [\'alertname="BackupInProgress"\']',
    "      receiver: 'null'",
  );
  if (webhook) {
    lines.push(
      '    - matchers: [\'severity=~".+"\']',
      '      receiver: webhook',
      '      group_wait: 30s',
      '      group_interval: 5m',
      '      repeat_interval: 4h',
      '      continue: true',
    );
  }
  lines.push(
    '    - matchers: [\'severity="critical"\']',
    '      receiver: email-critical',
    '      group_wait: 30s',
    '      group_interval: 5m',
    '      repeat_interval: 4h',
    // Explicit catch-all: once the webhook route (continue) matched, the root receiver no longer
    // applies, so the digest needs its own route.
    '    - receiver: email-digest',
    'inhibit_rules:',
    '  # The nightly dump stops the replica SQL thread (D8): no lag/stopped page while it runs.',
    '  - source_matchers: [\'alertname="BackupInProgress"\']',
    '    target_matchers: [\'alertname=~"MysqlReplicationLagHigh|MysqlReplicationStopped"\']',
    '  # A critical alert silences the warning of the same alert and instance.',
    '  - source_matchers: [\'severity="critical"\']',
    '    target_matchers: [\'severity="warning"\']',
    '    equal: [alertname, instance]',
    'receivers:',
    "  - name: 'null'",
    '  - name: email-critical',
    '    email_configs:',
    `      - to: ${q(to)}`,
    '        send_resolved: true',
    "        headers: { Subject: '[email-gateway CRITICAL] {{ .GroupLabels.alertname }} ({{ .Alerts.Firing | len }} firing)' }",
    '  - name: email-digest',
    '    email_configs:',
    `      - to: ${q(to)}`,
    '        send_resolved: true',
    "        headers: { Subject: '[email-gateway] {{ .Status }}: {{ .GroupLabels.alertname }} ({{ .Alerts | len }})' }",
  );
  if (webhook) {
    lines.push(
      '  - name: webhook',
      '    webhook_configs:',
      `      - url_file: ${q(`${SECRETS_DIR}/webhook-url`)}`,
      '        send_resolved: true',
    );
  }
  if (heartbeat) {
    lines.push(
      '  - name: heartbeat',
      '    webhook_configs:',
      `      - url_file: ${q(`${SECRETS_DIR}/heartbeat-url`)}`,
      '        send_resolved: false',
    );
  }
  return `${lines.join('\n')}\n`;
}

/** Copies a value of another namespace's Secret (cross-namespace references do not exist). */
const copyOf = (secret, key, namespace = NAMESPACE) => derived((v) => v(secret, key, namespace));

/** WP2 (step K3S-1 D8-D11): backup, monitoring and alerting Secrets. */
export const WP2_EXTENSIONS = [
  {
    // Backup account of 01-users.sh (D8): mysql StatefulSet, mysql-replica-setup, mysql-grants,
    // and the backup pods.
    name: MYSQL,
    keys: { 'backup-user': constant('gateway_backup'), 'backup-password': hex(48) },
  },
  {
    // dkim-monitor ACL user of the redis-dkim entrypoint (D11), for the redis-exporter.
    name: 'email-gateway-redis-dkim',
    keys: { 'monitor-password': hex(48) },
  },
  {
    // Write-only backup key (D8): s3:PutObject (+ AbortMultipartUpload) under the backup prefix.
    name: 'email-gateway-s3-backup',
    keys: {
      'access-key-id': owner('S3_BACKUP_ACCESS_KEY_ID'),
      'secret-access-key': owner('S3_BACKUP_SECRET_ACCESS_KEY'),
    },
  },
  // ------------------------------------------------------------- namespace eg-monitoring (D11)
  {
    name: 'mysqld-exporter',
    namespace: MONITORING,
    keys: {
      user: copyOf(MYSQL, 'exporter-user'),
      password: copyOf(MYSQL, 'exporter-password'),
    },
  },
  {
    name: 'redis-exporter',
    namespace: MONITORING,
    keys: {
      'redis-password': copyOf('email-gateway-redis', 'password'),
      'dkim-monitor-password': copyOf('email-gateway-redis-dkim', 'monitor-password'),
    },
  },
  {
    // The inbound Rspamd controller's read password (Prometheus `Password` header from a file).
    name: 'prometheus-scrape',
    namespace: MONITORING,
    keys: { 'rspamd-controller-password': copyOf('email-gateway-rspamd', 'controller-password') },
  },
  {
    name: 'alertmanager-config',
    namespace: MONITORING,
    keys: {
      'smtp-password': copyOf('email-gateway-secrets', 'notify-smtp-password'),
      'webhook-url': owner('ALERT_WEBHOOK_URL', { optional: true }),
      'heartbeat-url': owner('HEARTBEAT_WEBHOOK_URL', { optional: true }),
      'alertmanager.yml': derived((v, site) =>
        alertmanagerYaml(site, {
          webhook: v('alertmanager-config', 'webhook-url') !== '',
          heartbeat: v('alertmanager-config', 'heartbeat-url') !== '',
        }),
      ),
    },
  },
];

/** Every Secret spec; entries with the same name and namespace are merged (keys in order). */
export function allSecretSpecs() {
  const merged = new Map();
  for (const entry of [...SECRET_TEMPLATE, ...WP2_EXTENSIONS]) {
    const id = `${entry.namespace ?? NAMESPACE}/${entry.name}`;
    const prior = merged.get(id);
    if (!prior) merged.set(id, { ...entry, keys: { ...entry.keys } });
    else {
      Object.assign(prior.keys, entry.keys);
      prior.optionalAbsent = [...(prior.optionalAbsent ?? []), ...(entry.optionalAbsent ?? [])];
    }
  }
  return [...merged.values()];
}

/** Owner inputs in file order, with a one-line hint each (owner-inputs.env). */
export function ownerInputs() {
  const seen = new Map();
  for (const secret of allSecretSpecs()) {
    for (const spec of Object.values(secret.keys)) {
      if (spec.kind === 'owner' && !seen.has(spec.input)) seen.set(spec.input, spec.optional);
    }
  }
  return seen;
}

// ------------------------------------------------------------------------ io helpers
function parseEnvFile(path) {
  const out = new Map();
  if (!existsSync(path)) return out;
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const match = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (match) out.set(match[1], match[2]);
  }
  return out;
}

/** Reads back the values of an earlier secrets.yaml (the format written below). */
export function parseExisting(path) {
  const values = new Map();
  if (!existsSync(path)) return values;
  let name = null;
  let namespace = NAMESPACE;
  let inData = false;
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    if (line === '---') {
      name = null;
      namespace = NAMESPACE;
      inData = false;
      continue;
    }
    let match = /^ {2}name: (.+)$/.exec(line);
    if (match && !inData) name = match[1];
    match = /^ {2}namespace: (.+)$/.exec(line);
    if (match && !inData) namespace = match[1];
    if (line === 'stringData:') {
      inData = true;
      continue;
    }
    match = /^ {2}("(?:[^"\\]|\\.)*"): ("(?:[^"\\]|\\.)*")$/.exec(line);
    if (inData && match && name) {
      values.set(`${namespace}/${name}/${JSON.parse(match[1])}`, JSON.parse(match[2]));
    }
  }
  return values;
}

function generateKeyPair(curve) {
  const { privateKey, publicKey } = generateKeyPairSync(curve);
  return {
    private: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url'),
    public: publicKey.export({ format: 'der', type: 'spki' }).toString('base64url'),
  };
}

function ownerValue(raw, baseDir) {
  if (raw.startsWith('file:')) {
    const path = resolve(baseDir, raw.slice('file:'.length));
    return readFileSync(path, 'utf8').trim();
  }
  return raw;
}

/**
 * Values of a decrypted key-custody bundle: <dir>/<Secret>/<key> files of the namespace
 * email-gateway, keyed `email-gateway/<Secret>/<key>`. Only platform-owned keys (random, constant,
 * key pair) and `optionalAbsent` rotation keys of the template may be imported.
 */
export function readImport(dir) {
  const specs = new Map(
    allSecretSpecs()
      .filter((s) => (s.namespace ?? NAMESPACE) === NAMESPACE)
      .map((s) => [s.name, s]),
  );
  const values = new Map();
  for (const name of readdirSync(dir)) {
    const spec = specs.get(name);
    if (!spec || !statSync(join(dir, name)).isDirectory()) {
      throw new Error(`--import: ${name} is not a Secret of generate-secrets.mjs`);
    }
    for (const key of readdirSync(join(dir, name))) {
      const keySpec = spec.keys[key];
      const importable =
        (keySpec && ['hex', 'const', 'keypair'].includes(keySpec.kind)) ||
        (!keySpec && (spec.optionalAbsent ?? []).includes(key));
      if (!importable) throw new Error(`--import: ${name}/${key} is not an importable key`);
      values.set(`${NAMESPACE}/${name}/${key}`, readFileSync(join(dir, name, key), 'utf8'));
    }
  }
  // A key pair is imported only as a whole.
  for (const spec of specs.values()) {
    const imported = Object.entries(spec.keys)
      .filter(([, k]) => k.kind === 'keypair')
      .map(([key]) => values.has(`${NAMESPACE}/${spec.name}/${key}`));
    if (imported.includes(true) && imported.includes(false)) {
      throw new Error(`--import: ${spec.name}: half of a key pair; the bundle must hold both`);
    }
  }
  return values;
}

// ------------------------------------------------------------------------ main
export function generate({
  outDir,
  allowPlaceholders,
  siteFile = join(HERE, '..', 'site.env'),
  importDir = null,
}) {
  const site = parseEnvFile(siteFile);
  mkdirSync(outDir, { recursive: true, mode: 0o700 });
  const secretsPath = join(outDir, 'secrets.yaml');
  const ownerPath = join(outDir, 'owner-inputs.env');
  const inputs = ownerInputs();

  if (!existsSync(ownerPath)) {
    const lines = [
      '# Owner inputs of generate-secrets.mjs (git-ignored; never commit). One KEY=value per line.',
      '# Replace every REPLACE_ME_* value; optional inputs may be left empty. `file:<path>` reads the',
      '# value from a file (certificates, service-account JSON). Re-run generate-secrets.mjs after',
      '# a change and re-apply generated/secrets.yaml.',
    ];
    for (const [input, optional] of inputs) {
      lines.push(optional ? `${input}=` : `${input}=${PLACEHOLDER_PREFIX}${input}`);
    }
    writeFileSync(ownerPath, `${lines.join('\n')}\n`, { mode: 0o600 });
    console.log(`Created ${ownerPath} with placeholders (mode 600).`);
  }
  const ownerEnv = parseEnvFile(ownerPath);
  const missing = [...inputs]
    .filter(([input, optional]) => {
      const value = ownerEnv.get(input) ?? '';
      return value.startsWith(PLACEHOLDER_PREFIX) || (!optional && value === '');
    })
    .map(([input]) => input);
  if (missing.length > 0 && !allowPlaceholders) {
    console.error(`Owner inputs still missing in ${ownerPath}: ${missing.join(', ')}`);
    console.error('Fill them in (or pass --allow-placeholders for a smoke install).');
    process.exitCode = 2;
    return false;
  }

  const firstRun = !existsSync(secretsPath);
  const existing = parseExisting(secretsPath);
  const imported = importDir ? readImport(importDir) : new Map();
  const values = new Map();
  const pairs = new Map();
  const lookup =
    (namespace) =>
    (secret, key, ns = namespace) => {
      const value = values.get(`${ns}/${secret}/${key}`);
      if (value === undefined) throw new Error(`${secret}/${key} is used before it is generated`);
      return value;
    };
  const documents = [];
  for (const secret of allSecretSpecs()) {
    if (secret.optionalSecret) continue;
    const namespace = secret.namespace ?? NAMESPACE;
    const entries = [];
    for (const [key, spec] of Object.entries(secret.keys)) {
      const id = `${namespace}/${secret.name}/${key}`;
      let value;
      if (spec.kind === 'owner') {
        // Owner inputs always follow owner-inputs.env (they are the owner's to change).
        value = ownerValue(ownerEnv.get(spec.input) ?? '', outDir);
      } else if (spec.kind === 'derived') {
        value = spec.fn(lookup(namespace), site);
      } else if (imported.has(id)) {
        value = imported.get(id);
      } else if (spec.kind === 'const') {
        value = spec.value;
      } else if (existing.has(id)) {
        value = existing.get(id);
      } else if (spec.kind === 'hex') {
        value = randomBytes(Math.ceil(spec.length / 2))
          .toString('hex')
          .slice(0, spec.length);
      } else if (spec.kind === 'keypair') {
        const pairId = `${namespace}/${spec.pair}`;
        if (!pairs.has(pairId)) pairs.set(pairId, generateKeyPair(spec.curve));
        value = pairs.get(pairId)[spec.part];
      } else {
        throw new Error(`${secret.name}/${key}: unknown spec ${spec.kind}`);
      }
      values.set(id, value);
      entries.push([key, value]);
    }
    // Rotation keys: kept from secrets.yaml or restored from the bundle (the import wins).
    for (const key of secret.optionalAbsent ?? []) {
      const id = `${namespace}/${secret.name}/${key}`;
      const value = imported.get(id) ?? existing.get(id);
      if (value !== undefined) {
        values.set(id, value);
        entries.push([key, value]);
      }
    }
    documents.push(
      [
        'apiVersion: v1',
        'kind: Secret',
        'metadata:',
        `  name: ${secret.name}`,
        `  namespace: ${namespace}`,
        '  labels:',
        '    app.kubernetes.io/part-of: email-gateway',
        '    app.kubernetes.io/managed-by: generate-secrets',
        'type: Opaque',
        'stringData:',
        ...entries.map(([key, value]) => `  ${JSON.stringify(key)}: ${JSON.stringify(value)}`),
      ].join('\n'),
    );
  }
  // A key pair is regenerated only as a whole: refuse a half-kept pair.
  for (const secret of allSecretSpecs()) {
    const namespace = secret.namespace ?? NAMESPACE;
    const kept = Object.entries(secret.keys)
      .filter(([, spec]) => spec.kind === 'keypair')
      .map(([key]) => {
        const id = `${namespace}/${secret.name}/${key}`;
        return existing.has(id) || imported.has(id);
      });
    if (kept.includes(true) && kept.includes(false)) {
      throw new Error(`${secret.name}: key pair half present in ${secretsPath}; restore it`);
    }
  }
  const header =
    '# Generated by scripts/generate-secrets.mjs (step K3S-1 D6). SECRET VALUES: never commit,\n' +
    '# never paste. Apply: kubectl --kubeconfig <file> apply -f generated/secrets.yaml\n';
  writeFileSync(secretsPath, `${header}---\n${documents.join('\n---\n')}\n`, { mode: 0o600 });
  chmodSync(secretsPath, 0o600);
  // A copy of the Alertmanager configuration for `amtool check-config` (it holds no secret: the
  // relay password and webhook URLs are separate files of the Secret).
  const amConfig = values.get(`${MONITORING}/alertmanager-config/alertmanager.yml`);
  if (amConfig) writeFileSync(join(outDir, 'alertmanager.yml'), amConfig, { mode: 0o600 });
  console.log(
    `Wrote ${secretsPath} (mode 600): ${documents.length} Secrets` +
      (missing.length > 0 ? `; placeholders kept for: ${missing.join(', ')}` : '') +
      (imported.size > 0 ? `; ${imported.size} values restored from the key bundle` : ''),
  );
  if (firstRun && imported.size === 0) {
    console.warn(
      'NOTE: first run, NEW key material generated (data encryption key, archive root key, ...).\n' +
        'Recovering an existing installation on a replacement machine? Do NOT apply this file:\n' +
        'import the key-custody bundle first (scripts/import-key-bundle.sh; runbook\n' +
        'docs/runbooks/single-node.md "Machine loss"). Data encrypted under the old keys is\n' +
        'unreadable with new ones.',
    );
  }
  return true;
}

function parseArgs(argv) {
  const options = {
    outDir: resolve(HERE, '..', 'generated'),
    allowPlaceholders: false,
    siteFile: resolve(HERE, '..', 'site.env'),
    importDir: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--allow-placeholders') options.allowPlaceholders = true;
    else if (argv[i] === '--site') {
      options.siteFile = resolve(argv[i + 1] ?? '');
      i += 1;
    } else if (argv[i] === '--import') {
      options.importDir = resolve(argv[i + 1] ?? '');
      i += 1;
    } else if (argv[i] === '--out') {
      options.outDir = resolve(argv[i + 1] ?? '');
      i += 1;
    } else {
      throw new Error(`unknown argument ${JSON.stringify(argv[i])}`);
    }
  }
  return options;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  generate(parseArgs(process.argv.slice(2)));
}
