#!/usr/bin/env node
// Static checks of the single-node overlay (step K3S-1 §6 WP1; docs/deployment/single-node-k3s.md).
//
//   node scripts/check-overlay.mjs [--secrets <generated/secrets.yaml>] [--dump <dir>]
//
// --dump writes every rendered phase and the tls-byo variant to <dir> (for kubeconform).
//
// Renders every phase (scripts/render.sh) and both TLS components, then fails on:
//   - the resource budget of D7 (requests <= 12 CPU and <= 40 GiB, memory limits <= 54 GiB;
//     Deployments and StatefulSets at their replica counts; the table is printed);
//   - an image with `:latest` or without a tag;
//   - a test seam in the shipped render (host.docker.internal, *.test names, snakeoil, test-ca,
//     minio, APP_ENV=local) outside the verbatim copies of repository config files;
//   - a Node service pod that does not get APP_ENV=production;
//   - a secretName / secretKeyRef / envFrom secretRef / items key / *_FILE path that
//     generate-secrets.mjs does not produce (its SECRET_TEMPLATE is imported); with --secrets, a
//     key missing from that generated file as well;
//   - a data-tier or mail-edge Service whose pods no ingress allow NetworkPolicy selects, a
//     missing default-deny, or a DB/Redis/RabbitMQ client pod missing from the allow policies;
//     an ingress rule admitting the namespace eg-monitoring without a podSelector (every
//     monitoring pod), or admitting it to OpenSearch 9200;
//   - a host port outside postfix/postfix-outbound, a base workload that lost runAsNonRoot;
//   - RECONCILE_QUEUES without the 13 ledger queues (MAIL-04);
//   - site.env URLs that do not match their host keys;
//   - any file of the shipped overlay referencing test/single-node-smoke;
//   - WP2 (monitoring, backup): a rule file of infrastructure/monitoring/rules missing from the
//     Prometheus rule ConfigMaps, a `job` label used by a rule expression that the in-cluster
//     scrape config does not produce, the backup CronJob not on the replica / shipper not on the
//     primary, a backup or monitoring workload without pinned images (covered by 2.); the
//     namespace eg-monitoring without its ingress default-deny, or Alertmanager admitting any
//     client other than Prometheus.
// YAML is parsed with the repository's `yaml` package (resolved through apps/api), no new
// dependency. Prints names and numbers only, never Secret values.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { allSecretSpecs } from './generate-secrets.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const OVERLAY = resolve(HERE, '..');
const REPO = resolve(OVERLAY, '../../../..');
const YAML = createRequire(join(REPO, 'apps/api/package.json'))('yaml');

const args = process.argv.slice(2);
const secretsFile = args.includes('--secrets')
  ? resolve(args[args.indexOf('--secrets') + 1])
  : null;

const dumpDir = args.includes('--dump') ? resolve(args[args.indexOf('--dump') + 1]) : null;

const failures = [];
const fail = (message) => failures.push(message);

// ------------------------------------------------------------------------ rendering
function renderDir(dir) {
  const out = execFileSync(
    'kubectl',
    ['kustomize', '--load-restrictor', 'LoadRestrictionsNone', dir],
    {
      encoding: 'utf8',
      maxBuffer: 64 * 1024 * 1024,
    },
  );
  return YAML.parseAllDocuments(out)
    .map((doc) => doc.toJS())
    .filter(Boolean);
}
function renderPhase(phase) {
  const out = execFileSync(join(HERE, 'render.sh'), [phase], {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  return YAML.parseAllDocuments(out)
    .map((doc) => doc.toJS())
    .filter(Boolean);
}

/** The root kustomization with components/tls-byo instead of tls-letsencrypt, in generated/. */
function renderTlsByo() {
  const root = YAML.parse(readFileSync(join(OVERLAY, 'kustomization.yaml'), 'utf8'));
  const dir = join(OVERLAY, 'generated', '.check', 'tls-byo');
  mkdirSync(dir, { recursive: true });
  const up = relative(dir, OVERLAY);
  const fix = (p) => join(up, p);
  root.resources = root.resources.map(fix);
  root.components = root.components.map((c) =>
    fix(c === 'components/tls-letsencrypt' ? 'components/tls-byo' : c),
  );
  for (const gen of root.configMapGenerator ?? []) if (gen.envs) gen.envs = gen.envs.map(fix);
  for (const patch of root.patches ?? []) if (patch.path) patch.path = fix(patch.path);
  writeFileSync(join(dir, 'kustomization.yaml'), YAML.stringify(root));
  try {
    return renderDir(dir);
  } finally {
    rmSync(join(OVERLAY, 'generated', '.check'), { recursive: true, force: true });
  }
}

const phases = {};
for (const phase of ['cluster', 'data', 'migrate', 'apps', 'monitoring', 'backup']) {
  const dir = phase === 'apps' ? OVERLAY : join(OVERLAY, phase);
  try {
    statSync(join(dir, 'kustomization.yaml'));
  } catch {
    if (['monitoring', 'backup'].includes(phase)) continue; // WP2 phases
    fail(`phase ${phase}: no kustomization.yaml`);
    continue;
  }
  try {
    phases[phase] = renderPhase(phase);
  } catch (error) {
    fail(`phase ${phase}: render failed: ${String(error.message).split('\n')[0]}`);
  }
}
let byo = [];
try {
  byo = renderTlsByo();
  if (byo.some((d) => d.kind === 'Certificate')) fail('tls-byo render still has Certificates');
} catch (error) {
  fail(`tls-byo render failed: ${String(error.message).split('\n')[0]}`);
}
if (dumpDir) {
  mkdirSync(dumpDir, { recursive: true });
  for (const [phase, docs] of Object.entries({ ...phases, 'apps-tls-byo': byo })) {
    writeFileSync(
      join(dumpDir, `${phase}.yaml`),
      docs.map((d) => YAML.stringify(d, { version: '1.1' })).join('---\n'),
    );
  }
}
const all = Object.values(phases).flat();
const apps = phases.apps ?? [];
console.log(
  `rendered: ${Object.entries(phases)
    .map(([p, docs]) => `${p}=${docs.length}`)
    .join(' ')} tls-byo=${byo.length}`,
);

// ------------------------------------------------------------------------ helpers
const WORKLOADS = ['Deployment', 'StatefulSet', 'Job', 'CronJob', 'DaemonSet'];
const podTemplate = (d) =>
  d.kind === 'CronJob' ? d.spec.jobTemplate.spec.template : d.spec.template;
const containersOf = (spec) => [...(spec.initContainers ?? []), ...(spec.containers ?? [])];
const workloads = all.filter((d) => WORKLOADS.includes(d.kind));
const isNodeImage = (image) =>
  /\/email-gateway\/|^email-gateway\//.test(image) && !/postfix|mail-sink|\/backup:/.test(image);

function cpu(value) {
  if (value === undefined) return 0;
  const s = String(value);
  return s.endsWith('m') ? Number(s.slice(0, -1)) / 1000 : Number(s);
}
function mem(value) {
  if (value === undefined) return 0;
  const m = /^(\d+(?:\.\d+)?)(Ki|Mi|Gi|Ti|k|M|G)?$/.exec(String(value));
  if (!m) return NaN;
  const f =
    { Ki: 2 ** 10, Mi: 2 ** 20, Gi: 2 ** 30, Ti: 2 ** 40, k: 1e3, M: 1e6, G: 1e9 }[m[2]] ?? 1;
  return Number(m[1]) * f;
}
const gib = (bytes) => (bytes / 2 ** 30).toFixed(2);

function selectorMatches(selector, labels) {
  if (!selector) return false;
  for (const [k, v] of Object.entries(selector.matchLabels ?? {}))
    if (labels[k] !== v) return false;
  for (const e of selector.matchExpressions ?? []) {
    const has = Object.hasOwn(labels, e.key);
    if (e.operator === 'In' && !(has && e.values.includes(labels[e.key]))) return false;
    if (e.operator === 'NotIn' && has && e.values.includes(labels[e.key])) return false;
    if (e.operator === 'Exists' && !has) return false;
    if (e.operator === 'DoesNotExist' && has) return false;
  }
  return true;
}

// ------------------------------------------------------------------------ 1. budget (D7)
{
  const rows = [];
  let reqCpu = 0;
  let reqMem = 0;
  let limMem = 0;
  for (const phase of ['data', 'apps', 'monitoring', 'backup']) {
    for (const d of phases[phase] ?? []) {
      if (!['Deployment', 'StatefulSet', 'DaemonSet'].includes(d.kind)) continue;
      const replicas = d.kind === 'DaemonSet' ? 1 : (d.spec.replicas ?? 1);
      let c = 0;
      let m = 0;
      let l = 0;
      for (const ct of containersOf(d.spec.template.spec)) {
        if (!ct.resources?.requests?.memory || !ct.resources?.limits?.memory) {
          fail(`${d.kind}/${d.metadata.name}/${ct.name}: memory request and limit required`);
        }
        c += cpu(ct.resources?.requests?.cpu);
        m += mem(ct.resources?.requests?.memory);
        l += mem(ct.resources?.limits?.memory);
      }
      rows.push([
        `${d.kind}/${d.metadata.name}`,
        replicas,
        c * replicas,
        m * replicas,
        l * replicas,
      ]);
      reqCpu += c * replicas;
      reqMem += m * replicas;
      limMem += l * replicas;
    }
  }
  rows.sort((a, b) => b[4] - a[4]);
  console.log('\nresource budget (replicas x containers):');
  console.log(
    '  workload                                   rep  cpu-req  mem-req  mem-limit (GiB)',
  );
  for (const [name, rep, c, m, l] of rows) {
    console.log(
      `  ${name.padEnd(42)} ${String(rep).padStart(3)} ${c.toFixed(2).padStart(8)} ${gib(m).padStart(8)} ${gib(l).padStart(10)}`,
    );
  }
  console.log(
    `  ${'TOTAL'.padEnd(42)}     ${reqCpu.toFixed(2).padStart(8)} ${gib(reqMem).padStart(8)} ${gib(limMem).padStart(10)}`,
  );
  console.log('  budget: requests <= 12 CPU, <= 40 GiB; memory limits <= 54 GiB');
  if (reqCpu > 12) fail(`CPU requests ${reqCpu.toFixed(2)} > 12`);
  if (reqMem > 40 * 2 ** 30) fail(`memory requests ${gib(reqMem)} GiB > 40`);
  if (limMem > 54 * 2 ** 30) fail(`memory limits ${gib(limMem)} GiB > 54`);
}

// ------------------------------------------------------------------------ 2. images
for (const d of workloads) {
  for (const ct of containersOf(podTemplate(d).spec)) {
    const image = String(ct.image ?? '');
    const lastSegment = image.split('/').pop();
    if (!lastSegment.includes(':') && !image.includes('@sha256:')) {
      fail(`${d.kind}/${d.metadata.name}/${ct.name}: image without a tag`);
    }
    if (/:latest(@|$)/.test(image))
      fail(`${d.kind}/${d.metadata.name}/${ct.name}: image uses :latest`);
  }
}

// ------------------------------------------------------------------------ 3. test seams
{
  // ConfigMaps that are verbatim copies of repository config files (they contain the test
  // profile branches of the entrypoints, which production never selects).
  const fileCopies =
    /^(rspamd-|rspamd-outbound-|mysql-config|mysql-init|mysql-grants-script|rabbitmq-|redis-dkim-entrypoint|clamav-config|prometheus-rules-|postfix-queue-metrics)/;
  const seams = [
    [/host\.docker\.internal/i, 'host.docker.internal'],
    [/\b[a-z0-9-]+\.test\b/i, '*.test name'],
    [/snakeoil/i, 'snakeoil'],
    [/test-ca/i, 'test-ca'],
    [/minio/i, 'minio'],
    [/APP_ENV["']?\s*[:=]\s*["']?local/, 'APP_ENV=local'],
  ];
  for (const d of all) {
    if (d.kind === 'ConfigMap' && fileCopies.test(d.metadata.name)) continue;
    const text = JSON.stringify(d);
    for (const [pattern, label] of seams) {
      if (pattern.test(text)) fail(`${d.kind}/${d.metadata.name}: test seam (${label})`);
    }
  }
}

// ------------------------------------------------------------------------ 4. APP_ENV
{
  const configMaps = new Map(
    all.filter((d) => d.kind === 'ConfigMap').map((d) => [d.metadata.name, d.data ?? {}]),
  );
  // Generated names carry a hash suffix: resolve by prefix as well.
  const cmData = (name) =>
    configMaps.get(name) ?? [...configMaps].find(([n]) => n.startsWith(`${name}-`))?.[1] ?? {};
  for (const d of workloads) {
    for (const ct of podTemplate(d).spec.containers) {
      if (!isNodeImage(String(ct.image))) continue;
      let appEnv;
      for (const from of ct.envFrom ?? []) {
        if (from.configMapRef) appEnv = cmData(from.configMapRef.name).APP_ENV ?? appEnv;
      }
      const explicit = (ct.env ?? []).find((e) => e.name === 'APP_ENV');
      if (explicit) appEnv = explicit.value;
      if (appEnv !== 'production') {
        fail(
          `${d.kind}/${d.metadata.name}/${ct.name}: APP_ENV is ${appEnv ?? 'unset'}, not production`,
        );
      }
    }
  }
}

// ------------------------------------------------------------------------ 5. secret coverage
{
  const template = new Map(allSecretSpecs().map((s) => [s.name, s]));
  const tlsSecrets = new Set([
    ...all.filter((d) => d.kind === 'Certificate').map((d) => d.spec.secretName),
    'admin-portal-tls',
    'api-tls',
    'click-service-tls',
    'mx-tls',
  ]);
  let generated = null;
  if (secretsFile) {
    generated = new Map();
    for (const doc of YAML.parseAllDocuments(readFileSync(secretsFile, 'utf8'))) {
      const s = doc.toJS();
      if (s?.kind === 'Secret')
        generated.set(s.metadata.name, new Set(Object.keys(s.stringData ?? s.data ?? {})));
    }
  }
  const check = (where, name, key, optional) => {
    if (tlsSecrets.has(name)) return;
    const spec = template.get(name);
    if (!spec) return fail(`${where}: Secret ${name} is not produced by generate-secrets.mjs`);
    if (key === null) return;
    const produced = Object.hasOwn(spec.keys, key);
    const absentOk = optional && ((spec.optionalAbsent ?? []).includes(key) || spec.optionalSecret);
    if (!produced && !absentOk)
      fail(`${where}: key ${name}/${key} is not produced by generate-secrets.mjs`);
    if (produced && generated && !generated.get(name)?.has(key)) {
      fail(`${where}: key ${name}/${key} missing from ${secretsFile}`);
    }
  };
  for (const d of workloads) {
    const spec = podTemplate(d).spec;
    const where = `${d.kind}/${d.metadata.name}`;
    const wholeMounts = new Map(); // volume name -> secret
    for (const v of spec.volumes ?? []) {
      const sources = v.secret
        ? [v.secret]
        : (v.projected?.sources ?? []).map((s) => s.secret).filter(Boolean);
      for (const s of sources) {
        const name = s.secretName ?? s.name;
        if (s.items) for (const it of s.items) check(where, name, it.key, s.optional);
        else {
          check(where, name, null, s.optional);
          wholeMounts.set(v.name, { name, optional: s.optional });
        }
      }
    }
    for (const ct of containersOf(spec)) {
      const paths = new Map();
      for (const m of ct.volumeMounts ?? []) {
        if (wholeMounts.has(m.name) && !m.subPath) paths.set(m.mountPath, wholeMounts.get(m.name));
      }
      for (const from of ct.envFrom ?? [])
        if (from.secretRef) check(where, from.secretRef.name, null, from.secretRef.optional);
      for (const e of ct.env ?? []) {
        const ref = e.valueFrom?.secretKeyRef;
        if (ref) check(where, ref.name, ref.key, ref.optional);
        if (typeof e.value === 'string') {
          for (const [mountPath, secret] of paths) {
            if (e.value.startsWith(`${mountPath}/`)) {
              check(where, secret.name, e.value.slice(mountPath.length + 1), secret.optional);
            }
          }
        }
      }
    }
  }
}

// ------------------------------------------------------------------------ 6. network policies
{
  const policies = apps.filter((d) => d.kind === 'NetworkPolicy');
  if (
    !policies.some(
      (p) =>
        p.metadata.name === 'default-deny-ingress' &&
        Object.keys(p.spec.podSelector ?? {}).length === 0,
    )
  ) {
    fail('NetworkPolicy default-deny-ingress (podSelector {}) missing');
  }
  const podLabels = new Map();
  for (const d of workloads) podLabels.set(d.metadata.name, podTemplate(d).metadata?.labels ?? {});
  const ingressAllows = policies.filter(
    (p) => (p.spec.policyTypes ?? []).includes('Ingress') && (p.spec.ingress ?? []).length > 0,
  );
  const guarded = new Set([
    'mysql',
    'mysql-replica',
    'redis',
    'redis-rspamd',
    'redis-dkim',
    'rabbitmq',
    'opensearch',
    'rspamd',
    'rspamd-outbound',
    'postfix',
    'postfix-outbound',
    'clamav',
    'smtp-adapter',
  ]);
  for (const svc of all.filter((d) => d.kind === 'Service' && guarded.has(d.metadata.name))) {
    const targets = workloads.filter((w) =>
      selectorMatches({ matchLabels: svc.spec.selector }, podLabels.get(w.metadata.name)),
    );
    if (targets.length === 0) fail(`Service/${svc.metadata.name}: selects no workload`);
    for (const w of targets) {
      if (
        !ingressAllows.some((p) =>
          selectorMatches(p.spec.podSelector, podLabels.get(w.metadata.name)),
        )
      ) {
        fail(
          `Service/${svc.metadata.name}: no ingress allow NetworkPolicy selects ${w.metadata.name}`,
        );
      }
    }
  }
  for (const s of guarded)
    if (!all.some((d) => d.kind === 'Service' && d.metadata.name === s))
      fail(`Service/${s} missing`);
  // Monitoring: each rule names the eg-monitoring pod it admits; OpenSearch (no auth) admits none.
  for (const p of ingressAllows) {
    for (const rule of p.spec.ingress ?? []) {
      for (const from of rule.from ?? []) {
        const ns = from.namespaceSelector?.matchLabels?.['kubernetes.io/metadata.name'];
        if (ns !== 'eg-monitoring') continue;
        if (!from.podSelector || Object.keys(from.podSelector).length === 0) {
          fail(`NetworkPolicy/${p.metadata.name}: admits every pod of eg-monitoring`);
        }
        if ((rule.ports ?? []).some((port) => port.port === 9200)) {
          fail(`NetworkPolicy/${p.metadata.name}: admits eg-monitoring to OpenSearch 9200`);
        }
      }
    }
  }
  // Clients: pods holding a DB / Redis / AMQP URL are listed in the allow policy of that store.
  const allowed = (policyName) => {
    const p = policies.find((x) => x.metadata.name === policyName);
    return (p?.spec.ingress ?? []).flatMap((r) =>
      (r.from ?? []).map((f) => f.podSelector).filter(Boolean),
    );
  };
  const clientRules = [
    ['allow-mysql-clients', /DATABASE_URL_FILE$/],
    ['allow-redis-clients', /^REDIS_URL_FILE$/],
    ['allow-rabbitmq-clients', /^RABBITMQ_.*URL_FILE$/],
  ];
  for (const [policyName, envPattern] of clientRules) {
    const selectors = allowed(policyName);
    for (const d of workloads) {
      const uses = containersOf(podTemplate(d).spec).some((ct) =>
        (ct.env ?? []).some((e) => envPattern.test(e.name)),
      );
      if (uses && !selectors.some((sel) => selectorMatches(sel, podLabels.get(d.metadata.name)))) {
        fail(
          `${d.kind}/${d.metadata.name}: uses ${envPattern} but is not admitted by ${policyName}`,
        );
      }
    }
  }
}

// ------------------------------------------------------------------------ 7. pod security
{
  for (const d of workloads) {
    const spec = podTemplate(d).spec;
    for (const ct of containersOf(spec)) {
      for (const port of ct.ports ?? []) {
        if (port.hostPort && !['postfix', 'postfix-outbound'].includes(d.metadata.name)) {
          fail(
            `${d.kind}/${d.metadata.name}: hostPort ${port.hostPort} outside the Postfix StatefulSets`,
          );
        }
      }
    }
    if (spec.hostNetwork || spec.hostPID || spec.hostIPC)
      fail(`${d.kind}/${d.metadata.name}: host namespaces`);
    const image = String(spec.containers[0].image);
    if (isNodeImage(image) && spec.securityContext?.runAsNonRoot !== true) {
      fail(`${d.kind}/${d.metadata.name}: Node service without runAsNonRoot`);
    }
  }
}

// ------------------------------------------------------------------------ 8. MAIL-04
{
  const LEDGER_QUEUES = [
    'email.received',
    'email.delivery.pending',
    'scan.spam',
    'scan.attachment',
    'scan.url',
    'scan.bec',
    'scan.dlp',
    'scan.sandbox.submissions',
    'email.policy.evaluate',
    'email.notifications',
    'email.quarantine',
    'ato.responses',
    'email.mailbox',
  ];
  const relay = apps.find((d) => d.kind === 'Deployment' && d.metadata.name === 'event-relay');
  const value =
    relay?.spec.template.spec.containers[0].env?.find((e) => e.name === 'RECONCILE_QUEUES')
      ?.value ?? '';
  const listed = new Set(value.split(',').map((q) => q.trim()));
  const missing = LEDGER_QUEUES.filter((q) => !listed.has(q));
  if (missing.length) fail(`event-relay RECONCILE_QUEUES misses ${missing.join(', ')}`);
}

// ------------------------------------------------------------------------ 9. site.env
{
  const site = new Map();
  for (const line of readFileSync(join(OVERLAY, 'site.env'), 'utf8').split('\n')) {
    const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
    if (m) site.set(m[1], m[2]);
  }
  const expect = (key, value) => {
    if (site.get(key) !== value) fail(`site.env ${key} must be ${value}`);
  };
  expect('APP_ENV', 'production');
  expect('PORTAL_PUBLIC_URL', `https://${site.get('PORTAL_HOST')}`);
  expect('URL_CLICK_BASE_URL', `https://${site.get('CLICK_HOST')}`);
  expect(
    'PROVIDER_CONSENT_REDIRECT_URL',
    `https://${site.get('PORTAL_HOST')}/integrations/providers/consent-callback`,
  );
  for (const cidr of ['10.42.0.0/16', '10.43.0.0/16']) {
    if (!(site.get('URL_FETCH_DENY_CIDRS') ?? '').split(',').includes(cidr)) {
      fail(`site.env URL_FETCH_DENY_CIDRS must include ${cidr}`);
    }
  }
  for (const key of [
    'ACME_EMAIL',
    'ALERT_EMAIL_TO',
    'ALERT_EMAIL_FROM',
    'BACKUP_AGE_RECIPIENTS',
    'MX_HOST',
  ]) {
    if (!site.get(key)) fail(`site.env ${key} missing`);
  }
}

// ------------------------------------------------------------------------ 10. no smoke overlay
{
  const walk = (dir) =>
    readdirSync(dir).flatMap((name) => {
      const path = join(dir, name);
      if (name === 'generated' || name === 'node_modules') return [];
      return statSync(path).isDirectory() ? walk(path) : [path];
    });
  for (const file of walk(OVERLAY)) {
    if (file === fileURLToPath(import.meta.url)) continue;
    if (readFileSync(file, 'utf8').includes('single-node-smoke')) {
      fail(`${relative(REPO, file)} references the TEST-ONLY smoke overlay`);
    }
  }
}

// ------------------------------------------------------------------------ 11. WP2 phases
if (phases.monitoring) {
  const mon = phases.monitoring;
  const ruleDir = join(REPO, 'infrastructure/monitoring/rules');
  const ruleFiles = readdirSync(ruleDir).filter((f) => f.endsWith('.rules.yml'));
  const mounted = new Set(
    mon
      .filter((d) => d.kind === 'ConfigMap' && d.metadata.name.startsWith('prometheus-rules-'))
      .flatMap((d) => Object.keys(d.data ?? {})),
  );
  for (const f of ruleFiles) {
    if (!mounted.has(f)) fail(`monitoring: rule file ${f} is not in a prometheus-rules ConfigMap`);
  }
  const cm = mon.find(
    (d) => d.kind === 'ConfigMap' && d.metadata.name.startsWith('prometheus-config'),
  );
  if (!cm) fail('monitoring: prometheus-config ConfigMap missing');
  else {
    const prom = YAML.parse(cm.data['prometheus.yml']);
    const jobs = new Set();
    for (const sc of prom.scrape_configs ?? []) {
      jobs.add(sc.job_name);
      for (const r of sc.relabel_configs ?? []) {
        if (r.target_label !== 'job') continue;
        if (r.replacement) jobs.add(r.replacement);
        // `job` copied from the Deployment name: every app name of the keep regex.
        else
          for (const k of sc.relabel_configs) {
            if (k.action === 'keep' && /;http/.test(k.regex ?? '')) {
              for (const m of k.regex.matchAll(/\(([^)]*)\);(?:http|admin)/g))
                for (const name of m[1].split('|')) jobs.add(name);
            }
          }
      }
    }
    for (const f of ruleFiles) {
      const doc = YAML.parse(readFileSync(join(ruleDir, f), 'utf8'));
      for (const group of doc.groups ?? []) {
        for (const rule of group.rules ?? []) {
          for (const m of String(rule.expr).matchAll(/\bjob\s*(=~|=)\s*"([^"]*)"/g)) {
            const names = m[1] === '=~' ? m[2].split('|') : [m[2]];
            for (const name of names) {
              if (/[.*+?[\]()]/.test(name)) continue; // a pattern, not a name
              if (!jobs.has(name)) {
                fail(
                  `monitoring: ${f} ${rule.alert ?? rule.record} uses job="${name}", not scraped`,
                );
              }
            }
          }
        }
      }
    }
  }
}
if (phases.monitoring) {
  const policies = phases.monitoring.filter((d) => d.kind === 'NetworkPolicy');
  const inMon = (p) => p.metadata.namespace === 'eg-monitoring';
  if (
    !policies.some(
      (p) =>
        inMon(p) &&
        Object.keys(p.spec.podSelector ?? {}).length === 0 &&
        (p.spec.policyTypes ?? []).includes('Ingress') &&
        (p.spec.ingress ?? []).length === 0,
    )
  ) {
    fail('monitoring: NetworkPolicy default-deny-ingress of eg-monitoring missing');
  }
  const amLabels = { 'app.kubernetes.io/name': 'alertmanager' };
  for (const p of policies.filter(
    (x) => inMon(x) && selectorMatches(x.spec.podSelector, amLabels),
  )) {
    for (const rule of p.spec.ingress ?? []) {
      const froms = rule.from ?? [];
      const onlyPrometheus =
        froms.length > 0 &&
        froms.every(
          (f) =>
            !f.namespaceSelector &&
            !f.ipBlock &&
            f.podSelector?.matchLabels?.['app.kubernetes.io/name'] === 'prometheus' &&
            Object.keys(f.podSelector).length === 1,
        );
      if (!onlyPrometheus) {
        fail(
          `monitoring: NetworkPolicy/${p.metadata.name} admits Alertmanager clients other than Prometheus`,
        );
      }
    }
  }
}
if (phases.backup) {
  const backup = phases.backup;
  const hostOf = (d) =>
    containersOf(podTemplate(d).spec)
      .flatMap((c) => c.env ?? [])
      .find((e) => e.name === 'MYSQL_HOST')?.value;
  const cron = backup.find((d) => d.kind === 'CronJob' && d.metadata.name === 'mysql-backup');
  const shipper = backup.find(
    (d) => d.kind === 'Deployment' && d.metadata.name === 'binlog-shipper',
  );
  if (!cron || hostOf(cron) !== 'mysql-replica')
    fail('backup: CronJob mysql-backup must dump the replica (MYSQL_HOST=mysql-replica)');
  if (!shipper || hostOf(shipper) !== 'mysql')
    fail('backup: Deployment binlog-shipper must stream from the primary (MYSQL_HOST=mysql)');
  if (cron && cron.spec.concurrencyPolicy !== 'Forbid')
    fail('backup: mysql-backup needs concurrencyPolicy Forbid');
  // The in-cluster key is write-only: no restore credentials in the backup phase.
  if (JSON.stringify(backup).includes('S3_RESTORE_'))
    fail('backup: restore credentials must never be deployed (operator-only, offline)');
}

if (failures.length > 0) {
  console.error(`\ncheck-overlay: ${failures.length} failure(s)`);
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}
console.log('\ncheck-overlay: OK');
