#!/usr/bin/env node
// TEST-ONLY kubectl stand-in for test/key-bundle/run.sh (step K3S-1 D10). Serves the "live"
// Secrets from a generated secrets.yaml ($FAKE_KUBE_SECRETS; missing file = a new, empty cluster)
// and the apps ConfigMap's ARCHIVE_ROOT_KEY_ID ($FAKE_KUBE_ARCHIVE_ROOT_KEY_ID). Supports only the
// calls the key-bundle scripts make; `kustomize` is passed to the real kubectl ($REAL_KUBECTL).
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { parseExisting } from '../../overlays/single-node/scripts/generate-secrets.mjs';

const argv = process.argv.slice(2);
const args = [];
let namespace = 'default';
for (let i = 0; i < argv.length; i += 1) {
  if (argv[i] === '--kubeconfig') i += 1;
  else if (argv[i] === '-n') namespace = argv[(i += 1)];
  else args.push(argv[i]);
}
const out = (text) => process.stdout.write(text);
const fail = (message) => {
  process.stderr.write(`fake-kubectl: ${message}\n`);
  process.exit(1);
};
const option = (name) => {
  const arg = args.find((a) => a.startsWith(`${name}=`));
  if (arg) return arg.slice(name.length + 1);
  const at = args.indexOf(name);
  return at >= 0 ? args[at + 1] : undefined;
};

if (args[0] === 'kustomize') {
  execFileSync(process.env.REAL_KUBECTL ?? 'kubectl', argv, { stdio: 'inherit' });
} else if (args[0] === 'config' && args[1] === 'view') {
  out('https://fake-cluster.invalid:6443');
} else if (args[0] === 'config' && args[1] === 'current-context') {
  out('fake\n');
} else if (args[0] === 'get' && args[1] === 'secret') {
  const file = process.env.FAKE_KUBE_SECRETS ?? '';
  const values = file && existsSync(file) ? parseExisting(file) : new Map();
  const prefix = `${namespace}/${args[2]}/`;
  if (![...values.keys()].some((k) => k.startsWith(prefix))) {
    fail(`secrets "${args[2]}" not found`);
  }
  const key = /index \.data "([^"]+)"/.exec(option('-o') ?? '')?.[1];
  if (!key) fail('unsupported output');
  const value = values.get(`${prefix}${key}`);
  out(value === undefined ? '<no value>' : Buffer.from(value, 'utf8').toString('base64'));
} else if (args[0] === 'get' && args[1] === 'deploy') {
  out('email-gateway-config-fake');
} else if (args[0] === 'get' && args[1] === 'configmap') {
  const key = /index \.data "([^"]+)"/.exec(option('-o') ?? '')?.[1];
  if (key !== 'ARCHIVE_ROOT_KEY_ID') fail('unsupported ConfigMap key');
  out(process.env.FAKE_KUBE_ARCHIVE_ROOT_KEY_ID ?? 'r1');
} else {
  fail(`unsupported call: ${args.join(' ')}`);
}
