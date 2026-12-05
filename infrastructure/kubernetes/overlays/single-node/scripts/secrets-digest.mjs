#!/usr/bin/env node
// SHA-256 digests of values in a generated secrets.yaml (step K3S-1 D10; check-live-keys.sh).
//
//   node scripts/secrets-digest.mjs <secrets.yaml> <Secret>/<key> ...
//
// Prints one line per argument, `<Secret>/<key> <sha256 hex | absent>`, for the namespace
// email-gateway. Never prints a value.
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { NAMESPACE, parseExisting } from './generate-secrets.mjs';

const [file, ...items] = process.argv.slice(2);
if (!file || items.length === 0) {
  console.error('usage: secrets-digest.mjs <secrets.yaml> <Secret>/<key> ...');
  process.exit(64);
}
const values = parseExisting(resolve(file));
for (const item of items) {
  const value = values.get(`${NAMESPACE}/${item}`);
  const digest =
    value === undefined || value === ''
      ? 'absent'
      : createHash('sha256').update(value, 'utf8').digest('hex');
  console.log(`${item} ${digest}`);
}
