import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { z } from 'zod';

/**
 * Source credential custody (docs/plan/steps/39-atp-threat-intelligence.md TI11, ADR-0108): the
 * `ProviderCredentialCipher` construction (ADR-0077) with the dedicated key
 * `THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY` (64 hex) and `_PREVIOUS` (decrypt only): AES-256-GCM,
 * 12-byte IV, output `v1.<kid>.<iv>.<tag>.<ciphertext>` (base64url parts), key id `k` + 7 hex of
 * SHA-256(key), AAD `threat-intel-credential:v1:<sourcePublicId>:<credentialVersion>` (a
 * ciphertext copied to another source or version never decrypts). The api encrypts and never
 * decrypts; the intel-worker decrypts per run. Errors carry no detail and never a value.
 */

const VERSION = 'v1';
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_HEX = /^[0-9a-fA-F]{64}$/;
const PART = /^[A-Za-z0-9_-]+$/;
const KID = /^k[0-9a-f]{7}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** Largest plaintext document (bytes). */
export const TI_CREDENTIAL_MAX_BYTES = 4096;

export type ThreatIntelCredentialKeyName =
  'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY' | 'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS';

/** Malformed key material at construction; names the key, never its value. */
export class ThreatIntelCredentialKeyError extends Error {
  override readonly name = 'ThreatIntelCredentialKeyError';
  constructor(key: ThreatIntelCredentialKeyName, reason = 'must be 32 bytes (64 hex characters)') {
    super(`${key} ${reason}`);
  }
}

/** A malformed, tampered or undecryptable ciphertext, or one bound to another AAD. No detail. */
export class ThreatIntelCredentialCipherError extends Error {
  override readonly name = 'ThreatIntelCredentialCipherError';
  constructor() {
    super('Unable to decrypt the threat-intelligence source credential');
  }
}

/** A credential document that does not match its kind's schema; names the field, never a value. */
export class ThreatIntelCredentialInvalidError extends Error {
  override readonly name = 'ThreatIntelCredentialInvalidError';
  constructor(readonly field: string) {
    super(`Invalid threat-intelligence source credential: ${field}`);
  }
}

/** Printable ASCII without CR/LF/controls (header-safe), 1..2048. */
const headerSafe = z
  .string()
  .min(1)
  .max(2048)
  .refine((v) => /^[\x20-\x7e]+$/.test(v), 'printable ASCII only');

export const tiCredentialSchema = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('header'), value: headerSafe }),
  z.strictObject({
    kind: z.literal('bearer'),
    value: headerSafe.refine((v) => !/\s/.test(v), 'no whitespace'),
  }),
  z.strictObject({
    kind: z.literal('basic'),
    username: z
      .string()
      .min(1)
      .max(256)
      .refine((v) => /^[\x20-\x7e]+$/.test(v) && !v.includes(':'), 'printable ASCII without ":"'),
    password: z
      .string()
      .min(1)
      .max(1024)
      .refine((v) => /^[\x20-\x7e]+$/.test(v), 'printable ASCII only'),
  }),
]);
export type ThreatIntelCredential = z.infer<typeof tiCredentialSchema>;

/** Validates a credential document (`ThreatIntelCredentialInvalidError` names the field). */
export function parseThreatIntelCredential(input: unknown): ThreatIntelCredential {
  const parsed = tiCredentialSchema.safeParse(input);
  if (!parsed.success) {
    const path = parsed.error.issues[0]?.path;
    throw new ThreatIntelCredentialInvalidError(
      path && path.length > 0 ? String(path.at(-1)) : 'credential',
    );
  }
  if (Buffer.byteLength(JSON.stringify(parsed.data), 'utf8') > TI_CREDENTIAL_MAX_BYTES) {
    throw new ThreatIntelCredentialInvalidError('credential');
  }
  return parsed.data;
}

/** `^[A-Za-z][A-Za-z0-9-]{0,63}$`, never Host, Content-Length, Cookie, Proxy-* or hop-by-hop. */
export const TI_AUTH_HEADER_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const REFUSED_HEADER_NAMES = new Set([
  'host',
  'content-length',
  'content-type',
  'cookie',
  'connection',
  'keep-alive',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'user-agent',
  'accept-encoding',
  'accept',
  'if-none-match',
  'if-modified-since',
]);

export function isValidAuthHeaderName(name: string): boolean {
  if (!TI_AUTH_HEADER_NAME_PATTERN.test(name)) return false;
  const lower = name.toLowerCase();
  return !REFUSED_HEADER_NAMES.has(lower) && !lower.startsWith('proxy-');
}

/**
 * The request headers of a decrypted credential (the worker applies them to every request of the
 * run; the guarded client drops them on a cross-origin redirect). `authKind` must match the
 * credential's kind; `header` needs a valid `authHeaderName`.
 */
export function credentialHeaders(
  credential: ThreatIntelCredential,
  authKind: 'header' | 'basic' | 'bearer',
  authHeaderName: string | null,
): Record<string, string> {
  if (credential.kind !== authKind) throw new ThreatIntelCredentialInvalidError('kind');
  switch (credential.kind) {
    case 'header':
      if (!authHeaderName || !isValidAuthHeaderName(authHeaderName)) {
        throw new ThreatIntelCredentialInvalidError('authHeaderName');
      }
      return { [authHeaderName]: credential.value };
    case 'bearer':
      return { Authorization: `Bearer ${credential.value}` };
    case 'basic':
      return {
        Authorization: `Basic ${Buffer.from(`${credential.username}:${credential.password}`, 'utf8').toString('base64')}`,
      };
  }
}

export interface ThreatIntelCredentialAadParts {
  sourcePublicId: string;
  credentialVersion: number;
}

/** The row-bound AAD (TI11). */
export function threatIntelCredentialAad(parts: ThreatIntelCredentialAadParts): string {
  if (!UUID.test(parts.sourcePublicId))
    throw new ThreatIntelCredentialInvalidError('sourcePublicId');
  if (!Number.isInteger(parts.credentialVersion) || parts.credentialVersion < 0) {
    throw new ThreatIntelCredentialInvalidError('credentialVersion');
  }
  return `threat-intel-credential:v1:${parts.sourcePublicId.toLowerCase()}:${parts.credentialVersion}`;
}

/** `k` + 7 hex characters of SHA-256 of the raw key. */
export function threatIntelCredentialKeyId(keyHex: string): string {
  return `k${createHash('sha256').update(Buffer.from(keyHex, 'hex')).digest('hex').slice(0, 7)}`;
}

export interface EncryptedThreatIntelCredential {
  ciphertext: string;
  /** `credential_key_id`. */
  keyId: string;
}

export interface DecryptedThreatIntelCredential {
  credential: ThreatIntelCredential;
  keyId: string;
  /** Only the previous key could decrypt it (re-encrypt with the current key). */
  usedPreviousKey: boolean;
}

export class ThreatIntelCredentialCipher {
  private readonly current: Buffer;
  private readonly previous: Buffer | undefined;
  readonly currentKeyId: string;
  readonly previousKeyId: string | null;

  constructor(keys: { key: string; previousKey?: string | null }) {
    if (typeof keys.key !== 'string' || !KEY_HEX.test(keys.key)) {
      throw new ThreatIntelCredentialKeyError('THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY');
    }
    if (keys.previousKey && !KEY_HEX.test(keys.previousKey)) {
      throw new ThreatIntelCredentialKeyError('THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS');
    }
    if (keys.previousKey && keys.previousKey.toLowerCase() === keys.key.toLowerCase()) {
      throw new ThreatIntelCredentialKeyError(
        'THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS',
        'must differ from THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY',
      );
    }
    this.current = Buffer.from(keys.key, 'hex');
    this.currentKeyId = threatIntelCredentialKeyId(keys.key);
    this.previous = keys.previousKey ? Buffer.from(keys.previousKey, 'hex') : undefined;
    this.previousKeyId = keys.previousKey ? threatIntelCredentialKeyId(keys.previousKey) : null;
  }

  /** From the two configuration keys (empty previous = none). */
  static fromConfig(config: {
    THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: string;
    THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS?: string | null | undefined;
  }): ThreatIntelCredentialCipher {
    return new ThreatIntelCredentialCipher({
      key: config.THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY,
      previousKey: config.THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS || null,
    });
  }

  /** Validates and encrypts a credential document bound to its source and version (api). */
  encryptCredential(
    credential: ThreatIntelCredential,
    parts: ThreatIntelCredentialAadParts,
  ): EncryptedThreatIntelCredential {
    const normalized = parseThreatIntelCredential(credential);
    const aad = threatIntelCredentialAad(parts);
    const iv = randomBytes(IV_BYTES);
    const cipher = createCipheriv('aes-256-gcm', this.current, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(Buffer.from(aad, 'utf8'));
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(normalized), 'utf8'),
      cipher.final(),
    ]);
    return {
      ciphertext: [
        VERSION,
        this.currentKeyId,
        iv.toString('base64url'),
        cipher.getAuthTag().toString('base64url'),
        ciphertext.toString('base64url'),
      ].join('.'),
      keyId: this.currentKeyId,
    };
  }

  /** Decrypts and validates a stored credential (intel-worker); any failure is the opaque error. */
  decryptCredential(
    payload: string,
    parts: ThreatIntelCredentialAadParts,
  ): DecryptedThreatIntelCredential {
    let aad: string;
    try {
      aad = threatIntelCredentialAad(parts);
    } catch {
      throw new ThreatIntelCredentialCipherError();
    }
    const segments = typeof payload === 'string' ? payload.split('.') : [];
    if (segments.length !== 5) throw new ThreatIntelCredentialCipherError();
    const [version, kid, ivPart, tagPart, ctPart] = segments as [
      string,
      string,
      string,
      string,
      string,
    ];
    if (version !== VERSION || !KID.test(kid)) throw new ThreatIntelCredentialCipherError();
    if (![ivPart, tagPart, ctPart].every((p) => PART.test(p))) {
      throw new ThreatIntelCredentialCipherError();
    }
    const iv = Buffer.from(ivPart, 'base64url');
    const tag = Buffer.from(tagPart, 'base64url');
    const ciphertext = Buffer.from(ctPart, 'base64url');
    if (iv.length !== IV_BYTES || tag.length !== TAG_BYTES)
      throw new ThreatIntelCredentialCipherError();
    const order: { key: Buffer; id: string; previous: boolean }[] = [
      { key: this.current, id: this.currentKeyId, previous: false },
    ];
    if (this.previous && this.previousKeyId) {
      const prev = { key: this.previous, id: this.previousKeyId, previous: true };
      if (kid === this.previousKeyId) order.unshift(prev);
      else order.push(prev);
    }
    for (const candidate of order) {
      const plaintext = open(candidate.key, iv, tag, ciphertext, aad);
      if (plaintext === undefined) continue;
      let json: unknown;
      try {
        json = JSON.parse(plaintext);
      } catch {
        throw new ThreatIntelCredentialCipherError();
      }
      const parsed = tiCredentialSchema.safeParse(json);
      if (!parsed.success) throw new ThreatIntelCredentialCipherError();
      return { credential: parsed.data, keyId: candidate.id, usedPreviousKey: candidate.previous };
    }
    throw new ThreatIntelCredentialCipherError();
  }
}

function open(
  key: Buffer,
  iv: Buffer,
  tag: Buffer,
  ciphertext: Buffer,
  aad: string,
): string | undefined {
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    return undefined;
  }
}
