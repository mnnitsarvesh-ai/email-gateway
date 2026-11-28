import { randomBytes, randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  credentialHeaders,
  isValidAuthHeaderName,
  parseThreatIntelCredential,
  threatIntelCredentialAad,
  threatIntelCredentialKeyId,
  ThreatIntelCredentialCipher,
  ThreatIntelCredentialCipherError,
  ThreatIntelCredentialInvalidError,
  ThreatIntelCredentialKeyError,
} from './cipher';

/** Keys are generated at test time (never committed, never secret-shaped literals). */
const newKey = () => randomBytes(32).toString('hex');
const SOURCE = randomUUID();
const parts: { sourcePublicId: string; credentialVersion: number } = {
  sourcePublicId: SOURCE,
  credentialVersion: 1,
};

describe('ThreatIntelCredentialCipher (TI11)', () => {
  it('round-trips each credential kind bound to its source and version', () => {
    const key = newKey();
    const cipher = new ThreatIntelCredentialCipher({ key });
    for (const credential of [
      { kind: 'bearer' as const, value: 'fixture-token-one' },
      { kind: 'header' as const, value: 'fixture key with spaces' },
      { kind: 'basic' as const, username: 'fixture-user', password: 'fixture password' },
    ]) {
      const encrypted = cipher.encryptCredential(credential, parts);
      expect(encrypted.keyId).toBe(threatIntelCredentialKeyId(key));
      expect(encrypted.keyId).toMatch(/^k[0-9a-f]{7}$/);
      expect(encrypted.ciphertext).toMatch(
        /^v1\.k[0-9a-f]{7}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/,
      );
      expect(encrypted.ciphertext).not.toContain('fixture');
      expect(cipher.decryptCredential(encrypted.ciphertext, parts)).toEqual({
        credential,
        keyId: encrypted.keyId,
        usedPreviousKey: false,
      });
    }
  });

  it('never decrypts under another source, version or key, nor a tampered ciphertext', () => {
    const cipher = new ThreatIntelCredentialCipher({ key: newKey() });
    const { ciphertext } = cipher.encryptCredential(
      { kind: 'bearer', value: 'fixture-token-one' },
      parts,
    );
    const fails = (payload: string, p = parts, c = cipher) => {
      expect(() => c.decryptCredential(payload, p)).toThrow(ThreatIntelCredentialCipherError);
    };
    fails(ciphertext, { ...parts, credentialVersion: 2 });
    fails(ciphertext, { ...parts, sourcePublicId: randomUUID() });
    fails(ciphertext, parts, new ThreatIntelCredentialCipher({ key: newKey() }));
    const segments = ciphertext.split('.');
    const flip = (i: number) => {
      const copy = [...segments];
      const bytes = Buffer.from(copy[i]!, 'base64url');
      bytes[0] = (bytes[0] ?? 0) ^ 1;
      copy[i] = bytes.toString('base64url');
      return copy.join('.');
    };
    fails(flip(2));
    fails(flip(3));
    fails(flip(4));
    fails('v2.' + segments.slice(1).join('.'));
    fails(segments.slice(0, 4).join('.'));
    fails('garbage');
    fails(ciphertext, { sourcePublicId: 'not-a-uuid', credentialVersion: 1 });
    try {
      cipher.decryptCredential(ciphertext, { ...parts, credentialVersion: 9 });
    } catch (error) {
      expect((error as Error).message).not.toContain('fixture');
      expect((error as Error).message).not.toContain(ciphertext);
    }
  });

  it('decrypts with the previous key during a rotation (and says so)', () => {
    const oldKey = newKey();
    const before = new ThreatIntelCredentialCipher({ key: oldKey });
    const { ciphertext } = before.encryptCredential(
      { kind: 'bearer', value: 'fixture-token-two' },
      parts,
    );
    const rotated = new ThreatIntelCredentialCipher({ key: newKey(), previousKey: oldKey });
    expect(rotated.decryptCredential(ciphertext, parts)).toMatchObject({
      usedPreviousKey: true,
      keyId: threatIntelCredentialKeyId(oldKey),
    });
    const fromConfig = ThreatIntelCredentialCipher.fromConfig({
      THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY: newKey(),
      THREAT_INTEL_CREDENTIAL_ENCRYPTION_KEY_PREVIOUS: '',
    });
    expect(fromConfig.previousKeyId).toBeNull();
  });

  it('validates key material (errors name the key, never the value)', () => {
    const key = newKey();
    expect(() => new ThreatIntelCredentialCipher({ key: 'short' })).toThrow(
      ThreatIntelCredentialKeyError,
    );
    expect(() => new ThreatIntelCredentialCipher({ key, previousKey: 'zz' })).toThrow(/_PREVIOUS/);
    expect(() => new ThreatIntelCredentialCipher({ key, previousKey: key.toUpperCase() })).toThrow(
      /must differ/,
    );
    try {
      new ThreatIntelCredentialCipher({ key: `${key}0` });
    } catch (error) {
      expect((error as Error).message).not.toContain(key);
    }
  });

  it('validates credential documents and binds the AAD', () => {
    expect(() => parseThreatIntelCredential({ kind: 'bearer', value: 'has space' })).toThrow(
      ThreatIntelCredentialInvalidError,
    );
    expect(() => parseThreatIntelCredential({ kind: 'header', value: 'line\r\nbreak' })).toThrow(
      /value/,
    );
    expect(() =>
      parseThreatIntelCredential({ kind: 'basic', username: 'a:b', password: 'x' }),
    ).toThrow(/username/);
    expect(() => parseThreatIntelCredential({ kind: 'oauth', value: 'x' })).toThrow(
      ThreatIntelCredentialInvalidError,
    );
    expect(() => parseThreatIntelCredential({ kind: 'bearer', value: 'x', extra: 1 })).toThrow();
    expect(() => parseThreatIntelCredential({ kind: 'header', value: 'v'.repeat(2049) })).toThrow();
    expect(
      threatIntelCredentialAad({ sourcePublicId: SOURCE.toUpperCase(), credentialVersion: 3 }),
    ).toBe(`threat-intel-credential:v1:${SOURCE}:3`);
    expect(() =>
      threatIntelCredentialAad({ sourcePublicId: SOURCE, credentialVersion: -1 }),
    ).toThrow();
  });

  it('builds request headers per auth kind and refuses unsafe header names', () => {
    expect(
      credentialHeaders({ kind: 'bearer', value: 'fixture-token-one' }, 'bearer', null),
    ).toEqual({
      Authorization: 'Bearer fixture-token-one',
    });
    expect(
      credentialHeaders({ kind: 'header', value: 'fixture-key' }, 'header', 'X-Feed-Key'),
    ).toEqual({
      'X-Feed-Key': 'fixture-key',
    });
    expect(
      credentialHeaders({ kind: 'basic', username: 'u', password: 'p' }, 'basic', null),
    ).toEqual({
      Authorization: `Basic ${Buffer.from('u:p').toString('base64')}`,
    });
    expect(() => credentialHeaders({ kind: 'bearer', value: 'x' }, 'basic', null)).toThrow(/kind/);
    expect(() => credentialHeaders({ kind: 'header', value: 'x' }, 'header', null)).toThrow(
      /authHeaderName/,
    );
    for (const name of [
      'Host',
      'content-length',
      'Cookie',
      'Proxy-Authorization',
      'Connection',
      'Transfer-Encoding',
      '1abc',
      'a b',
      'x'.repeat(65),
    ]) {
      expect(isValidAuthHeaderName(name), name).toBe(false);
    }
    for (const name of ['Authorization', 'X-Api-Key', 'X-Feed-Token'])
      expect(isValidAuthHeaderName(name), name).toBe(true);
  });
});
