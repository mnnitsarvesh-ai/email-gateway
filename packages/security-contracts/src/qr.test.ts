import { describe, expect, it } from 'vitest';
import {
  disabledQrEvidence,
  QR_DECODE_STATUSES,
  QR_DECODER_VERSION,
  QR_IMAGE_ORIGINS,
  QR_IMAGE_STATUSES,
  QR_LIMIT_CODES,
  QR_MESSAGE_LIMIT_CODES,
  QR_PAYLOAD_KINDS,
  QR_SYMBOLOGIES,
  type QrEvidence,
  type QrFindingView,
  qrEvidenceSchema,
  qrFindingViewSchema,
  REASON_CODE_PATTERN,
  URL_ENGINE_LEVEL_CODES,
  URL_INFORMATIONAL_CODES,
  URL_MAPPING_VERSION,
  URL_REASON_CODES,
  URL_SOURCES,
  urlResultSchema,
} from './index';

const evidence: QrEvidence = {
  v: 1,
  enabled: true,
  images: 4,
  decoded: 1,
  noCode: 1,
  tooSmall: 0,
  unsupported: 1,
  invalid: 0,
  incomplete: 1,
  duplicates: 0,
  skipped: 0,
  symbols: 1,
  limits: ['limit.pixels'],
};

const finding: QrFindingView = {
  imageIndex: 0,
  symbolIndex: 0,
  origin: 'inline_image',
  partIndex: 3,
  imageType: 'png',
  width: 132,
  height: 132,
  frames: 1,
  status: 'decoded',
  limit: null,
  error: null,
  symbology: 'qr',
  payloadKind: 'url',
  payloadLength: 42,
  payloadTruncated: false,
  urlSeq: 1,
};

describe('QR vocabularies (ATP-2 §3.2)', () => {
  it('lists origins, statuses, kinds, symbologies and limit codes', () => {
    expect([...QR_IMAGE_ORIGINS]).toEqual(['inline_image', 'attachment_image', 'html_data_image']);
    expect([...QR_DECODE_STATUSES]).toEqual(['decoded', 'limit', 'error']);
    expect([...QR_IMAGE_STATUSES]).toEqual([
      'decoded',
      'no_code',
      'too_small',
      'unsupported',
      'invalid',
      'limit',
      'error',
      'duplicate',
      'skipped',
    ]);
    for (const status of QR_DECODE_STATUSES) expect(QR_IMAGE_STATUSES).toContain(status);
    expect([...QR_PAYLOAD_KINDS]).toEqual([
      'url',
      'text',
      'wifi',
      'tel',
      'sms',
      'email',
      'contact',
      'geo',
      'other',
    ]);
    expect([...QR_SYMBOLOGIES]).toEqual(['qr', 'micro_qr', 'rmqr']);
    expect(QR_LIMIT_CODES).toHaveLength(11);
    for (const code of QR_LIMIT_CODES) {
      expect(REASON_CODE_PATTERN.test(code), code).toBe(true);
      expect(code.length).toBeLessThanOrEqual(32);
    }
    for (const code of QR_MESSAGE_LIMIT_CODES) expect(QR_LIMIT_CODES).toContain(code);
    expect(QR_DECODER_VERSION).toBe('qr-decode/1;zxing-wasm=3.1.7');
    expect(QR_DECODER_VERSION.length).toBeLessThanOrEqual(48);
  });

  it('adds the qr source and the QR8 codes (additive in url-map/2; url-map/3 since ATP-3)', () => {
    expect(URL_MAPPING_VERSION).toBe('url-map/3');
    expect(URL_SOURCES).toContain('qr');
    expect(URL_INFORMATIONAL_CODES).toContain('url.from_qr');
    expect(URL_ENGINE_LEVEL_CODES).toContain('qr.decode_incomplete');
    expect(URL_ENGINE_LEVEL_CODES).toContain('qr.url_threat');
    for (const code of ['url.from_qr', 'qr.decode_incomplete', 'qr.url_threat']) {
      expect(URL_REASON_CODES).toContain(code);
    }
  });

  it('accepts sources.qr and url.from_qr on a URL result', () => {
    const result = urlResultSchema.parse({
      urlSeq: 0,
      url: 'https://qr.example.test/a',
      host: 'qr.example.test',
      unicodeHost: null,
      registrableDomain: 'example.test',
      hostKind: 'domain',
      sources: { qr: 1 },
      flags: ['url.from_qr'],
      verdict: 'suspicious',
      reasonCodes: ['url.new_domain', 'url.from_qr'],
      reputation: [],
      lookalike: [],
      fetch: null,
      landing: null,
      dynamic: null,
      rewritten: false,
    });
    expect(result.sources).toEqual({ qr: 1 });
    expect(() =>
      urlResultSchema.parse({ ...result, reasonCodes: ['url.new_domain', 'qr.url_threat'] }),
    ).toThrow(/Engine-level code/);
  });
});

describe('qrEvidenceSchema (QR11)', () => {
  it('accepts a summary and the disabled summary', () => {
    expect(qrEvidenceSchema.parse(evidence)).toEqual(evidence);
    expect(qrEvidenceSchema.parse(disabledQrEvidence())).toMatchObject({ enabled: false });
  });

  it('is strict and bounded', () => {
    expect(() => qrEvidenceSchema.parse({ ...evidence, payload: 'x' })).toThrow();
    expect(() => qrEvidenceSchema.parse({ ...evidence, v: 2 })).toThrow();
    expect(() => qrEvidenceSchema.parse({ ...evidence, images: -1 })).toThrow();
    expect(() => qrEvidenceSchema.parse({ ...evidence, images: 100_001 })).toThrow();
    expect(() => qrEvidenceSchema.parse({ ...evidence, decoded: 1.5 })).toThrow();
    expect(() => qrEvidenceSchema.parse({ ...evidence, limits: ['limit.other'] })).toThrow();
    expect(() =>
      qrEvidenceSchema.parse({ ...evidence, limits: ['limit.bytes', 'limit.bytes'] }),
    ).toThrow(/Duplicate/);
    expect(
      qrEvidenceSchema.parse({ ...evidence, limits: [...QR_LIMIT_CODES] }).limits,
    ).toHaveLength(11);
  });
});

describe('qrFindingViewSchema (QR14)', () => {
  it('accepts decoded and limit rows', () => {
    expect(qrFindingViewSchema.parse(finding)).toEqual(finding);
    expect(
      qrFindingViewSchema.parse({
        ...finding,
        origin: 'html_data_image',
        partIndex: null,
        imageType: 'unknown',
        width: null,
        height: null,
        frames: null,
        status: 'limit',
        limit: 'limit.bytes',
        symbology: null,
        payloadKind: null,
        payloadLength: null,
        urlSeq: null,
      }),
    ).toBeDefined();
  });

  it('refuses hashes, versions, durations and unknown values', () => {
    for (const extra of ['imageSha256', 'payloadSha256', 'decoderVersion', 'durationMs', 'text']) {
      expect(() => qrFindingViewSchema.parse({ ...finding, [extra]: 'x' }), extra).toThrow();
    }
    expect(() => qrFindingViewSchema.parse({ ...finding, status: 'no_code' })).toThrow();
    expect(() => qrFindingViewSchema.parse({ ...finding, symbolIndex: 256 })).toThrow();
    expect(() => qrFindingViewSchema.parse({ ...finding, error: 'boom' })).toThrow();
    expect(() => qrFindingViewSchema.parse({ ...finding, imageType: 'webp' })).toThrow();
  });
});
