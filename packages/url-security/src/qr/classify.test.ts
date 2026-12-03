import { describe, expect, it } from 'vitest';
import { classifyQrPayload, QR_MAX_URL_CANDIDATES } from './classify';

describe('classifyQrPayload (ATP-2 QR6)', () => {
  it('classifies URL payloads and returns their URL', () => {
    expect(classifyQrPayload('https://login.example.test/a?b=1')).toEqual({
      kind: 'url',
      urlCandidates: ['https://login.example.test/a?b=1'],
    });
    expect(classifyQrPayload('HTTP://X.test/')).toEqual({
      kind: 'url',
      urlCandidates: ['HTTP://X.test/'],
    });
    expect(classifyQrPayload('www.example.test/p.')).toEqual({
      kind: 'url',
      urlCandidates: ['http://www.example.test/p'],
    });
    expect(classifyQrPayload('URLTO:example.test/x')).toEqual({
      kind: 'url',
      urlCandidates: ['http://example.test/x'],
    });
    expect(classifyQrPayload('urlto:https://a.test/')).toEqual({
      kind: 'url',
      urlCandidates: ['https://a.test/'],
    });
    expect(classifyQrPayload('MEBKM:TITLE:Pay\\; now;URL:https\\://pay.test/a\\;b;;')).toEqual({
      kind: 'url',
      urlCandidates: ['https://pay.test/a;b'],
    });
    expect(classifyQrPayload('URLTO:ftp://files.test/')).toEqual({
      kind: 'url',
      urlCandidates: [],
    });
    expect(classifyQrPayload('MEBKM:TITLE:x;;')).toEqual({ kind: 'url', urlCandidates: [] });
  });

  it('classifies non-URL payloads without candidates', () => {
    expect(classifyQrPayload('WIFI:T:WPA;S:net;P:x;;')).toEqual({
      kind: 'wifi',
      urlCandidates: [],
    });
    expect(classifyQrPayload('tel:+15550100')).toEqual({ kind: 'tel', urlCandidates: [] });
    expect(classifyQrPayload('SMSTO:+15550100:hi')).toEqual({ kind: 'sms', urlCandidates: [] });
    expect(classifyQrPayload('sms:+15550100')).toEqual({ kind: 'sms', urlCandidates: [] });
    expect(classifyQrPayload('geo:52.1,4.3')).toEqual({ kind: 'geo', urlCandidates: [] });
    expect(classifyQrPayload('bitcoin:1BoatSLRHtKNngkdXEeobR76b53LETtpyT')).toEqual({
      kind: 'other',
      urlCandidates: [],
    });
  });

  it('extracts http(s) URLs from text, contact and email payloads (ATP2-6)', () => {
    expect(classifyQrPayload('Note: verify at https://a.test/x, then www.b.test.')).toEqual({
      kind: 'text',
      urlCandidates: ['https://a.test/x', 'http://www.b.test'],
    });
    expect(
      classifyQrPayload('BEGIN:VCARD\nVERSION:3.0\nURL:https://card.test/me\nEND:VCARD'),
    ).toEqual({ kind: 'contact', urlCandidates: ['https://card.test/me'] });
    expect(classifyQrPayload('MECARD:N:Doe;URL:http://m.test/;;')).toEqual({
      kind: 'contact',
      urlCandidates: ['http://m.test/'],
    });
    expect(classifyQrPayload('MATMSG:TO:a@b.test;SUB:x;BODY:go https://e.test/;;')).toEqual({
      kind: 'email',
      urlCandidates: ['https://e.test/'],
    });
    expect(classifyQrPayload('mailto:a@b.test?body=https://e.test/z')).toEqual({
      kind: 'email',
      urlCandidates: ['https://e.test/z'],
    });
    expect(classifyQrPayload('plain words')).toEqual({ kind: 'text', urlCandidates: [] });
    expect(classifyQrPayload('')).toEqual({ kind: 'text', urlCandidates: [] });
  });

  it('dedupes and bounds the candidates', () => {
    const text = `list ${Array.from({ length: 30 }, (_, i) => `https://u${i % 20}.test/`).join(' ')}`;
    const { urlCandidates } = classifyQrPayload(text);
    expect(urlCandidates).toHaveLength(QR_MAX_URL_CANDIDATES);
    expect(new Set(urlCandidates).size).toBe(QR_MAX_URL_CANDIDATES);
  });
});
