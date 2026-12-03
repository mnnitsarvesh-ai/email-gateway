import { describe, expect, it } from 'vitest';
import {
  hasQrSource,
  qrContentLabel,
  qrDecodeStatus,
  qrFindingStatus,
  qrLimitLabel,
  qrOriginLabel,
  qrSizeLabel,
} from './qr';
import { qrScan } from './test-data';

const [decoded, limited, embedded, failed] = qrScan().findings;

describe('QR-code display helpers (step ATP-2 QR14)', () => {
  it('detects the qr source of a URL', () => {
    expect(hasQrSource({ qr: 1, html_href: 2 })).toBe(true);
    expect(hasQrSource({ html_href: 2 })).toBe(false);
    expect(hasQrSource(undefined)).toBe(false);
  });

  it('names the decode status: complete, incomplete with limits, disabled', () => {
    expect(qrDecodeStatus(qrScan())).toEqual({
      label: 'Incomplete (image dimensions)',
      tone: 'warning',
    });
    expect(
      qrDecodeStatus(qrScan({ limits: ['limit.images', 'limit.message_time'], incomplete: 0 })),
    ).toMatchObject({ label: 'Incomplete (images per message, message decode time)' });
    expect(qrDecodeStatus(qrScan({ limits: [], incomplete: 0 }))).toEqual({
      label: 'Complete',
      tone: 'success',
    });
    expect(qrDecodeStatus(qrScan({ enabled: false, limits: [], incomplete: 0 }))).toMatchObject({
      label: 'Disabled',
    });
    expect(qrLimitLabel('limit.cpu_time')).toBe('CPU time');
    expect(qrLimitLabel('limit.symbols')).toBe('QR codes per image');
    expect(qrLimitLabel('limit.payload')).toBe('payload length');
    expect(qrLimitLabel('limit.new_thing')).toBe('new thing');
  });

  it('labels origin, status, content and size of findings', () => {
    expect(qrOriginLabel(decoded!)).toBe('Inline image part 2');
    expect(qrOriginLabel(limited!)).toBe('Attachment part 3');
    expect(qrOriginLabel(embedded!)).toBe('Image embedded in HTML');
    expect(qrFindingStatus(decoded!).label).toBe('Decoded');
    expect(qrFindingStatus(limited!).label).toBe('Decode incomplete (frame count)');
    expect(qrFindingStatus(failed!).label).toBe('Decoder error');
    expect(qrContentLabel(decoded!)).toBe('URL');
    expect(qrContentLabel(embedded!)).toBe('Wi-Fi network (truncated)');
    expect(qrContentLabel(limited!)).toBeNull();
    expect(qrSizeLabel(decoded!)).toBe('180 × 180');
    expect(qrSizeLabel(limited!)).toBe('640 × 480, 150 frames');
    expect(qrSizeLabel(failed!)).toBeNull();
  });
});
