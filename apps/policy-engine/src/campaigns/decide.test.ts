import { describe, expect, it } from 'vitest';
import { decideCampaign, type KeyWindow } from './decide';

const key = (over: Partial<KeyWindow>): KeyWindow => ({
  kind: 'url',
  hash: 'a'.repeat(64),
  count: 1,
  threatCount: 0,
  campaignId: null,
  ...over,
});
const T = { minMessages: 3, minThreatMessages: 1 };

/** Step ATP-5 C4 step 4: seed / join / none, thresholds and tie-breaks. */
describe('decideCampaign', () => {
  it('does nothing without a key or below the thresholds', () => {
    expect(decideCampaign([], T)).toEqual({ action: 'none' });
    expect(decideCampaign([key({ count: 2, threatCount: 2 })], T)).toEqual({ action: 'none' });
    expect(decideCampaign([key({ count: 5, threatCount: 0 })], T)).toEqual({ action: 'none' });
  });

  it('seeds at the thresholds', () => {
    expect(decideCampaign([key({ count: 3, threatCount: 1 })], T)).toEqual({
      action: 'seed',
      kind: 'url',
      hash: 'a'.repeat(64),
      count: 3,
    });
    expect(
      decideCampaign([key({ count: 3, threatCount: 1 })], { minMessages: 4, minThreatMessages: 1 }),
    ).toEqual({ action: 'none' });
  });

  it('seeds on the highest count, then kind order, then hash', () => {
    const keys = [
      key({ kind: 'url', hash: 'b'.repeat(64), count: 4, threatCount: 1 }),
      key({ kind: 'attachment_sha256', hash: 'c'.repeat(64), count: 6, threatCount: 1 }),
      key({ kind: 'template_band', hash: 'd'.repeat(64), count: 6, threatCount: 1 }),
    ];
    expect(decideCampaign(keys, T)).toMatchObject({ kind: 'template_band', count: 6 });
    const tie = [
      key({ kind: 'url', hash: 'f'.repeat(64), count: 3, threatCount: 1 }),
      key({ kind: 'url', hash: 'e'.repeat(64), count: 3, threatCount: 1 }),
    ];
    expect(decideCampaign(tie, T)).toMatchObject({ hash: 'e'.repeat(64) });
  });

  it('joins the smallest mapped campaign, before any seed', () => {
    const keys = [
      key({ kind: 'url', count: 9, threatCount: 9 }),
      key({ kind: 'url_domain', hash: '1'.repeat(64), campaignId: 12n }),
      key({ kind: 'template', hash: '2'.repeat(64), campaignId: 7n }),
      key({ kind: 'attachment_sha256', hash: '3'.repeat(64), campaignId: 7n }),
    ];
    expect(decideCampaign(keys, T)).toEqual({
      action: 'join',
      campaignId: 7n,
      matchedKind: 'template',
    });
  });

  it('joins a benign lure (no threat needed to join)', () => {
    expect(decideCampaign([key({ count: 1, threatCount: 0, campaignId: 3n })], T)).toEqual({
      action: 'join',
      campaignId: 3n,
      matchedKind: 'url',
    });
  });
});
