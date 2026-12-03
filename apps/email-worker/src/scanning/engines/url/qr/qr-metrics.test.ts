import { MetricsService } from '@email-gateway/common';
import { describe, expect, it } from 'vitest';
import { QrMetrics } from './qr-metrics';

describe('QR metrics (step ATP-2 QR12)', () => {
  it('registers the series once per registry with zero series', async () => {
    const registry = new MetricsService({ service: 'qr-metrics-test' });
    expect(QrMetrics.for(registry)).toBe(QrMetrics.for(registry));
    const text = await registry.metrics();
    for (const name of [
      'scan_qr_images_total',
      'scan_qr_symbols_total',
      'scan_qr_decode_duration_seconds',
      'scan_qr_limit_total',
      'qr_decoder_pool_children',
      'qr_decoder_kills_total',
    ]) {
      expect(text).toContain(`# TYPE ${name} `);
    }
    expect(text).toMatch(/scan_qr_images_total\{[^}]*status="skipped"[^}]*\} 0/);
    expect(text).toMatch(/scan_qr_limit_total\{[^}]*limit="limit.message_time"[^}]*\} 0/);
    expect(text).toMatch(/qr_decoder_kills_total\{[^}]*reason="crash"[^}]*\} 0/);
  });

  it('keeps labels bounded (unknown values are dropped)', async () => {
    const registry = new MetricsService({ service: 'qr-metrics-test' });
    const m = QrMetrics.for(registry);
    m.image('decoded');
    m.image('http://evil.test/');
    m.symbol('url');
    m.symbol('payload text');
    m.limit('limit.pixels');
    m.limit('limit.other');
    m.decoded(0.02);
    m.kill('memory');
    m.poolState({ idle: 1, busy: 1, waiting: 0 });
    const text = await registry.metrics();
    expect(text).toMatch(/scan_qr_images_total\{[^}]*status="decoded"[^}]*\} 1/);
    expect(text).toMatch(/scan_qr_symbols_total\{[^}]*payload_kind="url"[^}]*\} 1/);
    expect(text).toMatch(/scan_qr_limit_total\{[^}]*limit="limit.pixels"[^}]*\} 1/);
    expect(text).toMatch(/qr_decoder_pool_children\{[^}]*state="busy"[^}]*\} 1/);
    expect(text).not.toContain('evil.test');
    expect(text).not.toContain('payload text');
    expect(text).not.toContain('limit.other');
  });
});
