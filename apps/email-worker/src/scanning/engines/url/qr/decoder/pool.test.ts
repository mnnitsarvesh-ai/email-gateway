import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { createLogger } from '@email-gateway/logger';
import { QR_DECODER_VERSION } from '@email-gateway/security-contracts';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { KillReason } from '../../../attachment/inspector/pool';
import {
  blankRaster,
  bmpOf,
  gifOf,
  jpegOf,
  pngClaiming,
  qrPng,
  qrRaster,
} from './images.test-support';
import { QrDecoderPool, qrDecoderDescriptor } from './pool';
import type { QrDecodeJobLimits } from './result';

const logger = createLogger({ service: 'qr-decoder-pool-test', level: 'silent' });
const LIMITS: QrDecodeJobLimits = {
  maxPixels: 36_000_000,
  maxFrames: 100,
  minDimension: 21,
  maxSymbols: 8,
  maxPayloadChars: 4_096,
};
const URL = 'http://phish-login.test/login?run=pool';

/**
 * The QR decoder pool with the REAL child (source run: the TypeScript entry through tsx), as the
 * attachment inspector's resilience suite does: decodes, header limits, and the selftest hooks
 * proving the CPU, RSS, wall-clock and crash mapping. The child never fetches (it has no
 * network module and loads the WASM from the package file; see child-graph.test.ts).
 */
describe('QR decoder pool with real children (ATP-2 QR3, QR4)', () => {
  let tmp: string;
  let pool: QrDecoderPool;
  const kills: KillReason[] = [];
  beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), 'eg-qr-pool-'));
    pool = new QrDecoderPool({
      size: 1,
      maxJobs: 50,
      heapMb: 128,
      rlimits: 'best_effort',
      tmpDir: tmp,
      // Generous wall clock: under a loaded test run the CPU limit must still fire first.
      wallTimeoutMs: 8_000,
      cpuSeconds: 1,
      maxRssMb: 320,
      selftest: true,
      nodeEnv: 'test',
      maxWaiting: 4,
      maxSymbols: LIMITS.maxSymbols,
      maxPayloadChars: LIMITS.maxPayloadChars,
      logger,
      onKill: (reason) => kills.push(reason),
    });
    await pool.start();
  }, 60_000);
  afterAll(async () => {
    await pool.stop();
    rmSync(tmp, { recursive: true, force: true });
  });
  const signal = () => AbortSignal.timeout(30_000);

  it('decodes PNG, JPEG, GIF and BMP QR images to their URL', async () => {
    expect(pool.readyCount).toBe(1);
    const raster = qrRaster(URL, 4);
    const timings: Record<string, number> = {};
    for (const [name, bytes] of [
      ['png', await qrPng(URL, 4)],
      ['jpeg', jpegOf(raster)],
      ['gif', gifOf(raster)],
      ['bmp', bmpOf(raster)],
    ] as const) {
      const t0 = performance.now();
      const outcome = await pool.decode(bytes, LIMITS, signal());
      timings[name] = Math.round(performance.now() - t0);
      expect(outcome.kind, name).toBe('result');
      if (outcome.kind !== 'result') continue;
      expect(outcome.result).toMatchObject({ status: 'decoded', imageType: name, limit: null });
      expect(outcome.result.symbols.map((s) => s.text)).toEqual([URL]);
    }
    // Recorded in the design note's build notes (decode round trip per synthetic image).
    process.stdout.write(`qr decode round trip ms: ${JSON.stringify(timings)}\n`);
  }, 60_000);

  it('refuses huge and many-frame headers without decoding', async () => {
    expect(await pool.decode(pngClaiming(50_000, 50_000), LIMITS, signal())).toMatchObject({
      kind: 'result',
      result: { status: 'limit', limit: 'limit.pixels' },
    });
    expect(await pool.decode(gifOf(blankRaster(64, 64), 149), LIMITS, signal())).toMatchObject({
      kind: 'result',
      result: { status: 'limit', limit: 'limit.frames' },
    });
  }, 60_000);

  it('CPU → limit.cpu_time, RSS → limit.memory, wall clock → failure wall, crash → failure crash; recycled', async () => {
    expect(await pool.selftest('cpu', signal())).toEqual({ kind: 'limit', code: 'limit.cpu_time' });
    expect(await pool.selftest('memory', signal())).toEqual({
      kind: 'limit',
      code: 'limit.memory',
    });
    expect(await pool.selftest('hang', signal())).toEqual({ kind: 'failure', reason: 'wall' });
    expect(await pool.selftest('crash', signal())).toEqual({ kind: 'failure', reason: 'crash' });
    expect(kills).toEqual(['cpu', 'memory', 'wall', 'crash']);
    // Every kill recycled the child: the pool still decodes.
    const outcome = await pool.decode(await qrPng(URL, 4), LIMITS, signal());
    expect(outcome).toMatchObject({ kind: 'result', result: { status: 'decoded' } });
  }, 120_000);
});

describe('QR decoder descriptor (ATP-2 QR3)', () => {
  it('names the entry, rlimit key and the strict decode reply', () => {
    const d = qrDecoderDescriptor({ logger, maxSymbols: 8, maxPayloadChars: 100 });
    expect(d.component).toBe('qr-decoder');
    expect(d.rlimitsKey).toBe('QR_DECODER_RLIMITS');
    expect(d.entry).toMatch(/qr[/\\]decoder[/\\]child\.(ts|js)$/);
    expect(d.startDetails).toEqual({ decoderVersion: QR_DECODER_VERSION });
    const decode = {
      status: 'no_code',
      limit: null,
      imageType: 'png',
      width: 50,
      height: 50,
      frames: 1,
      symbols: [],
      symbolsCapped: false,
    };
    expect(d.resultOf({ decode })).toEqual(decode);
    expect(d.resultOf({ decode: { ...decode, extra: true } })).toBeUndefined();
    expect(d.resultOf({ extraction: decode })).toBeUndefined();
    expect(
      d.checkReady({ op: 'ready', kind: 'qr-decoder', decoderVersion: QR_DECODER_VERSION }),
    ).toBeNull();
    expect(d.checkReady({ op: 'ready', kind: 'qr-decoder', decoderVersion: 'qr-decode/0' })).toBe(
      'decoder_mismatch',
    );
    expect(
      d.checkReady({ op: 'ready', kind: 'dlp-extractor', extractorVersion: 'dlp-extract/1' }),
    ).toBe('decoder_mismatch');
    expect(d.checkReady({ op: 'ready', yaraXVersion: '1', bundleId: 'b', ruleCount: 1 })).toBe(
      'decoder_mismatch',
    );
  });

  it('a pool that was not started (or is stopped) answers unavailable without spawning', async () => {
    const tmp = mkdtempSync(join(tmpdir(), 'eg-qr-pool-idle-'));
    try {
      const idle = new QrDecoderPool({
        size: 1,
        maxJobs: 1,
        heapMb: 128,
        rlimits: 'best_effort',
        tmpDir: tmp,
        wallTimeoutMs: 1_000,
        cpuSeconds: 1,
        maxRssMb: 256,
        selftest: false,
        nodeEnv: 'test',
        maxWaiting: 1,
        maxSymbols: 8,
        maxPayloadChars: 100,
        logger,
        spawn: () => {
          throw new Error('must not spawn');
        },
      });
      expect(await idle.decode(Buffer.alloc(4), LIMITS, AbortSignal.timeout(1_000))).toEqual({
        kind: 'failure',
        reason: 'unavailable',
      });
      expect(idle.readyCount).toBe(0);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});
