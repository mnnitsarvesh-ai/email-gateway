/**
 * Entry of a QR decoder child process (step ATP-2 QR3, ADR-0113). Spawned by the generalized
 * child pool (`ChildPool` with `qrDecoderDescriptor`) with the DLP extractor's isolation: an
 * empty environment (NODE_ENV, PATH and, in tests only, EG_INSPECTOR_SELFTEST), no stdin or
 * stdout, stderr piped to the worker, the IPC channel, a private 0700 working directory, the V8
 * heap cap (QR_DECODER_HEAP_MB), Node's permission model (no child processes, no file writes,
 * reads of the application and the workspace only) and, on Linux, `prlimit --cpu --core=0`.
 *
 * The zxing-wasm module is loaded from the local package file before the handshake (a child
 * that cannot load it reports `fatal` and never starts). Per job `{ op: 'decode', bytes, limits }`
 * it probes the header (type, dimensions, frames: `unsupported`, `invalid`, `too_small`,
 * `limit.pixels`, `limit.frames` without decoding) and decodes the rest (`decoded`, `no_code`,
 * `invalid`). Payload text is bounded and leaves this process only in the reply; the bytes are
 * dropped after it. No network, no process spawning (this module graph never imports
 * `child_process` or a network module; enforced by a unit test), no temporary files.
 */
import {
  type ChildMessage,
  isWorkerMessage,
  type SelftestMode,
  type WorkerMessage,
} from '../../../attachment/inspector/protocol';
import { QR_DECODER_VERSION } from '@email-gateway/security-contracts';
import { loadZxing } from './decode';
import { decodeJob } from './job';
import { isQrDecodeJobLimits } from './result';

const send = (message: ChildMessage): void => {
  if (process.connected && process.send) process.send(message);
};

const selftestEnabled = process.env.EG_INSPECTOR_SELFTEST === '1';

/** Test hooks proving the worker's CPU, memory, wall-clock and crash handling (as 4.2 A4). */
function selftest(mode: SelftestMode): void {
  switch (mode) {
    case 'cpu': {
      let x = 0;
      for (;;) x = (x + 1) % 1_000_003;
    }
    case 'memory': {
      const hold: Buffer[] = [];
      const grow = (): void => {
        hold.push(Buffer.alloc(16 * 1024 * 1024, 1));
        setTimeout(grow, 10);
      };
      grow();
      return;
    }
    case 'hang':
      setInterval(() => undefined, 60_000);
      return;
    case 'crash':
      process.abort();
  }
}

async function handle(message: WorkerMessage): Promise<void> {
  if (message.op === 'selftest') {
    if (!selftestEnabled) {
      send({ op: 'result', id: message.id, ok: false, code: 'selftest_disabled' });
      return;
    }
    selftest(message.mode);
    return;
  }
  if (message.op !== 'decode') {
    // Inspection and extraction jobs belong to the other child kinds, never to this one.
    send({ op: 'result', id: message.id, ok: false, code: 'unsupported_op' });
    return;
  }
  if (!isQrDecodeJobLimits(message.limits)) {
    send({ op: 'result', id: message.id, ok: false, code: 'invalid_limits' });
    return;
  }
  const bytes = new Uint8Array(
    message.bytes.buffer,
    message.bytes.byteOffset,
    message.bytes.byteLength,
  );
  const decode = await decodeJob(bytes, message.limits);
  send({ op: 'result', id: message.id, ok: true, decode });
}

async function main(): Promise<void> {
  // The WASM module is loaded before the handshake: a child that cannot load it (permission
  // model, missing file) refuses to start instead of reporting every image as invalid.
  try {
    await loadZxing();
  } catch {
    send({ op: 'fatal', code: 'zxing_unavailable' });
    process.exit(3);
  }
  let queue = Promise.resolve();
  process.on('message', (raw: unknown) => {
    if (!isWorkerMessage(raw)) return;
    queue = queue.then(() => handle(raw));
  });
  process.on('disconnect', () => process.exit(0));
  send({ op: 'ready', kind: 'qr-decoder', decoderVersion: QR_DECODER_VERSION });
}

void main();
