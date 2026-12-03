import type { Logger } from '@email-gateway/logger';
import { QR_DECODER_VERSION } from '@email-gateway/security-contracts';
import {
  type ChildDescriptor,
  childEntryNextTo,
  ChildPool,
  type ChildPoolOptions,
  type PoolOutcome,
} from '../../../attachment/inspector/pool';
import { isQrDecoderReady } from '../../../attachment/inspector/protocol';
import { parseQrDecodeReply, type QrDecodeJobLimits, type QrDecodeReply } from './result';

export type QrDecodeOutcome = PoolOutcome<QrDecodeReply>;

/** What the QR scanner needs of the decoder pool (a fake in unit tests). */
export interface QrDecoder {
  decode(bytes: Buffer, limits: QrDecodeJobLimits, signal: AbortSignal): Promise<QrDecodeOutcome>;
  start(): Promise<void>;
  stop(): Promise<void>;
  readonly readyCount: number;
  readonly rlimitMode: 'prlimit' | 'none';
  readonly permissionModel: boolean;
}

/**
 * The QR decoder child descriptor (step ATP-2 QR3): entry `decoder/child.js` (`.ts` in source
 * runs), no arguments, no extra read roots (the zxing-wasm package file lives under the
 * workspace root the pool already allows), the `qr-decoder` handshake with the expected decoder
 * version, and the strictly validated `decode` reply (anything else is a crash).
 */
export function qrDecoderDescriptor(options: {
  logger: Logger;
  maxSymbols: number;
  maxPayloadChars: number;
}): ChildDescriptor<QrDecodeReply> {
  const logger = options.logger.child({ component: 'qr-decoder' });
  return {
    component: 'qr-decoder',
    rlimitsKey: 'QR_DECODER_RLIMITS',
    entry: childEntryNextTo(__dirname, __filename),
    args: [],
    readRoots: [],
    startDetails: { decoderVersion: QR_DECODER_VERSION },
    checkReady: (message) => {
      if (!isQrDecoderReady(message) || message.decoderVersion !== QR_DECODER_VERSION) {
        logger.error(
          { expected: QR_DECODER_VERSION },
          'qr decoder child reported another kind or version; refused',
        );
        return 'decoder_mismatch';
      }
      return null;
    },
    resultOf: (message) =>
      parseQrDecodeReply(message.decode, {
        maxSymbols: options.maxSymbols,
        maxPayloadChars: options.maxPayloadChars,
      }),
  };
}

/** The QR decoder pool: a third instance of the generalized child pool (step ATP-2 QR3). */
export class QrDecoderPool extends ChildPool<QrDecodeReply> implements QrDecoder {
  private running = false;

  constructor(options: ChildPoolOptions & { maxSymbols: number; maxPayloadChars: number }) {
    super(
      options,
      qrDecoderDescriptor({
        logger: options.logger,
        maxSymbols: options.maxSymbols,
        maxPayloadChars: options.maxPayloadChars,
      }),
    );
  }

  override async start(): Promise<void> {
    await super.start();
    this.running = true;
  }

  override async stop(): Promise<void> {
    this.running = false;
    await super.stop();
  }

  /** A pool that was not started (or is stopped) is unavailable: a retryable attempt failure. */
  decode(bytes: Buffer, limits: QrDecodeJobLimits, signal: AbortSignal): Promise<QrDecodeOutcome> {
    if (!this.running) return Promise.resolve({ kind: 'failure', reason: 'unavailable' });
    return this.job({ op: 'decode', bytes, limits: { ...limits } }, signal);
  }
}
