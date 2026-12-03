import { decodeImage } from './decode';
import { DECODABLE_IMAGE_TYPES, probeImage } from './probe';
import type { QrDecodeJobLimits, QrDecodeReply } from './result';

/**
 * One decode job of the QR decoder child (step ATP-2 QR4): the header probe and its limits in
 * the design order (unsupported type, zero dimensions, both sides below the minimum, pixels,
 * frames), then the zxing-wasm decode. A decodable type whose header the probe cannot read
 * (no dimensions) is still handed to the loader: the probe is never stricter than the loader
 * (and mail clients), and the pool's CPU, RSS and wall-clock limits bound that decode. Only the
 * loader's refusal makes such an image `invalid`.
 */
export async function decodeJob(
  bytes: Uint8Array,
  limits: QrDecodeJobLimits,
): Promise<QrDecodeReply> {
  const probe = probeImage(bytes, { maxFrames: limits.maxFrames });
  const base = {
    imageType: probe.type,
    width: probe.width,
    height: probe.height,
    frames: probe.frames,
    symbols: [],
    symbolsCapped: false,
  };
  if (!DECODABLE_IMAGE_TYPES.has(probe.type)) {
    return { ...base, status: 'unsupported', limit: null };
  }
  if (probe.width !== null && probe.height !== null) {
    if (probe.width === 0 || probe.height === 0) {
      return { ...base, status: 'invalid', limit: null };
    }
    if (probe.width < limits.minDimension && probe.height < limits.minDimension) {
      return { ...base, status: 'too_small', limit: null };
    }
    if (probe.width * probe.height > limits.maxPixels) {
      return { ...base, status: 'limit', limit: 'limit.pixels' };
    }
  }
  if (probe.frames !== null && probe.frames > limits.maxFrames) {
    return { ...base, status: 'limit', limit: 'limit.frames' };
  }
  const decoded = await decodeImage(bytes, limits);
  return {
    ...base,
    status: decoded.status,
    limit: null,
    symbols: decoded.symbols,
    symbolsCapped: decoded.symbolsCapped,
  };
}
