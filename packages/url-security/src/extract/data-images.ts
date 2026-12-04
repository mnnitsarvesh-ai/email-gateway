import type { DefaultTreeAdapterTypes } from 'parse5';
import { HtmlTooComplexError, parseHtmlBounded } from './bounded-parse';
import { attr, elements, srcsetUrls } from './html';

/**
 * `data:` images of an HTML body (step ATP-2 QR5(b)): base64 image data URIs in `img[src]`,
 * `img[srcset]` and `input[type=image][src]`, in document order. Pure: parse5 only, nothing is
 * fetched or rendered. The QR scanner decodes them in the decoder child; an encoded value longer
 * than `ceil(maxBytes / 3) * 4` characters is reported oversize without being decoded.
 */

export interface DataImageLimits {
  /** Images returned at most (`truncated` when the document holds more). */
  maxImages: number;
  /** Decoded bytes of one image at most (QR_MAX_IMAGE_BYTES). */
  maxBytes: number;
}

export interface DataImage {
  /** Lower-case media type as written (`image/png`, `image/jpg`, …). */
  mediaType: string;
  /** Decoded bytes; `null` when `oversize`. */
  bytes: Buffer | null;
  /** Length of the base64 text after whitespace removal. */
  encodedLength: number;
  oversize: boolean;
}

export interface DataImageCollection {
  images: DataImage[];
  truncated: boolean;
}

/** `data:image/<type>[;params];base64,` with the image types of QR5 (case-insensitive). */
const DATA_IMAGE =
  /^data:(image\/(?:png|jpeg|jpg|gif|bmp|x-ms-bmp|webp|tiff|svg\+xml|heic))((?:;[^;,]*)*?);base64,/i;

const WHITESPACE = /[\t\n\f\r ]+/g;

function dataImage(value: string, maxBytes: number): DataImage | null {
  const trimmed = value.replace(/^[\t\n\f\r ]+/, '');
  if (trimmed.length < 5 || trimmed.slice(0, 5).toLowerCase() !== 'data:') return null;
  const match = DATA_IMAGE.exec(trimmed);
  if (!match) return null;
  const encoded = trimmed.slice(match[0].length).replace(WHITESPACE, '');
  if (encoded.length === 0) return null;
  const mediaType = (match[1] ?? '').toLowerCase();
  const maxEncoded = Math.ceil(maxBytes / 3) * 4;
  if (encoded.length > maxEncoded) {
    return { mediaType, bytes: null, encodedLength: encoded.length, oversize: true };
  }
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length === 0) return null;
  return { mediaType, bytes, encodedLength: encoded.length, oversize: false };
}

/** The `data:` image URIs of an HTML document (QR5 (b)), at most `maxImages`. */
export function collectDataImages(html: string, limits: DataImageLimits): DataImageCollection {
  const images: DataImage[] = [];
  let truncated = false;
  // Cheap pre-check: most bodies carry no data image at all.
  if (!/data:image\//i.test(html)) return { images, truncated };
  const push = (value: string | undefined): boolean => {
    if (value === undefined) return true;
    const image = dataImage(value, limits.maxBytes);
    if (!image) return true;
    if (images.length >= limits.maxImages) {
      truncated = true;
      return false;
    }
    images.push(image);
    return true;
  };
  let document: DefaultTreeAdapterTypes.Document;
  try {
    document = parseHtmlBounded(html);
  } catch (err) {
    // Over the parse bound (step 14.1 CONTENT-01): reported as truncated (`limit.images`).
    if (err instanceof HtmlTooComplexError) return { images, truncated: true };
    throw err;
  }
  for (const element of elements(document)) {
    const tag = element.tagName;
    let more = true;
    if (tag === 'img') {
      more = push(attr(element, 'src'));
      const srcset = attr(element, 'srcset');
      if (more && srcset !== undefined) {
        for (const url of srcsetUrls(srcset)) {
          more = push(url);
          if (!more) break;
        }
      }
    } else if (tag === 'input' && (attr(element, 'type') ?? '').trim().toLowerCase() === 'image') {
      more = push(attr(element, 'src'));
    }
    if (!more) break;
  }
  return { images, truncated };
}
