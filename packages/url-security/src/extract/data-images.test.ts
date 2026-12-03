import { describe, expect, it } from 'vitest';
import { collectDataImages } from './data-images';

const b64 = (bytes: number[] | Buffer): string => Buffer.from(bytes).toString('base64');
const png = b64([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]);
const limits = { maxImages: 20, maxBytes: 1024 };

describe('collectDataImages (ATP-2 QR5 b)', () => {
  it('reads img[src], img[srcset] and input[type=image][src] in document order', () => {
    const html = `
      <p><img src="data:image/png;base64,${png}"></p>
      <img src="https://x.test/a.png" srcset="data:image/GIF;base64,${b64([0x47, 0x49])} 1x, https://x.test/b.png 2x">
      <input type="IMAGE" src="data:image/jpeg;base64,${b64([0xff, 0xd8])}">
      <input type="text" src="data:image/png;base64,${png}">
      <a href="data:image/png;base64,${png}">x</a>
      <img src="data:image/bmp;name=x.bmp;base64,${b64([0x42, 0x4d])}">`;
    const { images, truncated } = collectDataImages(html, limits);
    expect(truncated).toBe(false);
    expect(images.map((i) => i.mediaType)).toEqual([
      'image/png',
      'image/gif',
      'image/jpeg',
      'image/bmp',
    ]);
    expect(images[0]?.bytes).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]));
    expect(images[0]).toMatchObject({ encodedLength: png.length, oversize: false });
  });

  it('accepts every QR5 media type case-insensitively and nothing else', () => {
    const types = [
      'png',
      'jpeg',
      'jpg',
      'gif',
      'bmp',
      'x-ms-bmp',
      'webp',
      'tiff',
      'svg+xml',
      'heic',
    ];
    const html = [
      ...types.map((t) => `<img src="DATA:Image/${t.toUpperCase()};BASE64,${png}">`),
      `<img src="data:image/avif;base64,${png}">`,
      `<img src="data:text/html;base64,${png}">`,
      `<img src="data:image/png,${png}">`,
      `<img src="data:image/png;base64,">`,
    ].join('');
    const { images } = collectDataImages(html, limits);
    expect(images.map((i) => i.mediaType)).toEqual(types.map((t) => `image/${t}`));
  });

  it('strips whitespace inside the base64 value', () => {
    const spaced = png.replace(/(.{3})/g, '$1\n  ');
    const { images } = collectDataImages(`<img src="data:image/png;base64,${spaced}">`, limits);
    expect(images[0]?.bytes).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]));
    expect(images[0]?.encodedLength).toBe(png.length);
  });

  it('reports an encoded value above ceil(maxBytes/3)*4 as oversize without decoding', () => {
    const exact = b64(Buffer.alloc(30, 7)); // 40 chars = ceil(30/3)*4
    const over = b64(Buffer.alloc(31, 7)); // 44 chars
    const html = `<img src="data:image/png;base64,${exact}"><img src="data:image/png;base64,${over}">`;
    const { images } = collectDataImages(html, { maxImages: 5, maxBytes: 30 });
    expect(images[0]).toMatchObject({ oversize: false, encodedLength: 40 });
    expect(images[0]?.bytes?.length).toBe(30);
    expect(images[1]).toEqual({
      mediaType: 'image/png',
      bytes: null,
      encodedLength: 44,
      oversize: true,
    });
  });

  it('stops after maxImages and reports truncated', () => {
    const html = Array.from({ length: 5 }, () => `<img src="data:image/png;base64,${png}">`).join(
      '',
    );
    expect(collectDataImages(html, { ...limits, maxImages: 3 })).toMatchObject({
      truncated: true,
    });
    expect(collectDataImages(html, { ...limits, maxImages: 3 }).images).toHaveLength(3);
    expect(collectDataImages(html, { ...limits, maxImages: 5 }).truncated).toBe(false);
  });

  it('returns nothing for bodies without data images', () => {
    expect(collectDataImages('<p>hello <img src="cid:a@b"></p>', limits)).toEqual({
      images: [],
      truncated: false,
    });
  });
});
