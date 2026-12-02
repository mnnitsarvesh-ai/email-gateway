/** `/Type /Page` (any whitespace) not followed by a name character, so `/Pages` never counts. */
const PAGE_OBJECT = /\/Type\s*\/Page(?![A-Za-z0-9#_.-])/g;

/**
 * Counts the page objects of a PDF produced by Chromium (Skia writes uncompressed page
 * dictionaries, no object streams): occurrences of `/Type /Page`, not `/Type /Pages`. Not a PDF
 * parser; the integration test cross-checks it with pdfjs on real output.
 */
export function countPdfPages(pdf: Uint8Array): number {
  // latin1 keeps one character per byte, so binary streams cannot form or hide a match.
  const text = Buffer.from(pdf.buffer, pdf.byteOffset, pdf.byteLength).toString('latin1');
  return text.match(PAGE_OBJECT)?.length ?? 0;
}

/** True when the bytes start with the PDF header `%PDF-`. */
export function isPdf(pdf: Uint8Array): boolean {
  return (
    pdf.length >= 5 &&
    pdf[0] === 0x25 &&
    pdf[1] === 0x50 &&
    pdf[2] === 0x44 &&
    pdf[3] === 0x46 &&
    pdf[4] === 0x2d
  );
}
