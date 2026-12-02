import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { Readable } from 'node:stream';
import { Injectable } from '@nestjs/common';
import { S3Service } from '@email-gateway/common';
import {
  REPORT_CONTENT_TYPE,
  REPORT_OBJECT_PREFIX,
  REPORT_PDF_CONTENT_TYPE,
} from '../../assistant.constants';

/** The S3 commands the store needs, as `@aws-sdk/client-s3` defines them. */
interface S3Commands {
  PutObjectCommand: new (input: {
    Bucket: string;
    Key: string;
    Body: Buffer;
    ContentType: string;
    ChecksumSHA256: string;
    Metadata?: Record<string, string>;
  }) => object;
  GetObjectCommand: new (input: { Bucket: string; Key: string }) => object;
  DeleteObjectCommand: new (input: { Bucket: string; Key: string; VersionId?: string }) => object;
  ListObjectVersionsCommand: new (input: {
    Bucket: string;
    Prefix: string;
    KeyMarker?: string;
    VersionIdMarker?: string;
  }) => object;
}

/** The part of a `ListObjectVersions` answer the store reads. */
interface VersionPage {
  Versions?: Array<{ Key?: string; VersionId?: string }>;
  DeleteMarkers?: Array<{ Key?: string; VersionId?: string }>;
  IsTruncated?: boolean;
  NextKeyMarker?: string;
  NextVersionIdMarker?: string;
}

/**
 * `@aws-sdk/client-s3` is a dependency of `@email-gateway/common` (whose `S3Service` owns the
 * client), not of the api package; the command classes are resolved from there (as the
 * quarantine object store and DLP evidence store do).
 */
function s3Commands(): S3Commands {
  const fromCommon = createRequire(require.resolve('@email-gateway/common'));
  return fromCommon('@aws-sdk/client-s3') as S3Commands;
}

/** Why a report object could not be read (reason codes only). */
export type ReportObjectFailure =
  'foreign_key' | 'not_found' | 'no_stream' | 'too_large' | 'integrity';

export class ReportObjectError extends Error {
  constructor(readonly why: ReportObjectFailure) {
    super(`assistant report object unavailable (${why})`);
    this.name = 'ReportObjectError';
  }
}

const isNoSuchKey = (error: unknown): boolean => {
  const e = error as { name?: unknown; Code?: unknown; $metadata?: { httpStatusCode?: number } };
  return (
    e.name === 'NoSuchKey' ||
    e.name === 'NotFound' ||
    e.Code === 'NoSuchKey' ||
    e.$metadata?.httpStatusCode === 404
  );
};

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

/** `org/<org>/assistant/report/…` without empty, `.` or `..` segments (D6). */
export function isReportKeyOf(key: string, organizationId: bigint): boolean {
  return (
    key.startsWith(`org/${organizationId.toString()}/${REPORT_OBJECT_PREFIX}`) &&
    !key.split('/').some((segment) => segment === '' || segment === '.' || segment === '..')
  );
}

/**
 * The object key of a report (D6): `org/<organizationId>/assistant/report/<yyyy>/<mm>/<dd>/
 * <reportPublicId>.html` with the UTC date of generation and the internal organization id (as
 * every mail-bucket key). Never returned to a client, never logged.
 */
export function reportObjectKey(
  organizationId: bigint,
  reportPublicId: string,
  generatedAt: Date,
): string {
  if (!UUID.test(reportPublicId)) throw new Error('report object key: not a lower-case UUID');
  const iso = generatedAt.toISOString();
  const [yyyy, mm, dd] = [iso.slice(0, 4), iso.slice(5, 7), iso.slice(8, 10)];
  return `org/${organizationId.toString()}/${REPORT_OBJECT_PREFIX}${yyyy}/${mm}/${dd}/${reportPublicId}.html`;
}

/**
 * The derived key of a report's cached PDF (step AI-7b D2, D5): the HTML key with its trailing
 * `.html` replaced by `.pdf`, under the same organization prefix. Throws unless the input ends
 * with `.html` (with a non-empty name) and the result passes `isReportKeyOf` for the key's own
 * organization (`org/<organizationId>/…`). Never returned to a client, never logged.
 */
export function reportPdfKey(htmlKey: string): string {
  const org = /^org\/([1-9]\d{0,19})\//.exec(htmlKey);
  const name = htmlKey.slice(htmlKey.lastIndexOf('/') + 1);
  if (org === null || !htmlKey.endsWith('.html') || name.length <= '.html'.length)
    throw new Error('report pdf key: not a report HTML key');
  const key = `${htmlKey.slice(0, -'.html'.length)}.pdf`;
  if (!isReportKeyOf(key, BigInt(org[1]!)))
    throw new Error('report pdf key: outside the organization report prefix');
  return key;
}

/** The PDF key of an HTML key of `organizationId`, or null when none can be derived. */
export function reportPdfKeyOrNull(htmlKey: string, organizationId: bigint): string | null {
  if (!isReportKeyOf(htmlKey, organizationId)) return null;
  try {
    return reportPdfKey(htmlKey);
  } catch {
    return null;
  }
}

/**
 * Step AI-7b D5 (I35): deletes a report's objects, the derived PDF key FIRST and then the HTML
 * key, each with every version (`ReportObjectStore.delete`: a missing object is success). Any
 * other error propagates before the HTML is touched, so the caller keeps its row and retries.
 * Keys outside the organization's report prefix are never requested.
 */
export async function deleteReportObjects(
  store: Pick<ReportObjectStore, 'delete'>,
  organizationId: bigint,
  htmlKey: string,
): Promise<void> {
  if (!isReportKeyOf(htmlKey, organizationId)) return;
  const pdfKey = reportPdfKeyOrNull(htmlKey, organizationId);
  if (pdfKey !== null) await store.delete(organizationId, pdfKey);
  await store.delete(organizationId, htmlKey);
}

/** The user metadata of a cached report PDF (step AI-7b D2; S3 lower-cases metadata names). */
export interface ReportPdfMeta {
  /** SHA-256 of the source HTML (the row's `sha256`). */
  sourceSha256: string;
  pdfSha256: string;
  /** The renderer contract (`report-render/1`). */
  renderer: string;
  pages: number;
}

/** A cached PDF as read back (metadata values as stored; the caller validates them). */
export interface StoredReportPdf {
  bytes: Buffer;
  metadata: Record<string, string>;
}

export const sha256Hex = (bytes: Buffer): string =>
  createHash('sha256').update(bytes).digest('hex');

/**
 * The assistant's report objects in the mail bucket (step AI-R D6, ADR-0095): `put` with the
 * content type `text/html; charset=utf-8` and the SHA-256 checksum the store verifies, a bounded
 * `get` (at most `maxBytes`, SHA-256 compared with the row's), and an idempotent `delete` of
 * every version of the key (a missing object counts as deleted). Every key is checked against the organization's
 * `org/<org>/assistant/report/` prefix before any request. Keys and bytes are never logged.
 */
@Injectable()
export class ReportObjectStore {
  private commands: S3Commands | undefined;

  constructor(private readonly s3: S3Service) {}

  private get cmd(): S3Commands {
    this.commands ??= s3Commands();
    return this.commands;
  }

  async put(organizationId: bigint, key: string, bytes: Buffer, sha256: string): Promise<void> {
    if (!isReportKeyOf(key, organizationId)) throw new ReportObjectError('foreign_key');
    await this.s3.client.send(
      new this.cmd.PutObjectCommand({
        Bucket: this.s3.mailBucket,
        Key: key,
        Body: bytes,
        ContentType: REPORT_CONTENT_TYPE,
        ChecksumSHA256: Buffer.from(sha256, 'hex').toString('base64'),
      }) as never,
    );
  }

  /**
   * The stored HTML, read as a stream bounded by `maxBytes + 1`; `too_large` beyond `maxBytes`,
   * `integrity` when its SHA-256 is not `sha256`.
   */
  async get(
    organizationId: bigint,
    key: string,
    maxBytes: number,
    sha256: string,
  ): Promise<Buffer> {
    const { bytes } = await this.read(organizationId, key, maxBytes);
    if (sha256Hex(bytes) !== sha256.toLowerCase()) throw new ReportObjectError('integrity');
    return bytes;
  }

  /**
   * Step AI-7b D2: caches a rendered PDF at its derived key with `application/pdf`, the SHA-256
   * checksum the store verifies and the user metadata `source-sha256`, `pdf-sha256`, `renderer`
   * and `pages` that tie it to the source HTML and the renderer contract.
   */
  async putPdf(
    organizationId: bigint,
    key: string,
    bytes: Buffer,
    meta: ReportPdfMeta,
  ): Promise<void> {
    if (!isReportKeyOf(key, organizationId) || !key.endsWith('.pdf'))
      throw new ReportObjectError('foreign_key');
    await this.s3.client.send(
      new this.cmd.PutObjectCommand({
        Bucket: this.s3.mailBucket,
        Key: key,
        Body: bytes,
        ContentType: REPORT_PDF_CONTENT_TYPE,
        ChecksumSHA256: Buffer.from(meta.pdfSha256, 'hex').toString('base64'),
        Metadata: {
          'source-sha256': meta.sourceSha256,
          'pdf-sha256': meta.pdfSha256,
          renderer: meta.renderer,
          pages: String(meta.pages),
        },
      }) as never,
    );
  }

  /**
   * Step AI-7b D2: the cached PDF and its user metadata, read bounded like `get`; null when the
   * object is missing or larger than `maxBytes` (a miss: the caller renders again). The caller
   * validates the metadata and the bytes.
   */
  async getPdf(
    organizationId: bigint,
    key: string,
    maxBytes: number,
  ): Promise<StoredReportPdf | null> {
    if (!key.endsWith('.pdf')) throw new ReportObjectError('foreign_key');
    try {
      const { bytes, metadata } = await this.read(organizationId, key, maxBytes);
      return { bytes, metadata };
    } catch (error) {
      if (
        error instanceof ReportObjectError &&
        (error.why === 'not_found' || error.why === 'too_large')
      )
        return null;
      throw error;
    }
  }

  /** One object, read as a stream bounded by `maxBytes + 1` (keys checked first). */
  private async read(
    organizationId: bigint,
    key: string,
    maxBytes: number,
  ): Promise<{ bytes: Buffer; metadata: Record<string, string> }> {
    if (!isReportKeyOf(key, organizationId)) throw new ReportObjectError('foreign_key');
    let result: { Body?: unknown; ContentLength?: number; Metadata?: Record<string, string> };
    try {
      result = (await this.s3.client.send(
        new this.cmd.GetObjectCommand({ Bucket: this.s3.mailBucket, Key: key }) as never,
      )) as { Body?: unknown; ContentLength?: number; Metadata?: Record<string, string> };
    } catch (error) {
      if (isNoSuchKey(error)) throw new ReportObjectError('not_found');
      throw error;
    }
    const body = result.Body;
    if (!(body instanceof Readable)) throw new ReportObjectError('no_stream');
    if (typeof result.ContentLength === 'number' && result.ContentLength > maxBytes) {
      body.destroy();
      throw new ReportObjectError('too_large');
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of body) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      size += buffer.length;
      if (size > maxBytes) {
        body.destroy();
        throw new ReportObjectError('too_large');
      }
      chunks.push(buffer);
    }
    return { bytes: Buffer.concat(chunks), metadata: { ...(result.Metadata ?? {}) } };
  }

  /**
   * Deletes one report object for good (D7): the mail bucket is versioned, so a plain delete
   * would only add a delete marker and leave the HTML as a noncurrent version that no lifecycle
   * rule expires. Every version and delete marker of exactly this key is listed
   * (`ListObjectVersions`, prefix = key, paged) and deleted by `VersionId`; returns how many were
   * removed. A missing object (no version left) is success; other errors propagate so the caller
   * retries.
   */
  async delete(organizationId: bigint, key: string): Promise<number> {
    if (!isReportKeyOf(key, organizationId)) throw new ReportObjectError('foreign_key');
    let removed = 0;
    let keyMarker: string | undefined;
    let versionMarker: string | undefined;
    for (;;) {
      let page: VersionPage;
      try {
        page = (await this.s3.client.send(
          new this.cmd.ListObjectVersionsCommand({
            Bucket: this.s3.mailBucket,
            Prefix: key,
            ...(keyMarker !== undefined && { KeyMarker: keyMarker }),
            ...(versionMarker !== undefined && { VersionIdMarker: versionMarker }),
          }) as never,
        )) as VersionPage;
      } catch (error) {
        if (isNoSuchKey(error)) return removed;
        throw error;
      }
      for (const entry of [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])]) {
        // The prefix also matches longer keys; only this exact key is deleted.
        if (entry.Key !== key) continue;
        try {
          await this.s3.client.send(
            new this.cmd.DeleteObjectCommand({
              Bucket: this.s3.mailBucket,
              Key: key,
              ...(entry.VersionId !== undefined && { VersionId: entry.VersionId }),
            }) as never,
          );
        } catch (error) {
          if (!isNoSuchKey(error)) throw error;
        }
        removed += 1;
      }
      if (page.IsTruncated !== true || page.NextKeyMarker === undefined) return removed;
      keyMarker = page.NextKeyMarker;
      versionMarker = page.NextVersionIdMarker;
    }
  }
}
