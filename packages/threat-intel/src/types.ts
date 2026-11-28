import type {
  ThreatCategory,
  TiIndicatorType,
  TiRejectReason,
  TiRemovalMode,
  TiSeverity,
  TiSourceFormat,
  TiSyncErrorCode,
  TiSyncWarningCode,
} from '@email-gateway/security-contracts';
import type { GuardedGetClient } from '@email-gateway/url-security';
import { z } from 'zod';
import type { TiSourceConfig } from './config';

/**
 * The feed ingestion contract (docs/plan/steps/39-atp-threat-intelligence.md TI1, TI10;
 * ADR-0108). Adapters are pure TypeScript over a guarded GET client: no Prisma, no credentials
 * (the worker applies them as headers), bounded by `FeedLimits`.
 */

/** The GET client adapters use: url-security's `GuardedGetClient` (credentials pre-applied). */
export type FeedHttpClient = Pick<GuardedGetClient, 'fetch'>;

/** Bounds of one sync run (TI10, TI18). */
export interface FeedLimits {
  /** TI_MAX_FEED_BYTES: raw bytes of one response (the client's cap; streamed formats). */
  maxBytes: number;
  /** TI_MAX_JSON_BYTES: decoded bytes of one JSON document (JSON page, TAXII envelope, MISP event). */
  maxJsonBytes: number;
  /** TI_MAX_INDICATORS_PER_SOURCE: raw entries per run. */
  maxEntries: number;
  /** TI_MAX_PAGES: pages (JSON pages, TAXII pages, MISP event files) per run. */
  maxPages: number;
  /** Bytes of one line / CSV record (default 4 096). */
  maxLineBytes: number;
  /** TI_MISP_MAX_EVENTS: MISP events per run (the source's `maxEvents` may lower it). */
  maxMispEvents: number;
  /** Entries per batch (≤ 1 000, TI3). */
  batchSize: number;
}

export const DEFAULT_FEED_LIMITS: Readonly<FeedLimits> = Object.freeze({
  maxBytes: 67_108_864,
  maxJsonBytes: 16_777_216,
  maxEntries: 500_000,
  maxPages: 200,
  maxLineBytes: 4096,
  maxMispEvents: 500,
  batchSize: 1000,
});

/** The bounded sync cursor of `threat_intel_sources.sync_cursor` (advances only on success). */
export const tiSyncCursorSchema = z.strictObject({
  addedAfter: z.iso.datetime({ offset: true }).max(40).optional(),
  mispTimestamp: z.number().int().min(0).max(4_102_444_800).optional(),
  etag: z.string().max(256).optional(),
  lastModified: z.string().max(64).optional(),
});
export type TiSyncCursor = z.infer<typeof tiSyncCursorSchema>;

/** Source-level defaults for entries without their own values (TI1). */
export interface TiSourceDefaults {
  severity: TiSeverity;
  /** 0–100. */
  confidence: number;
  category: ThreatCategory | null;
  /** Expiry of entries without their own (null = until removed). */
  ttlDays: number | null;
}

/** What an adapter knows about the source (never the credential). */
export interface TiSourceDescriptor {
  key: string;
  url: string;
  format: TiSourceFormat;
  /** The stored `ti-source-config/1` document (each adapter validates it strictly). */
  config: unknown;
  defaults: TiSourceDefaults;
  cursor: TiSyncCursor | null;
  removalMode: TiRemovalMode;
}

export interface FeedSyncContext {
  source: TiSourceDescriptor;
  http: FeedHttpClient;
  limits: FeedLimits;
  signal: AbortSignal;
  /** Clock (tests). */
  now?: () => Date;
}

/** Type hint of a raw entry: a type, `auto` (detect) or none (auto). */
export type RawTypeHint = TiIndicatorType | 'auto';

/** One raw entry of a feed, before normalization (TI1). */
export interface RawFeedEntry {
  value: string;
  typeHint?: RawTypeHint | null;
  severity?: TiSeverity | null;
  confidence?: number | null;
  /** Upper bound of the stored confidence (MISP non-IDS attributes: 30). */
  maxConfidence?: number;
  category?: ThreatCategory | null;
  firstSeen?: Date | null;
  expires?: Date | null;
  externalId?: string | null;
  tags?: readonly string[];
  /** STIX `revoked`, MISP `deleted`: the row expires now (TI3). */
  revoked?: boolean;
}

export interface FeedBatch {
  entries: RawFeedEntry[];
  /** Entries the adapter rejected itself (unsupported STIX pattern, MISP non-IDS, …). */
  rejected?: Partial<Record<TiRejectReason, number>>;
  warnings?: TiSyncWarningCode[];
  /** The cursor to store after the whole run completes successfully. */
  cursor?: TiSyncCursor;
  /** Last batch of a full snapshot (enables removals for `expire_missing`). */
  complete: boolean;
  /** The source answered 304 Not Modified: nothing to write, no removals. */
  notModified?: boolean;
  /** Run totals so far of pages (responses) fetched; set on the last batch of a request loop. */
  pages?: number;
  /** Run totals so far of raw bytes downloaded; set with `pages`. */
  bytes?: number;
  /** Status of the last response. */
  httpStatus?: number;
}

export interface FeedProvider {
  readonly format: TiSourceFormat;
  /** `ti-adapter-<format>/1`. */
  readonly version: string;
  /** Strict `ti-source-config/1` of this format; throws `FeedConfigError`. */
  validateConfig(config: unknown): TiSourceConfig;
  /** Pages / streams of the source, bounded by `ctx.limits`. Throws `FeedSyncError`. */
  sync(ctx: FeedSyncContext): AsyncIterable<FeedBatch>;
}

/** A failed sync (TI3 run outcome `failed`); `detail` is a bounded token, never content. */
export class FeedSyncError extends Error {
  override readonly name = 'FeedSyncError';
  constructor(
    readonly code: TiSyncErrorCode,
    readonly detail: string,
    readonly httpStatus: number | null = null,
  ) {
    super(`${code}:${detail}`);
  }
}

/** An invalid `ti-source-config/1` document; `issues` name paths, never values. */
export class FeedConfigError extends Error {
  override readonly name = 'FeedConfigError';
  constructor(readonly issues: string[]) {
    super(`invalid ti-source-config/1: ${issues.join('; ')}`);
  }
}
